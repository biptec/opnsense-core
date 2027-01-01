<?php

/*
 * Copyright (C) 2026 Biptec
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice,
 *    this list of conditions and the following disclaimer.
 *
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES,
 * INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY
 * AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
 * AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY,
 * OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

require_once __DIR__ . '/ha_request.inc';

function ha_valid_instance(string $instance): bool
{
    return preg_match('/^vlan[0-9]{1,4}-([1-9][0-9]{0,2})$/D', $instance, $matches)
        && (int)$matches[1] <= 255;
}

function ha_owns_listener(string $instance, array $lines): bool
{
    $device = '';
    $states = [];
    foreach ($lines as $line) {
        if (preg_match('/^([^: ]+): flags=/', $line, $match)) {
            $device = $match[1];
        } elseif (preg_match('/^\s*carp: (\w+) vhid (\d+)\b/', $line, $match)
            && $device . '-' . $match[2] === $instance) {
            $states[] = $match[1];
        }
    }
    return $states === ['MASTER'];
}

/** Ask the kernel for the requested listener only. Never invoke a shell. */
function ha_listener_master(string $instance): bool
{
    if (!ha_valid_instance($instance)) {
        return false;
    }
    $device = explode('-', $instance, 2)[0];
    $proc = proc_open(['/sbin/ifconfig', $device], [
        1 => ['pipe', 'w'],
        2 => ['file', '/dev/null', 'w'],
    ], $pipes);
    if (!is_resource($proc)) {
        return false;
    }
    $lines = stream_get_contents($pipes[1]);
    fclose($pipes[1]);
    return proc_close($proc) === 0 && is_string($lines) && ha_owns_listener($instance, explode("\n", $lines));
}

/**
 * Detect even same-second, same-length config edits. This is a local change
 * detector, not a credential or a replacement for an authenticated handshake.
 * Never bind authority to unrelated interface counters or address lifetimes.
 */
function ha_writer_fingerprint(string $instance, string $config_path = '/conf/config.xml'): ?string
{
    $xml = @file_get_contents($config_path);
    if (!is_string($xml) || $xml === '' ||
        preg_match('/<virtualip_carp_maintenancemode(?:\s|\/|>)/', $xml) !== 0) {
        return null;
    }
    clearstatcache(true, HA_LOCAL_QUEUE);
    return hash('xxh128', $xml) . ':' . $instance . ':' . (int)is_file(HA_LOCAL_QUEUE);
}

/**
 * The generation is part of the authority, not a TTL. The global epoch is
 * advanced on authenticated peer invalidation and the listener-specific epoch
 * on a CARP event. Both are atomically renamed under the writer lock.
 */
function ha_writer_epoch(string $fingerprint): ?string
{
    $parts = explode(':', $fingerprint);
    $instance = $parts[1] ?? '';
    $paths = [HA_WRITER_EPOCH];
    if (ha_valid_instance($instance)) {
        $paths[] = HA_WRITER_EPOCH . '.' . $instance;
    }
    $epochs = [];
    foreach ($paths as $path) {
        clearstatcache(true, $path);
        if (!is_file($path)) {
            $epochs[] = 'initial';
            continue;
        }
        $data = @file_get_contents($path);
        if (!is_string($data) || !preg_match('/^[a-zA-Z0-9]{1,128}\n?$/D', $data)) {
            return null;
        }
        $epochs[] = trim($data);
    }
    return implode(':', $epochs);
}

/** Cache names come only from the validated local CARP identity. */
function ha_writer_path(string $fingerprint): string
{
    $instance = explode(':', $fingerprint)[1] ?? '';
    return ha_valid_instance($instance) ? HA_WRITER_CACHE . '.' . $instance : HA_WRITER_CACHE;
}

// Healthy peers are event-driven. Only disconnected and pending peers
// need a bounded recheck if a notification was lost.
const HA_OFFLINE_RECHECK = 10;
const HA_PENDING_RECHECK = 5;

function ha_peer_pending(): bool
{
    clearstatcache(true, HA_WRITER_PENDING);
    return file_exists(HA_WRITER_PENDING);
}

/** Shared with carp-healthd. Zero expiry is for authenticated stable peers only. */
function ha_writer_cached(string $fingerprint): ?bool
{
    $content = @file_get_contents(ha_writer_path($fingerprint));
    if (!is_string($content)) {
        return null;
    }
    $record = json_decode($content, true);
    if (!is_array($record) || ($record['fingerprint'] ?? '') !== $fingerprint ||
        !isset($record['ready']) || !is_bool($record['ready'])) {
        return null;
    }
    $epoch = ha_writer_epoch($fingerprint);
    if ($epoch === null || ($record['epoch'] ?? null) !== $epoch) {
        return null;
    }
    $until = $record['expires'] ?? null;
    $now = time();
    if (!is_int($until) || ($until !== 0 && ($until <= $now || $until > $now + HA_OFFLINE_RECHECK)) ||
        (!$record['ready'] && $until === 0) || ($record['ready'] && ha_peer_pending())) {
        return null;
    }
    return $record['ready'];
}

function ha_writer_cache_store(string $fingerprint, bool $ready, int $ttl = 0): void
{
    $temporary = @tempnam(dirname(HA_WRITER_CACHE), '.hasync_writer.');
    if ($temporary === false) {
        return;
    }
    try {
        $epoch = ha_writer_epoch($fingerprint);
        if ($epoch === null) {
            return;
        }
        $payload = json_encode([
            'fingerprint' => $fingerprint, 'ready' => $ready, 'epoch' => $epoch,
            'expires' => $ttl > 0 ? time() + $ttl : 0,
        ], JSON_THROW_ON_ERROR);
        if (@chmod($temporary, 0600) &&
            @file_put_contents($temporary, $payload, LOCK_EX) === strlen($payload)) {
            @rename($temporary, ha_writer_path($fingerprint));
        }
    } finally {
        if (is_file($temporary)) {
            @unlink($temporary);
        }
    }
}

/**
 * Once the peer has reported a pending snapshot, losing connectivity is
 * not evidence of replay. Keep the fence through reboots, CARP and edits.
 * Caller holds the common writer lock.
 */
function ha_writer_peer_state(string $fingerprint, bool $pending, bool $legacy = false): bool
{
    if ($pending) {
        if (!ha_peer_pending()) {
            ha_writer_revoke_all();
            if (!@touch(HA_WRITER_PENDING)) {
                syslog(LOG_ERR, 'Cannot persist HA peer pending fence');
            }
        }
        if (!$legacy) {
            ha_writer_cache_store($fingerprint, false, HA_PENDING_RECHECK);
        }
        ha_request_wake(false);
        return false;
    }
    if (ha_peer_pending() && !@unlink(HA_WRITER_PENDING)) {
        return false;
    }
    if ($legacy) {
        // A legacy response covers just this request, never future checks.
        $GLOBALS['ha_legacy_confirmed'] = true;
    } else {
        ha_writer_cache_store($fingerprint, true);
    }
    return true;
}

function ha_writer_current(array $config, string $fingerprint): bool
{
    $cached = ha_writer_cached($fingerprint);
    if ($cached !== null) {
        return $cached;
    }
    $lock = @fopen(HA_WRITER_CACHE . '.lock', 'c');
    if ($lock === false || !flock($lock, LOCK_EX)) {
        return false;
    }
    try {
        $cached = ha_writer_cached($fingerprint);
        if ($cached !== null) {
            return $cached;
        }
        $ha = $config['hasync'] ?? [];
        $ip = trim((string)($ha['pfsyncpeerip'] ?? ''));
        if (!filter_var($ip, FILTER_VALIDATE_IP) || empty($ha['username']) || empty($ha['password'])) {
            return false;
        }
        $host = str_contains($ip, ':') ? '[' . $ip . ']' : $ip;
        $port = (int)($config['system']['webgui']['port'] ?? 0) ?: 443;
        $client = new SimpleXMLRPC_Client("https://{$host}:{$port}/xmlrpc.php", 1);
        $client->setCredentials($ha['username'], $ha['password']);
        if ($client->query('opnsense.hasync_event_state')) {
            $state = $client->getResponse();
            if (!is_array($state) || ($state['version'] ?? null) !== 1 ||
                !isset($state['pending']) || !is_bool($state['pending'])) {
                return false;
            }
            return ha_writer_peer_state($fingerprint, $state['pending']);
        }
        if ($client->methodNotFound()) {
            $legacy = new SimpleXMLRPC_Client("https://{$host}:{$port}/xmlrpc.php", 1);
            $legacy->setCredentials($ha['username'], $ha['password']);
            if (!$legacy->query('opnsense.hasync_pending', is_file(HA_LOCAL_QUEUE))) {
                // The first request connected. A second failure is ambiguous.
                return false;
            }
            $pending = $legacy->getResponse();
            return is_bool($pending) && ha_writer_peer_state($fingerprint, $pending, true);
        }
        if ($client->peerUnreachable() && !ha_peer_pending()) {
            ha_writer_cache_store($fingerprint, true, HA_OFFLINE_RECHECK);
            return true;
        }
        return false;
    } finally {
        flock($lock, LOCK_UN);
        fclose($lock);
    }
}
