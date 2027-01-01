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

/** Only an event or a genuinely changed local state can revoke a ready cache. */
function ha_writer_cached(string $fingerprint): ?bool
{
    $content = @file_get_contents(HA_WRITER_CACHE);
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
    return $record['ready'];
}

function ha_writer_cache_store(string $fingerprint, bool $ready): void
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
        $payload = json_encode(['fingerprint' => $fingerprint, 'ready' => $ready, 'epoch' => $epoch], JSON_THROW_ON_ERROR);
        if (@chmod($temporary, 0600) &&
            @file_put_contents($temporary, $payload, LOCK_EX) === strlen($payload)) {
            @rename($temporary, HA_WRITER_CACHE);
        }
    } finally {
        if (is_file($temporary)) {
            @unlink($temporary);
        }
    }
}

/**
 * Verify the previous owner's durable queue exactly once per locally observed
 * writer epoch. The returning peer subsequently notifies this node about
 * pending changes; no healthcheck-driven recurring XML-RPC is necessary.
 */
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
            if ($state['pending']) {
                // Publish the fence before starting asynchronous replay.
                // Completion revokes it; a fast replay cannot leave a stale
                // false marker behind.
                ha_writer_cache_store($fingerprint, false);
                ha_request_wake(false);
                return false;
            }
            ha_writer_cache_store($fingerprint, true);
            return true;
        }
        if ($client->methodNotFound()) {
            // Mixed-version rolling upgrades retain the old safety contract:
            // a legacy peer cannot promise event-driven invalidation.
            $legacy = new SimpleXMLRPC_Client("https://{$host}:{$port}/xmlrpc.php", 1);
            $legacy->setCredentials($ha['username'], $ha['password']);
            if ($legacy->query('opnsense.hasync_pending', is_file(HA_LOCAL_QUEUE))) {
                if ($legacy->getResponse() === true) {
                    // No cache exists for a legacy peer; do not recursively
                    // lock the writer guard while scheduling reconciliation.
                    ha_request_wake(false);
                }
                return $legacy->getResponse() === false;
            }
            return $legacy->peerUnreachable();
        }
        // A powered-off peer cannot emit events until it rejoins. Its startup
        // request/notification, a CARP transition or a local change ends this
        // single-node epoch. Never treat a slow *connected* peer as offline.
        if ($client->peerUnreachable()) {
            ha_writer_cache_store($fingerprint, true);
            return true;
        }
        return false;
    } finally {
        flock($lock, LOCK_UN);
        fclose($lock);
    }
}
