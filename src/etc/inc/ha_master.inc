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

/**
 * The HTTP healthcheck must not initialize the OPNsense configuration or
 * contact the peer on every request. Its fingerprint is intentionally tied to
 * the complete local configuration and observed CARP state. A role change,
 * configuration edit or local queue transition invalidates cached authority.
 */
function ha_writer_fingerprint(string $instance, array $interfaces, string $config_path = '/conf/config.xml'): ?string
{
    $xml = @file_get_contents($config_path);
    if (!is_string($xml) || $xml === '' ||
        preg_match('/<virtualip_carp_maintenancemode(?:\s|\/|>)/', $xml)) {
        return null;
    }
    return hash('sha256', $instance . "\0" . $xml . "\0" .
        implode("\n", $interfaces) . "\0" . (is_file(HA_LOCAL_QUEUE) ? '1' : '0'));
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
    return $record['ready'];
}

function ha_writer_cache_store(string $fingerprint, bool $ready): void
{
    $temporary = @tempnam(dirname(HA_WRITER_CACHE), '.hasync_writer.');
    if ($temporary === false) {
        return;
    }
    try {
        $payload = json_encode(['fingerprint' => $fingerprint, 'ready' => $ready], JSON_THROW_ON_ERROR);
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
function ha_writer_current(array $config, string $fingerprint = ''): bool
{
    if ($fingerprint === '') {
        $fingerprint = hash('sha256', serialize([
            $config['hasync'] ?? [], is_file(HA_LOCAL_QUEUE),
        ]));
    }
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
            return in_array($legacy->curl_error_code,
                [CURLE_COULDNT_CONNECT, CURLE_OPERATION_TIMEDOUT], true);
        }
        // Keep the existing single-router availability behavior, but never
        // cache an unreachable peer whose event protocol has not been proven.
        return in_array($client->curl_error_code,
            [CURLE_COULDNT_CONNECT, CURLE_OPERATION_TIMEDOUT], true);
    } finally {
        flock($lock, LOCK_UN);
        fclose($lock);
    }
}
