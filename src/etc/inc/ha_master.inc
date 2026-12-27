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
 * A returning node can win CARP before the cron job on its peer runs.
 * Do not serve stale Terraform reads or writes during that interval.
 * Only use the configured pfsync address, never a request parameter.
 */
function ha_writer_current(array $config): bool
{
    $ha = $config['hasync'] ?? [];
    $ip = trim((string)($ha['pfsyncpeerip'] ?? ''));
    if (!filter_var($ip, FILTER_VALIDATE_IP) || empty($ha['username']) || empty($ha['password'])) {
        return false;
    }
    $host = str_contains($ip, ':') ? '[' . $ip . ']' : $ip;
    $port = (int)($config['system']['webgui']['port'] ?? 0) ?: 443;
    $client = new SimpleXMLRPC_Client("https://{$host}:{$port}/xmlrpc.php", 1);
    $client->setCredentials($ha['username'], $ha['password']);
    if ($client->query('opnsense.hasync_pending', is_file(HA_LOCAL_QUEUE))) {
        if ($client->getResponse() === true) {
            // A preempting owner may be stale. Keep it out of the writer pool
            // until the prior writer has replayed its queued snapshot.
            ha_request_wake();
        }
        return $client->getResponse() === false;
    }
    return in_array($client->curl_error_code, [CURLE_COULDNT_CONNECT, CURLE_OPERATION_TIMEDOUT], true);
}
