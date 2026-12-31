#!/usr/local/bin/php
<?php

/*
 * Copyright (C) 2024 Deciso B.V.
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

require_once('script/load_phalcon.php');
require_once 'config.inc';
require_once 'util.inc';
require_once 'XMLRPC_Client.inc';
require_once 'ha_request.inc';

use OPNsense\Core\Backend;

// The configd call wraps a full selective sync whose inner XMLRPC request may
// legitimately use the 240-second normal HA timeout. Keep the outer wait
// bounded, but long enough to outlive that inner request plus local overhead.
const HASYNC_CONFIGD_SYNC_TIMEOUT = 300;

function hasync_configd_terminal_status(string $output): string
{
    $lines = preg_split('/\R/', rtrim($output));
    if (!is_array($lines) || count($lines) === 0) {
        return '';
    }
    return trim((string)$lines[count($lines) - 1]);
}

$action = $argv[1] ?? '';
$service = $argv[2] ?? '';
$service_id = $argv[3] ?? '';

try {
    switch ($action) {
        case 'stop':
            $result = xmlrpc_execute('opnsense.stop_service', ['service' => $service, 'id' => $service_id]);
            echo json_encode(['response' => $result, 'status' => 'ok']);
            break;
        case 'start':
            $result = xmlrpc_execute('opnsense.start_service', ['service' => $service, 'id' => $service_id]);
            echo json_encode(['response' => $result, 'status' => 'ok']);
            break;
        case 'restart':
            $result = xmlrpc_execute('opnsense.restart_service', ['service' => $service, 'id' => $service_id]);
            echo json_encode(['response' => $result, 'status' => 'ok']);
            break;
        case 'reload_templates':
            xmlrpc_execute('opnsense.configd_reload_all_templates');
            echo json_encode(['status' => 'done']);
            break;
        case 'get_local_carp_skew':
            global $config;
            echo json_encode([
                'status' => 'ok',
                'value' => (string)($config['hasync']['local_endpoint_carp_advskew'] ?? ''),
            ]);
            break;
        case 'set_local_carp_skew':
            global $config;
            if (!preg_match('/^(0|[1-9][0-9]{0,2})$/D', $service) || (int)$service > 254 ||
                $service_id !== '') {
                throw new \InvalidArgumentException('local endpoint CARP advskew must be an integer between 0 and 254');
            }
            \OPNsense\Core\Config::getInstance()->lock();
            $config['hasync']['local_endpoint_carp_advskew'] = $service;
            write_config('Set node-local endpoint CARP advskew');
            echo json_encode(['status' => 'ok', 'value' => $service]);
            break;
        case 'notify_pending':
            // An existing peer with queued changes announces itself once.
            // The receiver invalidates its local HAProxy writer lease before
            // pulling the pending snapshot. No recurring status poll.
            if ($service !== '' || $service_id !== '') {
                throw new \InvalidArgumentException('unexpected HA notification arguments');
            }
            $ha = $config['hasync'] ?? [];
            $peer = ha_request_peer($ha);
            $host = str_contains($peer, ':') ? '[' . $peer . ']' : $peer;
            $port = (int)($config['system']['webgui']['port'] ?? 0) ?: 443;
            $client = new SimpleXMLRPC_Client("https://{$host}:{$port}/xmlrpc.php", 5);
            $client->setCredentials($ha['username'], $ha['password']);
            if (!$client->query('opnsense.hasync_pending', true)) {
                echo json_encode(['status' => in_array($client->curl_error_code,
                    [CURLE_COULDNT_CONNECT, CURLE_OPERATION_TIMEDOUT], true) ? 'offline' : 'failed']);
                break;
            }
            if (!is_bool($client->getResponse())) {
                throw new \RuntimeException('invalid pending notification response');
            }
            echo json_encode(['status' => 'ok']);
            break;
        case 'requested_sync':
            if ($service_id !== ha_request_peer($config['hasync'] ?? [])) {
                throw new RuntimeException('HA peer changed');
            }
            echo json_encode(ha_request_push($service, $config['hasync']));
            break;
        case 'request_sync':
            echo json_encode(ha_request_run($service));
            break;
        case 'exec_sync':
            if ($service !== '') {
                if ($service_id !== '') {
                    global $config;
                    $allowed = trim((string)($config['hasync']['pfsyncpeerip'] ?? ''));
                    if ($allowed === '' || filter_var($allowed, FILTER_VALIDATE_IP) === false ||
                        $service_id !== $allowed) {
                        throw new \InvalidArgumentException('one-shot target must be the configured HA pfsync peer');
                    }
                    $output = (new Backend())->configdpRun(
                        'filter sync_peer',
                        [$service, $service_id],
                        false,
                        HASYNC_CONFIGD_SYNC_TIMEOUT
                    );
                } else {
                    $output = (new Backend())->configdpRun(
                        'filter sync_selected',
                        [$service],
                        false,
                        HASYNC_CONFIGD_SYNC_TIMEOUT
                    );
                }
                $result = hasync_configd_terminal_status($output);
                if ($result !== 'ok') {
                    throw new \RuntimeException('selective HA configuration synchronization failed');
                }
                echo json_encode(['status' => 'ok']);
            } else {
                configd_run('filter sync');
                echo json_encode(['status' => 'done']);
            }
            break;
        case 'version':
            $payload = xmlrpc_execute('opnsense.firmware_version');
            if (isset($payload['firmware'])) {
                $payload['firmware']['_my_version'] = shell_safe('opnsense-version -v core');
            }
            echo json_encode(['response' => $payload]);
            break;
        case 'services':
            echo json_encode(['response' => xmlrpc_execute('opnsense.list_services')]);
            break;
        default:
            echo json_encode(['status' => 'error', 'message' => 'usage ha_xmlrpc_exec.php action [service_id]']);
    }
} catch (Exception $e) {
    echo json_encode(['status' => 'error', 'message' => $e->getMessage()]);
}
