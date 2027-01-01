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

// Healthcheck hot path: only local CARP status and the event-driven writer
// lease. Load the expensive OPNsense configuration/XML-RPC stack once per
// actual writer epoch, not once per IPv4/IPv6 HAProxy check.
require_once '/usr/local/etc/inc/ha_master.inc';

header('Cache-Control: no-store');
http_response_code(503);
if ($_SERVER['REQUEST_METHOD'] !== 'GET') {
    exit;
}
$instance = $_GET['carp'] ?? '';
if (!is_string($instance) || !ha_valid_instance($instance)) {
    exit;
}
if (!ha_listener_master($instance)) {
    // The CARP script may still be queued behind other service hooks.
    // Revoke this listener as soon as the kernel reports a loss of ownership.
    if (is_file(HA_WRITER_CACHE . '.' . $instance)) {
        $lock = @fopen(HA_WRITER_CACHE . '.lock', 'c');
        if ($lock && flock($lock, LOCK_EX)) {
            @unlink(HA_WRITER_CACHE . '.' . $instance);
            fclose($lock);
        }
    }
    exit;
}
$fingerprint = ha_writer_fingerprint($instance);
if ($fingerprint === null) {
    exit;
}
$ready = ha_writer_cached($fingerprint);
if ($ready === null) {
    require_once 'config.inc';
    require_once 'XMLRPC_Client.inc';
    $ready = ha_writer_current($config, $fingerprint);
}
if ($ready && ha_listener_master($instance) && ha_writer_fingerprint($instance) === $fingerprint &&
    (!empty($GLOBALS['ha_legacy_confirmed']) || ha_writer_cached($fingerprint) === true)) {
    http_response_code(200);
}
