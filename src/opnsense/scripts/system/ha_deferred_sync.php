#!/usr/local/bin/php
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

require_once('script/load_phalcon.php');

use OPNsense\Core\Backend;

const HASYNC_DEFERRED_STATE = '/var/db/hasync_deferred.json';
const HASYNC_DEFERRED_LOCK = '/var/run/hasync_deferred.lock';
const HASYNC_QUEUE_LOCK = '/var/run/hasync_deferred_queue.lock';
const HASYNC_WORKER_LOCK = '/var/run/hasync_deferred_worker.lock';
// Peer-unavailable detection remains the child sync's explicit 5-second probe;
// this outer bound only prevents configd from abandoning a valid long sync.
const HASYNC_CONFIGD_SYNC_TIMEOUT = 300;

function hasync_configd_terminal_status(string $output): string
{
    $lines = preg_split('/\R/', rtrim($output));
    if (!is_array($lines) || count($lines) === 0) {
        return '';
    }
    return trim((string)$lines[count($lines) - 1]);
}

function hasync_deferred_items(string $value): array
{
    $items = array_values(array_unique(array_filter(array_map('trim', explode(',', $value)))));
    if (count($items) === 0) {
        throw new InvalidArgumentException('one or more HA synchronization items are required');
    }
    foreach ($items as $item) {
        if (!preg_match('/^[A-Za-z0-9_-]+$/D', $item)) {
            throw new InvalidArgumentException('invalid HA synchronization item');
        }
    }
    sort($items);
    return $items;
}

function hasync_deferred_load(): array
{
    clearstatcache(true, HASYNC_DEFERRED_STATE);
    if (!file_exists(HASYNC_DEFERRED_STATE)) {
        return [[], 0];
    }
    $payload = json_decode((string)file_get_contents(HASYNC_DEFERRED_STATE), true);
    if (!is_array($payload) || !isset($payload['items']) || !is_array($payload['items'])) {
        throw new RuntimeException('invalid deferred HA synchronization state');
    }
    // Queues written before the asynchronous upgrade contain only items.
    $revision = $payload['revision'] ?? 0;
    if (!is_int($revision) || $revision < 0) {
        throw new RuntimeException('invalid deferred HA synchronization revision');
    }
    return [hasync_deferred_items(implode(',', $payload['items'])), $revision];
}

function hasync_deferred_store(array $items, int $revision = 0): void
{
    if (count($items) === 0) {
        if (file_exists(HASYNC_DEFERRED_STATE) && !unlink(HASYNC_DEFERRED_STATE)) {
            throw new RuntimeException('unable to clear deferred HA synchronization state');
        }
        return;
    }

    $temporary = tempnam(dirname(HASYNC_DEFERRED_STATE), '.hasync_deferred.');
    if ($temporary === false) {
        throw new RuntimeException('unable to create deferred HA synchronization state');
    }
    try {
        $payload = json_encode(['items' => $items, 'revision' => $revision], JSON_THROW_ON_ERROR) . "\n";
        $file = fopen($temporary, 'wb');
        if (!$file) {
            throw new RuntimeException('unable to open deferred HA synchronization state');
        }
        try {
            if (!chmod($temporary, 0600) || fwrite($file, $payload) !== strlen($payload) || !fsync($file)) {
                throw new RuntimeException('unable to persist deferred HA synchronization state');
            }
        } finally {
            fclose($file);
        }
        if (!rename($temporary, HASYNC_DEFERRED_STATE)) {
            throw new RuntimeException('unable to replace deferred HA synchronization state');
        }
    } finally {
        if (file_exists($temporary)) {
            @unlink($temporary);
        }
    }
}

function hasync_deferred_lock(string $path)
{
    $lock = fopen($path, 'c');
    if (!$lock || !flock($lock, LOCK_EX)) {
        throw new RuntimeException('unable to lock deferred HA synchronization');
    }
    return $lock;
}

function hasync_deferred_enqueue(array $requested): array
{
    $queue = hasync_deferred_lock(HASYNC_QUEUE_LOCK);
    try {
        [$pending, $revision] = hasync_deferred_load();
        $notify_peer = count($pending) === 0;
        $pending = array_values(array_unique(array_merge($pending, $requested)));
        sort($pending);
        // Even a duplicate section can represent a later write or deletion.
        hasync_deferred_store($pending, $revision + 1);
    } finally {
        fclose($queue);
    }

    // configd acknowledges detached actions with their message UUID.
    $job = (new Backend())->configdRun('system ha deferred_reconcile', true, 5);
    if (!preg_match('/^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/iD', trim($job))) {
        throw new RuntimeException('unable to schedule deferred HA synchronization');
    }
    if ($notify_peer) {
        // Queue creation is an event, not a reason to poll forever. The
        // previous writer announces its pending snapshot once; the owner
        // invalidates its cached readiness and requests reconciliation.
        try {
            (new Backend())->configdpRun('system ha exec', ['notify_pending', '', ''], true);
        } catch (Throwable $error) {
            syslog(LOG_WARNING, 'Deferred HA pending notification was not scheduled: ' . $error->getMessage());
        }
    }
    return ['status' => 'ok', 'items' => $pending, 'deferred' => true];
}

function hasync_deferred_reconcile(): array
{
    // One worker may wait for a bootstrap transfer. Other wakeups can exit
    // because this worker rechecks the durable revision before going idle.
    $worker = fopen(HASYNC_WORKER_LOCK, 'c');
    if (!$worker) {
        throw new RuntimeException('unable to open deferred HA worker lock');
    }
    if (!flock($worker, LOCK_EX | LOCK_NB, $busy)) {
        if ($busy) {
            return ['status' => 'ok', 'deferred' => true, 'busy' => true];
        }
        throw new RuntimeException('unable to lock deferred HA worker');
    }
    $transfer = hasync_deferred_lock(HASYNC_DEFERRED_LOCK);
    $queue = hasync_deferred_lock(HASYNC_QUEUE_LOCK);
    $notify_peer_on_finish = false;
    try {
        [$pending, $revision] = hasync_deferred_load();
        while ($pending) {
            fclose($queue);
            $output = (new Backend())->configdpRun(
                'filter sync_deferred',
                [implode(',', $pending)],
                false,
                HASYNC_CONFIGD_SYNC_TIMEOUT
            );
            $result = hasync_configd_terminal_status($output);
            $queue = hasync_deferred_lock(HASYNC_QUEUE_LOCK);
            [$latest, $current] = hasync_deferred_load();
            if ($result !== 'ok' && $result !== 'peer_unavailable') {
                syslog(LOG_ERR, 'Deferred HA synchronization failed for ' . implode(',', $pending));
            }
            if ($current !== $revision) {
                // Replay the complete union in the dependency order defined
                // by rc.filter_synchronize, including in-flight changes.
                [$pending, $revision] = [$latest, $current];
                continue;
            }
            if ($result === 'ok') {
                hasync_deferred_store([]);
                $notify_peer_on_finish = true;
            } elseif ($result === 'peer_unavailable') {
                return ['status' => 'ok', 'items' => $pending, 'deferred' => true];
            } else {
                return [
                    'status' => 'failed',
                    'items' => $pending,
                    'message' => 'selective HA configuration synchronization failed',
                ];
            }
            break;
        }
        return ['status' => 'ok', 'items' => $pending, 'deferred' => false];
    } finally {
        // Release ownership before admitting the next enqueue. Its wakeup
        // must never see a busy worker which has already decided to exit.
        fclose($transfer);
        fclose($worker);
        if (is_resource($queue)) {
            fclose($queue);
        }
        if ($notify_peer_on_finish) {
            // Completion is also an event: unblock a writer whose guard was
            // fenced by the pending notification without periodic retries.
            try {
                (new Backend())->configdpRun('system ha exec', ['notify_pending', '', ''], true);
            } catch (Throwable $error) {
                syslog(LOG_WARNING, 'Deferred HA completion notification was not scheduled: ' . $error->getMessage());
            }
        }
    }
}

try {
    $reply = match ($argv[1] ?? '') {
        'enqueue' => hasync_deferred_enqueue(hasync_deferred_items($argv[2] ?? '')),
        'reconcile' => hasync_deferred_reconcile(),
        default => throw new InvalidArgumentException('usage: ha_deferred_sync.php enqueue items | reconcile'),
    };
} catch (Throwable $error) {
    syslog(LOG_ERR, 'Deferred HA synchronization: ' . $error->getMessage());
    $reply = ['status' => 'failed', 'message' => $error->getMessage()];
}
echo json_encode($reply, JSON_UNESCAPED_SLASHES);
