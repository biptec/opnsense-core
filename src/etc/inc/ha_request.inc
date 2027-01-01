<?php

/*
 * An authenticated HA neighbor may ask this node to push to the configured
 * pfsync address. Never accept a URL, target address or list of sections from
 * a request. Network and TLS bootstrap are separate because HAProxy needs IPA.
 */
use OPNsense\Core\Backend;

const HA_NETWORK_GROUPS = ['interface_vlans', 'aliases,rules,staticroutes', 'virtualip', 'users'];
const HA_TLS_GROUPS = ['haproxy_objects'];
const HA_LOCAL_QUEUE = '/var/db/hasync_deferred.json';
const HA_RECEIVER_STAGE = '/var/db/hasync_receiver_stage';
if (!defined('HA_WRITER_CACHE')) {
    define('HA_WRITER_CACHE', '/var/run/hasync_writer_ready.json');
}
if (!defined('HA_WRITER_EPOCH')) {
    define('HA_WRITER_EPOCH', '/var/run/hasync_writer_epoch');
}

if (!defined('HA_WRITER_PENDING')) {
    define('HA_WRITER_PENDING', '/var/db/hasync_peer_pending');
}

function ha_writer_revoke_all(bool $pending = false): void
{
    // Do this under the same lock as publication. If the peer disappears
    // before request_sync runs, TCP failure cannot grant offline authority.
    if ($pending && !@touch(HA_WRITER_PENDING)) {
        syslog(LOG_ERR, 'Cannot persist HA peer pending fence');
    }
    ha_writer_advance_epoch();
    @unlink(HA_WRITER_CACHE);
    foreach (glob(HA_WRITER_CACHE . '.vlan*-*') ?: [] as $path) {
        @unlink($path);
    }
}

/** Atomically notify the resident Go healthcheck that the writer epoch ended. */
function ha_writer_advance_epoch(): void
{
    $temporary = @tempnam(dirname(HA_WRITER_EPOCH), '.hasync_epoch.');
    if ($temporary === false) {
        return;
    }
    try {
        $epoch = bin2hex(random_bytes(16));
        if (@chmod($temporary, 0600) &&
            @file_put_contents($temporary, $epoch, LOCK_EX) === strlen($epoch)) {
            @rename($temporary, HA_WRITER_EPOCH);
        }
    } finally {
        if (is_file($temporary)) {
            @unlink($temporary);
        }
    }
}

/** Discard cached writer authority after a CARP or authenticated peer event. */
function ha_writer_invalidate(bool $pending = false): void
{
    // Serialize peer notifications with in-flight writer validation. Without
    // this lock a notification can race with a late, stale cache write.
    $lock = @fopen(HA_WRITER_CACHE . '.lock', 'c');
    if ($lock !== false && flock($lock, LOCK_EX)) {
        try {
            clearstatcache(true, HA_WRITER_CACHE);
            ha_writer_revoke_all($pending);
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }
        return;
    }
    if (is_resource($lock)) {
        fclose($lock);
    }
    clearstatcache(true, HA_WRITER_CACHE);
    ha_writer_revoke_all($pending);
}

function ha_request_peer(array $ha): string
{
    $peer = trim((string)($ha['pfsyncpeerip'] ?? ''));
    if (!filter_var($peer, FILTER_VALIDATE_IP) || empty($ha['username']) || empty($ha['password'])) {
        throw new RuntimeException('HA peer or credentials missing');
    }
    return $peer;
}

function ha_request_authorized(array $ha, string $address, string $user): bool
{
    return filter_var($address, FILTER_VALIDATE_IP) && !empty($ha['username']) &&
        $user === $ha['username'] && $address === ($ha['pfsyncpeerip'] ?? '');
}

function ha_request_vhids(array $lines, string $expected): array
{
    $ids = [];
    foreach ($lines as $line) {
        if (preg_match('/^\s*carp: (\w+) vhid (\d+)\b/', $line, $match)) {
            if ($match[1] !== $expected) {
                return [];
            }
            $ids[] = (int)$match[2];
        }
    }
    sort($ids);
    return $ids;
}

function ha_request_inventory(string $role): array
{
    exec('/sbin/ifconfig -a', $lines, $error);
    return $error === 0 ? ha_request_vhids($lines, $role) : [];
}

function ha_request_in_maintenance(): bool
{
    // A transfer can span several independent XML-RPC configuration writes.
    $xml = simplexml_load_file('/conf/config.xml', 'SimpleXMLElement', LIBXML_NONET | LIBXML_NOERROR | LIBXML_NOWARNING);
    if ($xml === false) {
        throw new RuntimeException('cannot read local maintenance state');
    }
    return isset($xml->virtualip_carp_maintenancemode);
}

function ha_request_source(): array
{
    if (ha_request_in_maintenance() || trim((string)shell_exec('/sbin/sysctl -n net.inet.carp.demotion')) !== '0') {
        return [];
    }
    global $config;
    $expected = [];
    foreach ($config['virtualip']['vip'] ?? [] as $vip) {
        if (($vip['mode'] ?? '') === 'carp') {
            $expected[] = (int)$vip['vhid'];
        }
    }
    sort($expected);
    return ha_request_inventory('MASTER') === $expected ? $expected : [];
}

function ha_request_push(string $mode, array $ha): array
{
    $peer = ha_request_peer($ha);
    if ($mode === 'pending') {
        // Only the writer holding the durable queue may replay it. CARP can
        // already have preempted it. The deferred path rejects dual queues.
        if (!is_file(HA_LOCAL_QUEUE)) {
            return ['status' => 'current'];
        }
        $reply = json_decode((new Backend())->configdRun('system ha deferred_reconcile', false, 310), true);
        return ['status' => ($reply['status'] ?? '') === 'ok' && empty($reply['deferred']) ? 'sent' : 'retry'];
    }

    $groups = match ($mode) {
        'network' => HA_NETWORK_GROUPS,
        'tls' => HA_TLS_GROUPS,
        default => throw new InvalidArgumentException('unexpected HA transfer mode'),
    };
    $selected = explode(',', (string)($ha['syncitems'] ?? ''));
    if (array_diff(explode(',', implode(',', array_merge(HA_NETWORK_GROUPS, HA_TLS_GROUPS))), $selected)) {
        throw new RuntimeException('required HA sections are disabled');
    }
    $ids = ha_request_source();
    if (!$ids) {
        return ['status' => 'no_master'];
    }
    $lock = fopen('/var/run/hasync_deferred.lock', 'c');
    if (!$lock || !flock($lock, LOCK_EX | LOCK_NB)) {
        return ['status' => 'busy'];
    }
    try {
        foreach ($groups as $items) {
            if (ha_request_source() !== $ids) {
                throw new RuntimeException('source lost ownership');
            }
            $response = (new Backend())->configdpRun('system ha exec', ['exec_sync', $items, $peer], false, 310);
            if ((json_decode($response, true)['status'] ?? '') !== 'ok') {
                throw new RuntimeException('HA section transfer failed');
            }
        }
        if (ha_request_source() !== $ids) {
            throw new RuntimeException('source changed during transfer');
        }
        return ['status' => 'sent', 'vhids' => $ids];
    } finally {
        fclose($lock);
    }
}

function ha_request_receive(string $mode): array
{
    global $config;
    $ha = $config['hasync'] ?? [];
    $peer = ha_request_peer($ha);
    $bootstrap = in_array($mode, ['network', 'tls'], true);
    if (!$bootstrap && $mode !== 'pending') {
        throw new InvalidArgumentException('unexpected HA request');
    }
    if (is_file(HA_LOCAL_QUEUE)) {
        throw new RuntimeException('cannot receive over pending local changes');
    }
    if ($bootstrap && !ha_request_in_maintenance()) {
        throw new RuntimeException('HA receiver is not in maintenance');
    }
    if ($bootstrap && !ha_request_inventory('BACKUP')) {
        if (!ha_request_inventory('MASTER')) {
            throw new RuntimeException('ambiguous CARP ownership');
        }
        return ['status' => 'no_master'];
    }

    $host = str_contains($peer, ':') ? '[' . $peer . ']' : $peer;
    $port = (int)($config['system']['webgui']['port'] ?? 0) ?: 443;
    $client = new SimpleXMLRPC_Client("https://{$host}:{$port}/xmlrpc.php", 660);
    $client->setCredentials($ha['username'], $ha['password']);
    if (!$client->query('opnsense.hasync_request', $mode)) {
        if ($client->methodNotFound()) {
            // A legacy MASTER can still push via the existing WebUI.
            return ['status' => 'legacy'];
        }
        // A timeout after sending the request is ambiguous. Never declare a
        // partially transferred configuration to be a standalone installation.
        if ($client->curl_error_code === CURLE_COULDNT_CONNECT) {
            return ['status' => 'offline'];
        }
        throw new RuntimeException('HA request failed, check peer version, authentication and transfer state');
    }
    $response = $client->getResponse();
    if (!is_array($response)) {
        throw new RuntimeException('invalid HA request response');
    }
    $status = $response['status'] ?? 'failed';
    if ($bootstrap && $status === 'sent') {
        if (!ha_request_in_maintenance() || empty($response['vhids']) ||
            ha_request_inventory('BACKUP') !== $response['vhids']) {
            throw new RuntimeException('receiver maintenance or CARP inventory changed');
        }
    }
    return ['status' => $status];
}

/** An authenticated peer notification fences writer traffic while the
 * deferred transfer is reconciled. The returning peer initiates this once. */
function ha_request_wake(bool $invalidate = true): void
{
    if ($invalidate) {
        ha_writer_invalidate(true);
    }
    if (!is_file(HA_LOCAL_QUEUE) && (!is_file(HA_RECEIVER_STAGE) || ha_request_waiting())) {
        (new Backend())->configdpRun('system ha exec', ['request_sync', 'pending', ''], true);
    }
}

function ha_request_waiting(): bool
{
    return is_file(HA_RECEIVER_STAGE) &&
        in_array(trim((string)@file_get_contents(HA_RECEIVER_STAGE)), ['waiting', 'ready'], true);
}

function ha_request_set_stage(string $stage): void
{
    if ($stage === '') {
        if (is_file(HA_RECEIVER_STAGE) && !unlink(HA_RECEIVER_STAGE)) {
            throw new RuntimeException('cannot clear HA receiver stage');
        }
    } else {
        // The unprivileged WebUI process reads only this non-secret status.
        $temporary = tempnam(dirname(HA_RECEIVER_STAGE), '.hasync_stage.');
        if (!$temporary || file_put_contents($temporary, $stage) !== strlen($stage) ||
            !chmod($temporary, 0644) || !rename($temporary, HA_RECEIVER_STAGE)) {
            if ($temporary && is_file($temporary)) {
                unlink($temporary);
            }
            throw new RuntimeException('cannot stage HA receiver');
        }
    }
}

function ha_request_run(string $mode): array
{
    $pending_request = $mode === 'pending';
    $lock = fopen('/var/run/hasync_receive.lock', 'c');
    if (!$lock || !flock($lock, LOCK_EX | LOCK_NB)) {
        return ['status' => 'busy'];
    }
    try {
        $stage = is_file(HA_RECEIVER_STAGE) ? trim((string)file_get_contents(HA_RECEIVER_STAGE)) : '';
        if ($mode === 'pending') {
            if (is_file(HA_LOCAL_QUEUE)) {
                return ['status' => 'blocked'];
            }
            if ($stage === '') {
                $reply = ha_request_receive('pending');
                return $reply;
            }
            if (!ha_request_waiting() || !ha_request_in_maintenance() || !ha_request_inventory('BACKUP')) {
                return ['status' => 'blocked'];
            }
            // A clone installed alone needs a complete snapshot even if no
            // endpoint changed. It may have finished its own WebUI setup.
            $mode = 'network';
        }
        if ($mode === 'network') {
            if (!ha_request_in_maintenance()) {
                throw new RuntimeException('receiver must be in maintenance');
            }
            ha_request_set_stage('network');
            $reply = ha_request_receive('network');
            if ($reply['status'] === 'legacy' && !in_array($stage, ['network', 'tls'], true)) {
                ha_request_set_stage('');
                return $reply;
            }
            if (in_array($reply['status'], ['no_master', 'offline'], true) && !in_array($stage, ['network', 'tls'], true)) {
                ha_request_set_stage($stage === 'ready' ? 'ready' : 'waiting');
            }
            if ($reply['status'] !== 'sent') {
                return $reply;
            }
            ha_request_set_stage('tls');
            if ($stage !== 'ready') {
                return $reply;
            }
        } elseif ($mode !== 'tls') {
            throw new InvalidArgumentException('unexpected HA request');
        } elseif (ha_request_waiting()) {
            ha_request_set_stage('ready');
            return ['status' => 'waiting'];
        } elseif ($stage !== 'tls') {
            throw new RuntimeException('HA network transfer is incomplete');
        }
        $reply = ha_request_receive('tls');
        if ($reply['status'] === 'sent') {
            ha_request_set_stage('');
        }
        return $reply;
    } finally {
        // A failed/busy request must not turn every health check into
        // another pull. A successful transfer or peer event lifts the fence.
        if ($pending_request && in_array($reply['status'] ?? '', ['sent', 'current'], true)) {
            ha_writer_invalidate();
        }
        fclose($lock);
    }
}
