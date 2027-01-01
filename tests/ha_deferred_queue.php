<?php
// Run with php tests/ha_deferred_queue.php. Use the actual CLI and file
// locks with a controlled configd peer, without any firewall privileges.
$root = sys_get_temp_dir() . '/ha-test-' . bin2hex(random_bytes(6));
mkdir($root, 0700);
$source = file_get_contents(__DIR__ . '/../src/opnsense/scripts/system/ha_deferred_sync.php');
$helper = str_replace(['/var/run/', '/var/db/', 'script/load_phalcon.php'], ["$root/", "$root/", "$root/backend.php"], $source);
file_put_contents("$root/helper.php", $helper);
file_put_contents("$root/backend.php", <<<'BACKEND'
<?php
namespace OPNsense\Core;
class Backend
{
    public function configdRun($action, $detach, $timeout)
    {
        if ($action !== 'system ha deferred_reconcile' || !$detach || !is_file('hasync_deferred.json')) {
            throw new \RuntimeException('dispatch before commit or wrong action');
        }
        return is_file('reject') ? '' : "dededede-abcd-4567-8777-010203040506\n";
    }

    public function configdpRun($action, $args, $detach, $timeout = null)
    {
        if ($action === 'system ha exec' && $args === ['notify_pending', '', ''] && $detach) {
            file_put_contents('notifications', "pending\n", FILE_APPEND);
            return 'scheduled';
        }
        if ($action !== 'filter sync_deferred' || $detach) {
            throw new \RuntimeException('wrong transfer action');
        }
        file_put_contents('calls', $args[0] . "\n", FILE_APPEND);
        for ($i = 0; is_file('hold') && $i < 500; $i++) {
            clearstatcache();
            usleep(10000);
        }
        return "diagnostic\n" . file_get_contents('result') . "\n";
    }
}
BACKEND);

function check($condition, $why)
{
    if (!$condition) {
        throw new RuntimeException($why);
    }
}

function startJob(...$args)
{
    $child = proc_open([PHP_BINARY, 'helper.php', ...$args], [1 => ['pipe', 'w']], $pipes);
    return [$child, $pipes[1]];
}

function finishJob($job)
{
    [$child, $out] = $job;
    $reply = stream_get_contents($out);
    fclose($out);
    check(proc_close($child) === 0, 'helper exited abnormally');
    return json_decode($reply, true, 512, JSON_THROW_ON_ERROR);
}

function runJob(...$args)
{
    return finishJob(startJob(...$args));
}

chdir($root);
$state = 'hasync_deferred.json';
try {
    check(runJob('enqueue', 'bad.item')['status'] === 'failed', 'bad item accepted');
    file_put_contents($state, '{');
    check(runJob('enqueue', 'users')['status'] === 'failed', 'unreadable state overwritten');
    unlink($state);
    file_put_contents($state, '{"items":["rules"]}');
    touch('reject');
    check(runJob('enqueue', 'users')['status'] === 'failed', 'dispatch failure hidden');
    unlink('reject');
    check((fileperms($state) & 0777) === 0600, 'queue permissions');
    foreach (['peer_unavailable' => 'ok', 'failed' => 'failed'] as $result => $status) {
        file_put_contents('result', $result);
        $reply = runJob('reconcile');
        check($reply['status'] === $status && is_file($state), 'failed work lost');
    }
    file_put_contents('result', 'ok');
    foreach ([['rules'], ['virtualip', 'interface_vlans', 'rules', 'haproxy_objects', 'rules']] as $requests) {
        unlink('calls');
        touch('hold');
        $worker = startJob('reconcile');
        for ($i = 0; !is_file('calls') && $i < 200; $i++) {
            clearstatcache();
            usleep(10000);
        }
        check(is_file('calls'), 'worker did not start');
        $jobs = array_map(fn ($item) => startJob('enqueue', $item), $requests);
        foreach ($jobs as $job) {
            $response = finishJob($job);
            check($response['status'] === 'ok' && $response['deferred'], 'no enqueue acknowledgement');
        }
        check(runJob('reconcile')['busy'] ?? false, 'second transfer or blocking enqueue');
        unlink('hold');
        check(finishJob($worker)['deferred'] === false, 'did not drain');
        clearstatcache();
        check(!file_exists($state), 'pending after successful replay');
        $expected = array_unique(array_merge(['rules', 'users'], $requests));
        sort($expected);
        check(file('calls', FILE_IGNORE_NEW_LINES) === ['rules,users', implode(',', $expected)], 'lost or repeated work');
        file_put_contents($state, '{"items":["rules","users"]}');
    }
    // Queue creation sends one event to the peer. Subsequent revisions must
    // not turn a pending snapshot into an implicit polling loop.
    unlink($state);
    @unlink('notifications');
    check(runJob('enqueue', 'users')['status'] === 'ok', 'fresh enqueue failed');
    check(runJob('enqueue', 'rules')['status'] === 'ok', 'queued revision failed');
    check(file('notifications', FILE_IGNORE_NEW_LINES) === ['pending'], 'duplicate/missing peer notification');
    echo "deferred HA queue tests passed\n";
} finally {
    foreach (glob('*') as $file) {
        is_dir($file) ? rmdir($file) : unlink($file);
    }
    chdir('..');
    rmdir($root);
}
