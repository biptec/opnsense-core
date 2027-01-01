<?php
$cache = sys_get_temp_dir() . '/ha-writer-test-' . getmypid() . '.json';
$config_file = sys_get_temp_dir() . '/ha-writer-config-test-' . getmypid() . '.xml';
define('HA_WRITER_CACHE', $cache);
define('HA_WRITER_PENDING', $cache . '.pending');
define('HA_WRITER_EPOCH', $cache . '.epoch');
register_shutdown_function(static function () use ($cache, $config_file) {
    @unlink($cache);
    @unlink(HA_WRITER_PENDING);
    foreach (glob($cache . '.vlan*') ?: [] as $file) {
        @unlink($file);
    }
    @unlink($cache . '.lock');
    @unlink($cache . '.epoch');
    @unlink($cache . '.epoch.vlan2821-104');
    @unlink($config_file);
});
foreach ([
    'CURLE_COULDNT_CONNECT' => 7,
    'CURLE_OPERATION_TIMEDOUT' => 28,
    'CURLE_SSL_CONNECT_ERROR' => 35,
] as $name => $value) {
    if (!defined($name)) {
        define($name, $value);
    }
}
require_once __DIR__ . '/../src/etc/inc/ha_master.inc';

class TestBackend
{
    public static int $requests = 0;
    public function configdpRun($event, $args, $detach)
    {
        assert($event === 'system ha exec' && $args === ['request_sync', 'pending', ''] && $detach);
        self::$requests++;
    }
}
class_alias(TestBackend::class, 'OPNsense\Core\Backend');

class SimpleXMLRPC_Client
{
    public static int $queries = 0;
    public static $failure = 0;
    public static $pending = false;
    public static bool $supports_events = true;
    public static bool $connected = false;
    public static bool $bad_version = false;
    public int $curl_error_code = 0;
    private string $method = '';

    public function __construct(string $url, int $timeout)
    {
        assert($url === 'https://192.0.2.2:443/xmlrpc.php');
        assert($timeout === 1);
    }
    public function setCredentials(string $user, string $password): void
    {
        assert($user === 'sync' && $password === 'test');
    }
    public function query(string $method, bool $notify = false): bool
    {
        assert(in_array($method, ['opnsense.hasync_event_state', 'opnsense.hasync_pending'], true));
        $this->method = $method;
        self::$queries++;
        $this->curl_error_code = self::$failure;
        return !$this->curl_error_code &&
            ($method !== 'opnsense.hasync_event_state' || self::$supports_events);
    }
    public function peerUnreachable(): bool
    {
        return !self::$connected && in_array($this->curl_error_code,
            [CURLE_COULDNT_CONNECT, CURLE_OPERATION_TIMEDOUT], true);
    }
    public function methodNotFound(): bool
    {
        return $this->method === 'opnsense.hasync_event_state' && !self::$supports_events;
    }
    public function getResponse()
    {
        if ($this->method === 'opnsense.hasync_event_state') {
            return ['version' => self::$bad_version ? 2 : 1, 'pending' => self::$pending];
        }
        return self::$pending;
    }
}

assert(ha_valid_instance('vlan2821-104'));
assert(!ha_valid_instance('vlan2821-104x'));
assert(!ha_valid_instance('vlan2821-256'));
$lines = ['vlan3804: flags=123', '  carp: MASTER vhid 101 advbase 1 advskew 10',
          'vlan2821: flags=456', '  carp: BACKUP vhid 104 advbase 1 advskew 100'];
assert(!ha_owns_listener('vlan2821-104', $lines));
assert(!ha_owns_listener('vlan3804-104', $lines));
assert(ha_owns_listener('vlan3804-101', $lines));
$lines[3] = '  carp: MASTER vhid 104 advbase 1 advskew 100';
assert(ha_owns_listener('vlan2821-104', $lines));
$lines[] = '  carp: BACKUP vhid 104 advbase 1 advskew 0';
assert(!ha_owns_listener('vlan2821-104', $lines));

file_put_contents($config_file, '<opnsense/>');
$fp = ha_writer_fingerprint('vlan2821-104', $config_file);
assert(is_string($fp));
assert($fp !== ha_writer_fingerprint('vlan2821-105', $config_file));
file_put_contents($config_file, '<opnsensX/>');
assert($fp !== ha_writer_fingerprint('vlan2821-104', $config_file));
assert(!ha_listener_master('vlan2821;id-104'));
file_put_contents($config_file, '<opnsense><virtualip_carp_maintenancemode/></opnsense>');
assert(ha_writer_fingerprint('vlan2821-104', $config_file) === null);
file_put_contents($config_file, '<opnsense/>');

ha_writer_cache_store($fp, true);
assert(ha_writer_cached($fp) === true);
file_put_contents(HA_WRITER_EPOCH . '.vlan2821-104', 'carpevent123');
assert(ha_writer_cached($fp) === null); // CARP epoch revokes even identical config.
@unlink(HA_WRITER_EPOCH . '.vlan2821-104');
@unlink($cache);

assert(!ha_writer_current([], 'missing-credentials'));
assert(SimpleXMLRPC_Client::$queries === 0);
$cfg = ['hasync' => ['pfsyncpeerip' => '192.0.2.2', 'username' => 'sync', 'password' => 'test']];
assert(ha_writer_current($cfg, 'ready-epoch'));
assert(ha_writer_cached('ready-epoch') === true);
// An authenticated peer notification must revoke the generation even when
// config.xml and the requested CARP instance are unchanged.
$staleCopy = file_get_contents($cache);
ha_writer_advance_epoch();
assert(ha_writer_cached('ready-epoch') === null);
file_put_contents($cache, $staleCopy);
assert(ha_writer_cached('ready-epoch') === null);
assert(ha_writer_current($cfg, 'ready-epoch'));

assert(ha_writer_current($cfg, 'ready-epoch'));
assert(SimpleXMLRPC_Client::$queries === 2); // One handshake per authenticated writer epoch.
assert(ha_writer_cached('next-epoch') === null);

ha_writer_invalidate();
SimpleXMLRPC_Client::$pending = true;
assert(!ha_writer_current($cfg, 'pending-epoch'));
assert(ha_writer_cached('pending-epoch') === false);
assert(!ha_writer_current($cfg, 'pending-epoch'));
assert(TestBackend::$requests === 1);
assert(SimpleXMLRPC_Client::$queries === 3);

ha_writer_invalidate();
SimpleXMLRPC_Client::$pending = 'Authentication failed';
assert(!ha_writer_current($cfg, 'auth-epoch'));
assert(ha_writer_cached('auth-epoch') === null); // Reject malformed typed status.
SimpleXMLRPC_Client::$pending = false;
// A confirmed empty peer queue is the only way to clear a pending fence.
assert(ha_writer_current($cfg, 'confirmed-empty'));
SimpleXMLRPC_Client::$failure = CURLE_COULDNT_CONNECT;
$before = SimpleXMLRPC_Client::$queries;
assert(ha_writer_current($cfg, 'offline-epoch'));
assert(ha_writer_current($cfg, 'offline-epoch'));
assert(SimpleXMLRPC_Client::$queries === $before + 1); // No probe storm with a powered-off peer.
assert(ha_writer_cached('offline-epoch') === true);
ha_writer_invalidate();
SimpleXMLRPC_Client::$failure = CURLE_OPERATION_TIMEDOUT;
assert(ha_writer_current($cfg, 'timeout-epoch'));
assert(ha_writer_cached('timeout-epoch') === true);
ha_writer_invalidate();
SimpleXMLRPC_Client::$connected = true;
assert(!ha_writer_current($cfg, 'slow-peer'));
assert(ha_writer_cached('slow-peer') === null);
SimpleXMLRPC_Client::$connected = false;
ha_writer_invalidate();
SimpleXMLRPC_Client::$failure = CURLE_SSL_CONNECT_ERROR;
assert(!ha_writer_current($cfg, 'tls-error-epoch'));
assert(ha_writer_cached('tls-error-epoch') === null); // Fail closed on TLS errors.

ha_writer_invalidate();
SimpleXMLRPC_Client::$failure = 0;
SimpleXMLRPC_Client::$supports_events = false;
$before = SimpleXMLRPC_Client::$queries;
assert(ha_writer_current($cfg, 'legacy-peer'));
assert(ha_writer_current($cfg, 'legacy-peer'));
assert(SimpleXMLRPC_Client::$queries === $before + 4); // No cache for older release.
assert(ha_writer_cached('legacy-peer') === null);
SimpleXMLRPC_Client::$pending = true;
assert(!ha_writer_current($cfg, 'legacy-peer'));
assert(TestBackend::$requests === 2);
assert(ha_peer_pending());
assert(ha_writer_cached('legacy-peer') === null);

// Rolling upgrade complete: an authenticated event-capable peer earns a lease.
SimpleXMLRPC_Client::$supports_events = true;
SimpleXMLRPC_Client::$pending = false;
assert(ha_writer_current($cfg, 'legacy-peer'));
assert(ha_writer_cached('legacy-peer') === true);
$before = SimpleXMLRPC_Client::$queries;
assert(ha_writer_current($cfg, 'legacy-peer'));
assert(SimpleXMLRPC_Client::$queries === $before);
// The authenticated notification may be the last thing we receive before
// the link goes down. Do not issue an offline lease in the replay window.
ha_request_wake();
assert(ha_peer_pending());
assert(ha_writer_cached('legacy-peer') === null);
SimpleXMLRPC_Client::$failure = CURLE_COULDNT_CONNECT;
assert(!ha_writer_current($cfg, 'notify-then-offline'));
ha_writer_invalidate(); // A CARP change cannot resolve the peer snapshot.
assert(ha_peer_pending());
SimpleXMLRPC_Client::$failure = 0;
assert(ha_writer_current($cfg, 'reconnected'));
assert(!ha_peer_pending());
ha_writer_invalidate();

SimpleXMLRPC_Client::$bad_version = true;
assert(!ha_writer_current($cfg, 'bad-version'));
assert(ha_writer_cached('bad-version') === null);
file_put_contents($cache, '{invalid');
assert(ha_writer_cached('bad-version') === null);
SimpleXMLRPC_Client::$bad_version = false;
ha_writer_invalidate();
SimpleXMLRPC_Client::$failure = CURLE_COULDNT_CONNECT;
assert(ha_writer_current($cfg, $fp));
$path = ha_writer_path($fp);
$record = json_decode(file_get_contents($path), true);
assert($record['expires'] > time() && $record['expires'] <= time() + HA_OFFLINE_RECHECK);
$record['expires'] = time() - 1;
file_put_contents($path, json_encode($record));
SimpleXMLRPC_Client::$failure = 0;
SimpleXMLRPC_Client::$pending = true;
assert(!ha_writer_current($cfg, $fp));
assert(ha_peer_pending());
$record = json_decode(file_get_contents($path), true);
assert(!$record['ready'] && $record['expires'] > time());
SimpleXMLRPC_Client::$failure = CURLE_COULDNT_CONNECT;
assert(!ha_writer_current($cfg, 'other-epoch'));
SimpleXMLRPC_Client::$failure = 0;
SimpleXMLRPC_Client::$pending = false;
$record['expires'] = time() - 1;
file_put_contents($path, json_encode($record));
assert(ha_writer_current($cfg, $fp));
assert(!ha_peer_pending());
$another = ha_writer_fingerprint('vlan3804-101', $config_file);
assert(ha_writer_current($cfg, $another));
assert(ha_writer_cached($fp) && ha_writer_cached($another));
ha_writer_invalidate();
assert(ha_writer_cached($fp) === null && ha_writer_cached($another) === null);
echo "CARP writer tests passed\n";
