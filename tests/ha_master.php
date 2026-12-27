<?php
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
    public static $failure = 0;
    public static $pending = false;
    public int $curl_error_code = 0;

    public function __construct(string $url, int $timeout)
    {
        assert($url === 'https://192.0.2.2:443/xmlrpc.php');
        assert($timeout === 1);
    }
    public function setCredentials(string $user, string $password): void
    {
        assert($user === 'sync' && $password === 'test');
    }
    public function query(string $method): bool
    {
        assert($method === 'opnsense.hasync_pending');
        $this->curl_error_code = self::$failure;
        return !$this->curl_error_code;
    }
    public function getResponse()
    {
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
assert(!ha_writer_current([]));
$cfg = ['hasync' => ['pfsyncpeerip' => '192.0.2.2', 'username' => 'sync', 'password' => 'test']];
assert(ha_writer_current($cfg));
SimpleXMLRPC_Client::$pending = true;
assert(!ha_writer_current($cfg));
assert(TestBackend::$requests === 1);
SimpleXMLRPC_Client::$pending = 'Authentication failed';
assert(!ha_writer_current($cfg));
SimpleXMLRPC_Client::$failure = CURLE_COULDNT_CONNECT;
assert(ha_writer_current($cfg));
SimpleXMLRPC_Client::$failure = CURLE_OPERATION_TIMEDOUT;
assert(ha_writer_current($cfg));
SimpleXMLRPC_Client::$failure = CURLE_SSL_CONNECT_ERROR;
assert(!ha_writer_current($cfg));
echo "CARP writer tests passed\n";
