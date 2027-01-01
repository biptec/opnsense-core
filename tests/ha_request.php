<?php
require_once __DIR__ . '/../src/etc/inc/ha_request.inc';

$ha = ['pfsyncpeerip' => '192.0.2.2', 'username' => 'router-hasync', 'password' => 'example'];
assert(ha_request_authorized($ha, '192.0.2.2', 'router-hasync'));
assert(!ha_request_authorized($ha, '192.0.2.3', 'router-hasync'));
assert(!ha_request_authorized($ha, '192.0.2.2', 'other'));
assert(!ha_request_authorized([], '', ''));
assert(ha_request_peer($ha) === '192.0.2.2');
$lines = ['  carp: MASTER vhid 103 advbase 1', '  carp: MASTER vhid 101 advbase 1'];
assert(ha_request_vhids($lines, 'MASTER') === [101, 103]);
assert(ha_request_vhids($lines, 'BACKUP') === []);
$lines[] = '  carp: BACKUP vhid 104 advbase 1';
assert(ha_request_vhids($lines, 'MASTER') === []);
assert(ha_request_vhids($lines, 'BACKUP') === []);
assert(ha_request_vhids([], 'MASTER') === []);
foreach (['users', 'virtualip', 'raw', 'https://other.invalid/', ''] as $mode) {
    try {
        ha_request_push($mode, $ha);
        throw new RuntimeException('unexpected accepted request');
    } catch (InvalidArgumentException $expected) {
    }
}
foreach (['network', 'tls'] as $mode) {
    try {
        ha_request_push($mode, $ha);
        throw new RuntimeException('missing sync items must block bootstrap');
    } catch (RuntimeException $error) {
        assert($error->getMessage() === 'required HA sections are disabled');
    }
}
require_once __DIR__ . '/../src/etc/inc/XMLRPC_Client.inc';
$client = new SimpleXMLRPC_Client('https://192.0.2.1:443/xmlrpc.php');
$connection = new ReflectionProperty($client, 'connected');
foreach ([CURLE_COULDNT_CONNECT, CURLE_OPERATION_TIMEDOUT, CURLE_SSL_CONNECT_ERROR] as $error) {
    $client->curl_error_code = $error;
    $connection->setValue($client, false);
    assert($client->peerUnreachable() === ($error !== CURLE_SSL_CONNECT_ERROR));
    $connection->setValue($client, true);
    assert(!$client->peerUnreachable());
}
$message = new ReflectionProperty($client, 'message');
assert(!$client->methodNotFound());
foreach ([[-32601, 'fault', true], [-32602, 'fault', false], [401, 'fault', false], [-32601, 'methodResponse', false]] as [$code, $type, $expected]) {
    $message->setValue($client, (object)['messageType' => $type, 'faultCode' => $code]);
    assert($client->methodNotFound() === $expected);
}
echo "HA peer request tests passed\n";
