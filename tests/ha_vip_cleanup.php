<?php

require_once __DIR__ . '/../src/etc/inc/xmlrpc/legacy.inc';

$alias = ['interface' => 'ep_test', 'mode' => 'ipalias', 'vhid' => '104', 'subnet' => '2001:db8::1', 'advskew' => '0'];
$carp = ['interface' => 'ep_test', 'mode' => 'carp', 'vhid' => '104', 'subnet' => '192.0.2.1', 'vmac' => ''];
$old = ['alias' => $alias, 'carp' => $carp];
$updated = [
    array_replace($alias, ['advskew' => '200', 'subnet' => '2001:0db8::1']),
    array_replace($carp, ['vmac' => '02:00:00:00:00:01']),
];
if (ha_xmlrpc_obsolete_vips($old, $updated) !== []) {
    throw new Exception('A skew or VMAC update must not remove an active address');
}
if (ha_xmlrpc_obsolete_vips($old, [array_replace($carp, ['vhid' => '105'])]) !== ['alias' => $alias]) {
    throw new Exception('Only the removed alias should be torn down');
}
if (ha_xmlrpc_obsolete_vips($old, [
    array_replace($alias, ['interface' => 'ep_other']),
    array_replace($carp, ['subnet' => '192.0.2.2']),
]) !== $old) {
    throw new Exception('Moved and renumbered addresses must be removed');
}
echo "VIP cleanup passed\n";

$alias['subnet_bits'] = '128';
$config = ['virtualip' => ['vip' => [$alias]]];
$incoming = ['virtualip' => ['vip' => [array_replace($alias, ['advskew' => '200'])]]];
ha_xmlrpc_apply_receiver_carp_skew($incoming, $config);
if ($incoming !== $config) {
    throw new Exception('Reverse synchronization must not change the priority of a local alias');
}
