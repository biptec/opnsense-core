<?php
/**
 * Issue #255: os-sso account mappings are node-local across native HA
 * Users/Groups synchronization. Pure config fixtures; no network/router.
 */
require_once __DIR__ . '/../src/etc/inc/ha_sync_user_guard.inc';

function check_same($want, $actual, string $description): void
{
    if ($want !== $actual) {
        fwrite(STDERR, "FAIL: {$description}\n");
        fwrite(STDERR, "expected " . var_export($want, true) . "\n");
        fwrite(STDERR, "actual " . var_export($actual, true) . "\n");
        exit(1);
    }
}

function check_throws(callable $callable, string $description): void
{
    try {
        $callable();
    } catch (RuntimeException $error) {
        return;
    }
    fwrite(STDERR, "FAIL: {$description}: RuntimeException expected\n");
    exit(1);
}

function user(string $name, string $uid, array $extra = []): array
{
    return array_merge(['name' => $name, 'uid' => $uid], $extra);
}

function group(string $name, array $members): array
{
    return ['name' => $name, 'gid' => (string)(2000 + strlen($name)), 'member' => $members];
}

// Sender: ordinary shared accounts remain authoritative; all SSO-owned rows
// and every numeric reference to their local uids disappear from the payload.
$sender = [
    'system' => [
        'user' => [
            user('sysops', '1001'),
            user('router-hasync', '1002'),
            user('alice-etna', '2001', ['sso_owned' => '1', 'sso_subject' => 'freeipa|alice']),
            user('bob-etna', '2002', ['sso_subject' => 'freeipa|bob']),
            user('scim-etna', '2003', ['scim_ref' => 'users/abc']),
        ],
        'group' => [
            group('admins', ['1001', '2001', '1002']),
            group('operators', ['2002,1001', '2003']),
            group('shared-only', ['1002']),
        ],
    ],
];
$sender_result = ha_sync_filter_sso_users($sender);
check_same(['users' => 3, 'group_refs' => 3], $sender_result, 'sender exclusion counts');
check_same([
    user('sysops', '1001'),
    user('router-hasync', '1002'),
], $sender['system']['user'], 'sender exports shared users only');
check_same(['1001', '1002'], $sender['system']['group'][0]['member'], 'sender removes SSO uid from admins');
check_same(['1001'], $sender['system']['group'][1]['member'], 'sender removes SSO uids from mixed member values');
check_same(['1002'], $sender['system']['group'][2]['member'], 'shared group membership unchanged');

$sender_collision = [
    'system' => [
        'user' => [
            user('shared', '5000'),
            user('local-sso', '5000', ['sso_owned' => '1']),
        ],
        'group' => [],
    ],
];
check_throws(fn() => ha_sync_filter_sso_users($sender_collision), 'sender ambiguous uid ownership fails closed');

// Receiver: filter a stale/mixed sender SSO row, preserve the receiver's exact
// SSO user records, preserve only its local memberships in shared groups, and
// strip incoming references that happen to equal receiver-local uids.
$local = [
    'system' => [
        'user' => [
            user('sysops', '1001', ['descr' => 'old local copy']),
            user('alice-rigi', '3001', [
                'sso_owned' => '1',
                'sso_subject' => 'freeipa|alice',
                'descr' => 'receiver-local mapping',
            ]),
            user('bob-rigi', '3002', ['scim_ref' => 'users/rigi-bob']),
        ],
        'group' => [
            group('admins', ['1001', '3001']),
            group('operators', ['3002']),
            group('receiver-obsolete', ['3001']),
        ],
    ],
];
$incoming = [
    'system' => [
        'user' => [
            user('sysops', '1001', ['descr' => 'sender authoritative']),
            user('router-hasync', '1002'),
            user('alice-etna', '4001', ['sso_owned' => '1', 'sso_subject' => 'freeipa|alice']),
        ],
        'group' => [
            group('admins', ['1001', '4001', '3001']),
            group('operators', ['4001']),
            group('shared-only', ['1002']),
        ],
    ],
];
$result = ha_sync_prepare_sso_users_receiver($incoming, $local);
check_same(1, $result['sender_users'], 'receiver filters stale sender SSO row');
check_same(2, $result['sender_group_refs'], 'receiver filters stale sender SSO refs');
check_same(2, $result['local_users'], 'receiver preserves its local SSO users');
check_same(2, $result['local_group_refs'], 'receiver restores its own SSO memberships');
check_same([
    user('sysops', '1001', ['descr' => 'sender authoritative']),
    user('router-hasync', '1002'),
    $local['system']['user'][1],
    $local['system']['user'][2],
], $incoming['system']['user'], 'receiver shared users update while local SSO records survive');
check_same(['1001', '3001'], $incoming['system']['group'][0]['member'], 'receiver admins membership uses local SSO uid');
check_same(['3002'], $incoming['system']['group'][1]['member'], 'receiver operator local membership survives');
check_same(['1002'], $incoming['system']['group'][2]['member'], 'receiver shared membership survives');
check_same(['admins', 'operators', 'shared-only'], array_column($incoming['system']['group'], 'name'),
    'sender remains authoritative for group existence');

// Running the same receiver transform again is stable.
$repeat = $incoming;
ha_sync_prepare_sso_users_receiver($repeat, $local);
check_same($incoming, $repeat, 'receiver guard is idempotent');

// Name and uid ownership collisions fail before generic merge/write_config.
$name_collision = [
    'system' => [
        'user' => [user('alice-rigi', '9001')],
        'group' => [],
    ],
];
check_throws(
    fn() => ha_sync_prepare_sso_users_receiver($name_collision, $local),
    'incoming shared name colliding with receiver SSO user fails closed'
);
$uid_collision = [
    'system' => [
        'user' => [user('different-shared-name', '3001')],
        'group' => [],
    ],
];
check_throws(
    fn() => ha_sync_prepare_sso_users_receiver($uid_collision, $local),
    'incoming shared uid colliding with receiver SSO user fails closed'
);

// Unrelated payloads are untouched.
$routes = ['staticroutes' => ['route' => [['network' => '203.0.113.0/24']]]];
$before = $routes;
check_same(
    ['sender_users' => 0, 'sender_group_refs' => 0, 'local_users' => 0, 'local_group_refs' => 0],
    ha_sync_prepare_sso_users_receiver($routes, $local),
    'unrelated receiver payload has zero user work'
);
check_same($before, $routes, 'unrelated receiver payload unchanged');

echo "HA_SSO_USER_GUARD_PASS sender_filtered=3 receiver_preserved=2 collisions=2\n";
