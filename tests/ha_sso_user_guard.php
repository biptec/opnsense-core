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

$empty_accounts = ['OPNsense' => ['SSO' => ['accounts' => '']]];
check_same([], ha_sync_sso_account_uids($empty_accounts), 'empty XML accounts element has no owners');
foreach ([null, false, 0, '0', 'not-an-account'] as $malformed) {
    check_throws(
        fn() => ha_sync_sso_account_uids(['OPNsense' => ['SSO' => ['accounts' => $malformed]]]),
        'reject malformed account containers'
    );
}

function user(string $name, string $uid, array $extra = []): array
{
    return array_merge(['name' => $name, 'uid' => $uid], $extra);
}

function group(string $name, array $members): array
{
    return ['name' => $name, 'gid' => (string)(2000 + strlen($name)), 'member' => $members];
}

function sso_account(string $uid, array $stamps = ['sso_owned' => '1']): array
{
    return array_merge(['@attributes' => ['uid' => $uid]], $stamps);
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
check_same(['users' => 3, 'group_refs' => 3, 'account_records' => 0], $sender_result, 'sender exclusion counts');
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

// New os-sso AccountStamps representation: a user with no inline markers is
// still node-local when OPNsense/SSO/accounts owns its uid. Sender-side user
// filtering uses the live config even when the ordinary Users/Groups transport
// does not carry the OPNsense.SSO subtree.
$account_stamp_sender_live = [
    'system' => [
        'user' => [
            user('sysops', '1001'),
            user('alice-etna-new', '5001'),
        ],
        'group' => [
            group('admins', ['1001', '5001']),
        ],
    ],
    'OPNsense' => [
        'SSO' => [
            'settings' => ['enabled' => '1'],
            'accounts' => [
                'account' => sso_account('5001', [
                    'sso_owned' => '1',
                    'sso_subject' => 'keycloak|alice-new',
                ]),
            ],
        ],
    ],
];
$account_stamp_sender_payload = [
    'system' => $account_stamp_sender_live['system'],
];
$account_stamp_sender_result = ha_sync_filter_sso_users(
    $account_stamp_sender_payload,
    $account_stamp_sender_live
);
check_same(
    ['users' => 1, 'group_refs' => 1, 'account_records' => 0],
    $account_stamp_sender_result,
    'sender uses live AccountStamps ownership outside Users/Groups payload'
);
check_same(
    [user('sysops', '1001')],
    $account_stamp_sender_payload['system']['user'],
    'new-style sender SSO user excluded without inline marker'
);
check_same(
    ['1001'],
    $account_stamp_sender_payload['system']['group'][0]['member'],
    'new-style sender SSO membership excluded'
);

// If OPNsense.SSO itself is synchronized in the same HA operation, sender-local
// account metadata must not become peer-authoritative, while settings stay.
$account_stamp_sender_sso_payload = $account_stamp_sender_live;
$account_stamp_sender_sso_result = ha_sync_filter_sso_users(
    $account_stamp_sender_sso_payload,
    $account_stamp_sender_live
);
check_same(
    ['users' => 1, 'group_refs' => 1, 'account_records' => 1],
    $account_stamp_sender_sso_result,
    'sender excludes new-style SSO user, membership and account record'
);
check_same(
    ['enabled' => '1'],
    $account_stamp_sender_sso_payload['OPNsense']['SSO']['settings'],
    'sender keeps synchronized SSO settings'
);
check_same(
    false,
    array_key_exists('accounts', $account_stamp_sender_sso_payload['OPNsense']['SSO']),
    'sender removes node-local AccountStamps subtree from SSO payload'
);

// A record keyed by an already-shared uid is intrinsically ambiguous. Fail
// closed instead of guessing which of the duplicate users the record owns.
$account_stamp_collision_live = [
    'system' => [
        'user' => [
            user('router-hasync', '5100'),
            user('legacy-sso-shadow', '5100'),
        ],
        'group' => [],
    ],
    'OPNsense' => [
        'SSO' => [
            'accounts' => [
                'account' => sso_account('5100', ['sso_owned' => '1']),
            ],
        ],
    ],
];
$account_stamp_collision_payload = ['system' => $account_stamp_collision_live['system']];
check_throws(
    fn() => ha_sync_filter_sso_users($account_stamp_collision_payload, $account_stamp_collision_live),
    'AccountStamps uid shared by multiple local users fails closed'
);

// Receiver-side new-style mapping: stale sender account metadata is removed,
// the receiver's own user/membership/record survive, and sender SSO settings
// remain authoritative.
$new_style_local = [
    'system' => [
        'user' => [
            user('sysops', '1001'),
            user('alice-rigi-new', '6001', ['descr' => 'receiver new-style mapping']),
        ],
        'group' => [
            group('admins', ['1001', '6001']),
        ],
    ],
    'OPNsense' => [
        'SSO' => [
            'settings' => ['provider' => 'receiver-old'],
            'accounts' => [
                'account' => sso_account('6001', [
                    'sso_owned' => '1',
                    'sso_subject' => 'keycloak|alice-new',
                ]),
            ],
        ],
    ],
];
$new_style_incoming = [
    'system' => [
        'user' => [
            user('sysops', '1001', ['descr' => 'sender authoritative']),
            user('alice-etna-new', '7001'),
        ],
        'group' => [
            group('admins', ['1001', '7001', '6001']),
        ],
    ],
    'OPNsense' => [
        'SSO' => [
            'settings' => ['provider' => 'sender-new'],
            'accounts' => [
                'account' => sso_account('7001', [
                    'sso_owned' => '1',
                    'sso_subject' => 'keycloak|alice-new',
                ]),
            ],
        ],
    ],
];
$new_style_result = ha_sync_prepare_sso_users_receiver($new_style_incoming, $new_style_local);
check_same(1, $new_style_result['sender_users'], 'receiver filters new-style sender SSO row');
check_same(1, $new_style_result['sender_group_refs'], 'receiver filters new-style sender SSO membership');
check_same(1, $new_style_result['sender_account_records'], 'receiver filters sender AccountStamps record');
check_same(1, $new_style_result['local_users'], 'receiver preserves new-style local SSO user');
check_same(1, $new_style_result['local_group_refs'], 'receiver preserves new-style local SSO membership');
check_same(1, $new_style_result['local_account_records'], 'receiver preserves local AccountStamps record');
check_same(
    [
        user('sysops', '1001', ['descr' => 'sender authoritative']),
        $new_style_local['system']['user'][1],
    ],
    $new_style_incoming['system']['user'],
    'receiver keeps sender shared row and local new-style SSO row'
);
check_same(
    ['1001', '6001'],
    $new_style_incoming['system']['group'][0]['member'],
    'receiver restores only its local new-style SSO membership'
);
check_same(
    ['provider' => 'sender-new'],
    $new_style_incoming['OPNsense']['SSO']['settings'],
    'receiver keeps sender-authoritative SSO settings'
);
check_same(
    $new_style_local['OPNsense']['SSO']['accounts'],
    $new_style_incoming['OPNsense']['SSO']['accounts'],
    'receiver replaces sender AccountStamps with local records'
);

$new_style_repeat = $new_style_incoming;
ha_sync_prepare_sso_users_receiver($new_style_repeat, $new_style_local);
check_same($new_style_incoming, $new_style_repeat, 'new-style receiver guard is idempotent');

// The plugin may synchronize OPNsense.SSO as its own HA item without the
// Users/Groups section. That path must still discard sender account metadata and
// preserve receiver-local records without inventing user/group work.
$sso_only = [
    'OPNsense' => [
        'SSO' => [
            'settings' => ['provider' => 'sender-only'],
            'accounts' => [
                'account' => sso_account('7001', ['sso_owned' => '1']),
            ],
        ],
    ],
];
$sso_only_result = ha_sync_prepare_sso_users_receiver($sso_only, $new_style_local);
check_same(0, $sso_only_result['sender_users'], 'SSO-only sync has no sender user rows');
check_same(1, $sso_only_result['sender_account_records'], 'SSO-only sync filters sender account record');
check_same(0, $sso_only_result['local_users'], 'SSO-only sync does not report user preservation');
check_same(1, $sso_only_result['local_account_records'], 'SSO-only sync preserves local account record');
check_same(['provider' => 'sender-only'], $sso_only['OPNsense']['SSO']['settings'],
    'SSO-only sync keeps sender settings');
check_same($new_style_local['OPNsense']['SSO']['accounts'], $sso_only['OPNsense']['SSO']['accounts'],
    'SSO-only sync restores local AccountStamps subtree');

// Unrelated payloads are untouched.
$routes = ['staticroutes' => ['route' => [['network' => '203.0.113.0/24']]]];
$before = $routes;
check_same(
    [
        'sender_users' => 0,
        'sender_group_refs' => 0,
        'sender_account_records' => 0,
        'local_users' => 0,
        'local_group_refs' => 0,
        'local_account_records' => 0,
    ],
    ha_sync_prepare_sso_users_receiver($routes, $local),
    'unrelated receiver payload has zero user work'
);
check_same($before, $routes, 'unrelated receiver payload unchanged');

echo "HA_SSO_USER_GUARD_PASS sender_filtered=3 receiver_preserved=2 collisions=2\n";
