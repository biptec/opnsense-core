<?php

/*
 * Keep os-sso account mappings node-local during native HA Users/Groups sync.
 *
 * Older os-sso releases stamped local OPNsense users inline with sso_owned=1,
 * sso_subject and/or scim_ref. Newer releases keep the same ownership metadata
 * under OPNsense/SSO/accounts/account[@uid] because the core user model drops
 * unknown children when it rewrites a user. Both representations are
 * firewall-local runtime state: the user row, numeric uid, group memberships
 * and AccountStamps record must never become peer-authoritative.
 */

function ha_sync_user_rows($value): array
{
    if (!is_array($value)) {
        return [];
    }
    if (array_is_list($value)) {
        return array_values($value);
    }
    if (count(array_filter(array_keys($value), 'is_int')) === count($value)) {
        return array_values($value);
    }
    return [$value];
}

function ha_sync_user_marker_nonempty($value): bool
{
    if ($value === null || $value === false || $value === '') {
        return false;
    }
    if (!is_scalar($value)) {
        throw new RuntimeException('invalid HA SSO ownership marker');
    }
    return trim((string)$value) !== '';
}

function ha_sync_sso_account_rows(array $config): array
{
    if (!array_key_exists('OPNsense', $config)) {
        return [];
    }
    if (!is_array($config['OPNsense'])) {
        throw new RuntimeException('invalid HA OPNsense config section');
    }
    if (!array_key_exists('SSO', $config['OPNsense'])) {
        return [];
    }
    if (!is_array($config['OPNsense']['SSO'])) {
        throw new RuntimeException('invalid HA SSO config section');
    }
    if (!array_key_exists('accounts', $config['OPNsense']['SSO'])) {
        return [];
    }
    $accounts = $config['OPNsense']['SSO']['accounts'];
    // The configuration parser represents an empty <accounts/> as an empty string.
    if ($accounts === '') {
        return [];
    }
    if (!is_array($accounts)) {
        throw new RuntimeException('invalid HA SSO accounts container');
    }
    if (!array_key_exists('account', $accounts)) {
        return [];
    }
    return ha_sync_user_rows($accounts['account']);
}

function ha_sync_sso_account_uid(array $record): string
{
    $attributes = $record['@attributes'] ?? null;
    if (!is_array($attributes)) {
        throw new RuntimeException('HA SSO account record is missing attributes');
    }
    $uid = trim((string)($attributes['uid'] ?? ''));
    if ($uid === '' || !ctype_digit($uid)) {
        throw new RuntimeException('HA SSO account record has invalid uid');
    }
    return $uid;
}

function ha_sync_sso_account_uids(array $config): array
{
    $uids = [];
    foreach (ha_sync_sso_account_rows($config) as $record) {
        if (!is_array($record)) {
            throw new RuntimeException('invalid HA SSO account record');
        }
        $uid = ha_sync_sso_account_uid($record);
        if (isset($uids[$uid])) {
            throw new RuntimeException('duplicate HA SSO account record uid');
        }
        $uids[$uid] = true;
    }
    return $uids;
}

function ha_sync_user_is_sso_owned(array $user, array $account_uids = []): bool
{
    $owned = $user['sso_owned'] ?? null;
    if (in_array($owned, [1, '1', true, 'yes', 'on'], true)) {
        return true;
    }
    if (
        ha_sync_user_marker_nonempty($user['sso_subject'] ?? null) ||
        ha_sync_user_marker_nonempty($user['scim_ref'] ?? null)
    ) {
        return true;
    }

    $uid = trim((string)($user['uid'] ?? ''));
    return $uid !== '' && isset($account_uids[$uid]);
}

function ha_sync_user_identity(array $user, bool $required = false): array
{
    $name = trim((string)($user['name'] ?? ''));
    $uid = trim((string)($user['uid'] ?? ''));
    if ($required && ($name === '' || $uid === '')) {
        throw new RuntimeException('HA SSO-owned user is missing name or uid');
    }
    return [$name, $uid];
}

function ha_sync_assert_sso_account_ownership_unambiguous(array $users, array $account_uids): void
{
    if ($account_uids === []) {
        return;
    }

    $names_by_uid = [];
    foreach ($users as $user) {
        if (!is_array($user)) {
            throw new RuntimeException('invalid HA user record');
        }
        [$name, $uid] = ha_sync_user_identity($user);
        if ($uid !== '') {
            $names_by_uid[$uid][] = $name;
        }
    }

    foreach ($account_uids as $uid => $_) {
        if (count($names_by_uid[(string)$uid] ?? []) > 1) {
            throw new RuntimeException('HA SSO account record uid is shared by multiple local users');
        }
    }
}

function ha_sync_group_member_uids($members): array
{
    if ($members === null || $members === '' || $members === []) {
        return [];
    }
    if (!is_array($members)) {
        $members = [$members];
    }
    $result = [];
    foreach ($members as $member) {
        if (!is_scalar($member)) {
            throw new RuntimeException('invalid HA group member record');
        }
        foreach (explode(',', (string)$member) as $uid) {
            $uid = trim($uid);
            if ($uid !== '') {
                $result[] = $uid;
            }
        }
    }
    return $result;
}

function ha_sync_filter_group_member_uids(array &$payload, array $excluded_uids): int
{
    if (empty($excluded_uids) || !isset($payload['system']) || !is_array($payload['system']) ||
        !array_key_exists('group', $payload['system'])) {
        return 0;
    }

    $excluded = array_fill_keys(array_map('strval', array_keys($excluded_uids)), true);
    $removed = 0;
    $groups = ha_sync_user_rows($payload['system']['group']);
    foreach ($groups as &$group) {
        if (!is_array($group)) {
            throw new RuntimeException('invalid HA group record');
        }
        if (!array_key_exists('member', $group)) {
            continue;
        }
        $members = [];
        foreach (ha_sync_group_member_uids($group['member']) as $uid) {
            if (isset($excluded[$uid])) {
                ++$removed;
            } else {
                $members[] = $uid;
            }
        }
        $group['member'] = $members;
    }
    unset($group);
    $payload['system']['group'] = $groups;
    return $removed;
}

function ha_sync_filter_sso_account_records(array &$payload): int
{
    $records = ha_sync_sso_account_rows($payload);
    if (!isset($payload['OPNsense']['SSO']['accounts'])) {
        return 0;
    }
    foreach ($records as $record) {
        if (!is_array($record)) {
            throw new RuntimeException('invalid HA SSO account record');
        }
        ha_sync_sso_account_uid($record);
    }

    // The entire accounts subtree is node-local os-sso runtime metadata.
    unset($payload['OPNsense']['SSO']['accounts']);
    return count($records);
}

function ha_sync_preserve_sso_account_records(array &$incoming, array $local): int
{
    if (!isset($incoming['OPNsense']) || !is_array($incoming['OPNsense']) ||
        !array_key_exists('SSO', $incoming['OPNsense'])) {
        return 0;
    }
    if (!is_array($incoming['OPNsense']['SSO'])) {
        throw new RuntimeException('invalid incoming HA SSO config section');
    }

    $records = ha_sync_sso_account_rows($local);
    foreach ($records as $record) {
        if (!is_array($record)) {
            throw new RuntimeException('invalid local HA SSO account record');
        }
        ha_sync_sso_account_uid($record);
    }

    unset($incoming['OPNsense']['SSO']['accounts']);
    if (isset($local['OPNsense']['SSO']['accounts'])) {
        // The entire accounts subtree is node-local; preserve it byte-for-byte in
        // array form rather than merging sender metadata by uid.
        $incoming['OPNsense']['SSO']['accounts'] = $local['OPNsense']['SSO']['accounts'];
    }
    return count($records);
}

function ha_sync_assert_no_user_collision(array $shared_users, array $sso_users): void
{
    $local_names = [];
    $local_uids = [];
    foreach ($sso_users as $user) {
        if (!is_array($user)) {
            throw new RuntimeException('invalid HA SSO-owned user record');
        }
        [$name, $uid] = ha_sync_user_identity($user, true);
        $local_names[$name] = true;
        $local_uids[$uid] = true;
    }

    foreach ($shared_users as $user) {
        if (!is_array($user)) {
            throw new RuntimeException('invalid HA shared user record');
        }
        [$name, $uid] = ha_sync_user_identity($user);
        if (($name !== '' && isset($local_names[$name])) || ($uid !== '' && isset($local_uids[$uid]))) {
            throw new RuntimeException('HA shared user collides with node-local SSO user name or uid');
        }
    }
}

/**
 * Remove sender-local SSO users, numeric group references and AccountStamps records.
 *
 * $ownership is the live local config when the copied payload does not contain
 * OPNsense/SSO/accounts (the normal native Users/Groups sync shape). When omitted,
 * account ownership is read from the payload itself, which also makes mixed/stale
 * payloads fail closed.
 *
 * The payload is a copied transport structure, never the live config.
 * Returns counts for logging/tests.
 */
function ha_sync_filter_sso_users(array &$payload, ?array $ownership = null): array
{
    $ownership = $ownership ?? $payload;
    $account_uids = ha_sync_sso_account_uids($ownership);
    $account_records = ha_sync_filter_sso_account_records($payload);

    if (!isset($payload['system']) || !is_array($payload['system']) ||
        !array_key_exists('user', $payload['system'])) {
        return ['users' => 0, 'group_refs' => 0, 'account_records' => $account_records];
    }

    $users = ha_sync_user_rows($payload['system']['user']);
    ha_sync_assert_sso_account_ownership_unambiguous($users, $account_uids);

    $shared = [];
    $local = [];
    $local_uids = [];
    foreach ($users as $user) {
        if (!is_array($user)) {
            throw new RuntimeException('invalid HA user record');
        }
        if (ha_sync_user_is_sso_owned($user, $account_uids)) {
            [, $uid] = ha_sync_user_identity($user, true);
            $local[] = $user;
            $local_uids[$uid] = true;
        } else {
            $shared[] = $user;
        }
    }

    // Ambiguous uid/name ownership would make numeric group references unsafe.
    ha_sync_assert_no_user_collision($shared, $local);
    $payload['system']['user'] = $shared;
    $refs = ha_sync_filter_group_member_uids($payload, $local_uids);

    return ['users' => count($local), 'group_refs' => $refs, 'account_records' => $account_records];
}

function ha_sync_local_sso_group_memberships(array $config, array $local_uids): array
{
    $memberships = [];
    if (empty($local_uids) || !isset($config['system']) || !is_array($config['system']) ||
        !array_key_exists('group', $config['system'])) {
        return $memberships;
    }

    foreach (ha_sync_user_rows($config['system']['group']) as $group) {
        if (!is_array($group)) {
            throw new RuntimeException('invalid local HA group record');
        }
        $name = trim((string)($group['name'] ?? ''));
        if ($name === '') {
            continue;
        }
        foreach (ha_sync_group_member_uids($group['member'] ?? []) as $uid) {
            if (isset($local_uids[$uid])) {
                $memberships[$name][$uid] = $uid;
            }
        }
    }
    return $memberships;
}

/**
 * Sanitize a received Users/Groups and/or OPNsense.SSO payload, then re-inject
 * receiver-local SSO users, memberships and AccountStamps records. Shared
 * users/groups and synchronized SSO settings remain sender authoritative.
 */
function ha_sync_prepare_sso_users_receiver(array &$incoming, array $local): array
{
    $has_user_scope = isset($incoming['system']) && is_array($incoming['system']) &&
        (array_key_exists('user', $incoming['system']) || array_key_exists('group', $incoming['system']));
    $has_sso_scope = isset($incoming['OPNsense']) && is_array($incoming['OPNsense']) &&
        array_key_exists('SSO', $incoming['OPNsense']);

    if (!$has_user_scope && !$has_sso_scope) {
        return [
            'sender_users' => 0,
            'sender_group_refs' => 0,
            'sender_account_records' => 0,
            'local_users' => 0,
            'local_group_refs' => 0,
            'local_account_records' => 0,
        ];
    }

    // Defense in depth for stale/mixed senders: never accept their SSO rows or
    // AccountStamps records. The copied incoming payload is the ownership source
    // here, so a new-style record can classify its corresponding user before the
    // record itself is removed.
    $filtered = ha_sync_filter_sso_users($incoming);

    $local_sso = [];
    $local_uids = [];
    $local_users = ha_sync_user_rows($local['system']['user'] ?? []);
    $local_account_uids = ha_sync_sso_account_uids($local);
    ha_sync_assert_sso_account_ownership_unambiguous($local_users, $local_account_uids);
    foreach ($local_users as $user) {
        if (!is_array($user)) {
            throw new RuntimeException('invalid local HA user record');
        }
        if (ha_sync_user_is_sso_owned($user, $local_account_uids)) {
            [, $uid] = ha_sync_user_identity($user, true);
            $local_sso[] = $user;
            $local_uids[$uid] = true;
        }
    }

    $preserved_refs = 0;
    if ($has_user_scope) {
        $incoming_shared = ha_sync_user_rows($incoming['system']['user'] ?? []);
        ha_sync_assert_no_user_collision($incoming_shared, $local_sso);

        $memberships = ha_sync_local_sso_group_memberships($local, $local_uids);
        // Incoming shared group membership must not accidentally claim a local
        // SSO uid. Re-add only the receiver's pre-sync memberships below.
        ha_sync_filter_group_member_uids($incoming, $local_uids);

        if (array_key_exists('user', $incoming['system'])) {
            $incoming['system']['user'] = array_merge($incoming_shared, $local_sso);
        }

        if (array_key_exists('group', $incoming['system'])) {
            $groups = ha_sync_user_rows($incoming['system']['group']);
            foreach ($groups as &$group) {
                if (!is_array($group)) {
                    throw new RuntimeException('invalid incoming HA group record');
                }
                $name = trim((string)($group['name'] ?? ''));
                if ($name === '' || empty($memberships[$name])) {
                    continue;
                }
                $members = ha_sync_group_member_uids($group['member'] ?? []);
                $seen = array_fill_keys($members, true);
                foreach (array_values($memberships[$name]) as $uid) {
                    if (!isset($seen[$uid])) {
                        $members[] = $uid;
                        $seen[$uid] = true;
                        ++$preserved_refs;
                    }
                }
                $group['member'] = $members;
            }
            unset($group);
            $incoming['system']['group'] = $groups;
        }
    }

    // OPNsense.SSO settings/profiles may be synchronized as a separate native HA
    // item. Its accounts subtree is node-local and must be replaced with this
    // receiver's exact records before generic merge.
    $preserved_records = ha_sync_preserve_sso_account_records($incoming, $local);

    return [
        'sender_users' => $filtered['users'],
        'sender_group_refs' => $filtered['group_refs'],
        'sender_account_records' => $filtered['account_records'],
        'local_users' => $has_user_scope ? count($local_sso) : 0,
        'local_group_refs' => $preserved_refs,
        'local_account_records' => $preserved_records,
    ];
}
