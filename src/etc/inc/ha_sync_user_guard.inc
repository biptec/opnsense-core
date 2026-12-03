<?php

/*
 * Keep os-sso account mappings node-local during native HA Users/Groups sync.
 *
 * The os-sso plugin stamps local OPNsense users with sso_owned=1,
 * sso_subject and/or scim_ref. Their numeric uid and group membership are
 * firewall-local runtime state and must never become peer-authoritative.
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

function ha_sync_user_is_sso_owned(array $user): bool
{
    $owned = $user['sso_owned'] ?? null;
    if (in_array($owned, [1, '1', true, 'yes', 'on'], true)) {
        return true;
    }
    return ha_sync_user_marker_nonempty($user['sso_subject'] ?? null) ||
        ha_sync_user_marker_nonempty($user['scim_ref'] ?? null);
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
 * Remove sender-local SSO users and their numeric group membership references.
 *
 * The payload is a copied transport structure, never the live config.
 * Returns counts for logging/tests.
 */
function ha_sync_filter_sso_users(array &$payload): array
{
    if (!isset($payload['system']) || !is_array($payload['system']) ||
        !array_key_exists('user', $payload['system'])) {
        return ['users' => 0, 'group_refs' => 0];
    }

    $shared = [];
    $local = [];
    $local_uids = [];
    foreach (ha_sync_user_rows($payload['system']['user']) as $user) {
        if (!is_array($user)) {
            throw new RuntimeException('invalid HA user record');
        }
        if (ha_sync_user_is_sso_owned($user)) {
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

    return ['users' => count($local), 'group_refs' => $refs];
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
 * Sanitize a received Users/Groups payload, then re-inject receiver-local SSO
 * users and only their receiver-local memberships. Shared users/groups remain
 * sender authoritative.
 */
function ha_sync_prepare_sso_users_receiver(array &$incoming, array $local): array
{
    if (!isset($incoming['system']) || !is_array($incoming['system']) ||
        (!array_key_exists('user', $incoming['system']) && !array_key_exists('group', $incoming['system']))) {
        return ['sender_users' => 0, 'sender_group_refs' => 0, 'local_users' => 0, 'local_group_refs' => 0];
    }

    // Defense in depth for stale/mixed senders: never accept their SSO rows.
    $filtered = ha_sync_filter_sso_users($incoming);

    $local_sso = [];
    $local_uids = [];
    foreach (ha_sync_user_rows($local['system']['user'] ?? []) as $user) {
        if (!is_array($user)) {
            throw new RuntimeException('invalid local HA user record');
        }
        if (ha_sync_user_is_sso_owned($user)) {
            [, $uid] = ha_sync_user_identity($user, true);
            $local_sso[] = $user;
            $local_uids[$uid] = true;
        }
    }

    $incoming_shared = ha_sync_user_rows($incoming['system']['user'] ?? []);
    ha_sync_assert_no_user_collision($incoming_shared, $local_sso);

    $memberships = ha_sync_local_sso_group_memberships($local, $local_uids);
    // Incoming shared group membership must not accidentally claim a local SSO
    // uid. Re-add only the receiver's pre-sync memberships below.
    ha_sync_filter_group_member_uids($incoming, $local_uids);

    if (array_key_exists('user', $incoming['system'])) {
        $incoming['system']['user'] = array_merge($incoming_shared, $local_sso);
    }

    $preserved_refs = 0;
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

    return [
        'sender_users' => $filtered['users'],
        'sender_group_refs' => $filtered['group_refs'],
        'local_users' => count($local_sso),
        'local_group_refs' => $preserved_refs,
    ];
}
