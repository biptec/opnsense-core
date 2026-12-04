#!/usr/bin/env python3
"""Source-contract coverage for issue #255 HA SSO user ownership guard."""
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"


class HASsoUserGuardContract(unittest.TestCase):
    def test_sender_filters_copied_users_payload_before_xmlrpc(self):
        rc = (SRC / "etc/rc.filter_synchronize").read_text()
        self.assertIn('require_once(__DIR__ . "/inc/ha_sync_user_guard.inc")', rc)
        remove_pos = rc.index("remove_nosync($transport_data)")
        guard_pos = rc.index("ha_sync_filter_sso_users($transport_data, $config)")
        query_pos = rc.index("$client->query('opnsense.restore_config_section'")
        self.assertLess(remove_pos, guard_pos)
        self.assertLess(guard_pos, query_pos)
        self.assertIn("node-local SSO users", rc)

    def test_receiver_guard_runs_before_generic_merge_and_write(self):
        legacy = (SRC / "etc/inc/xmlrpc/legacy.inc").read_text()
        self.assertIn('require_once(__DIR__ . "/../ha_sync_user_guard.inc")', legacy)
        function = legacy.split("function restore_config_section_xmlrpc", 1)[1]
        guard_pos = function.index("ha_sync_prepare_sso_users_receiver($new_config, $config)")
        merge_pos = function.index("merge_config_attributes($new_config, $config)")
        write_pos = function.index("write_config(")
        self.assertLess(guard_pos, merge_pos)
        self.assertLess(guard_pos, write_pos)

    def test_guard_contract_covers_all_sso_markers_and_collisions(self):
        guard = (SRC / "etc/inc/ha_sync_user_guard.inc").read_text()
        for marker in ("sso_owned", "sso_subject", "scim_ref"):
            self.assertIn(marker, guard)
        self.assertIn("HA shared user collides with node-local SSO user name or uid", guard)
        self.assertIn("ha_sync_filter_group_member_uids", guard)
        self.assertIn("ha_sync_local_sso_group_memberships", guard)
        self.assertIn("array_merge($incoming_shared, $local_sso)", guard)

    def test_guard_understands_new_account_stamps_storage(self):
        guard = (SRC / "etc/inc/ha_sync_user_guard.inc").read_text()
        rc = (SRC / "etc/rc.filter_synchronize").read_text()
        legacy = (SRC / "etc/inc/xmlrpc/legacy.inc").read_text()
        self.assertIn("OPNsense", guard)
        self.assertIn("accounts", guard)
        self.assertIn("@attributes", guard)
        self.assertIn("ha_sync_sso_account_uids", guard)
        self.assertIn("ha_sync_assert_sso_account_ownership_unambiguous", guard)
        self.assertIn("ha_sync_filter_sso_account_records", guard)
        self.assertIn("ha_sync_preserve_sso_account_records", guard)
        self.assertIn("account_records", guard)
        self.assertIn("ha_sync_filter_sso_users($transport_data, $config)", rc)
        self.assertIn("sender_account_records", legacy)
        self.assertIn("local_account_records", legacy)


if __name__ == "__main__":
    unittest.main()
