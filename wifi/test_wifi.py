import copy
import runpy
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import dbus


update = runpy.run_path(str(Path(__file__).with_name("adcp-wifi.py")))["update"]


class WifiTest(unittest.TestCase):
    def setUp(self):
        self.connection = Mock()
        self.settings = {
            "connection": {"uuid": "first", "type": "802-11-wireless", "id": "Office"},
            "802-11-wireless-security": {"key-mgmt": "wpa-eap"},
            "802-1x": {"identity": "Alice", "eap": ["peap"], "phase2-auth": "mschapv2"},
            "ipv4": {"route-table": 100},
        }
        self.request = {"uuid": "first", "user": "alice", "domain": "corp.example"}
        self.profiles = {"first": "Office"}
        self.lookup = Mock(return_value=(self.connection, 17, self.settings))
        replace = patch.dict(update.__globals__, lookup=self.lookup)
        replace.start()
        self.addCleanup(replace.stop)

    def send(self):
        return update(self.request, self.profiles, None)

    def test_bind_only_then_update_password(self):
        self.assertEqual(self.send(), "ok")
        self.connection.Update2.assert_not_called()
        expected = copy.deepcopy(self.settings)
        self.request["password"] = "合成密码 '$% &"
        expected["802-1x"]["password"] = self.request["password"]
        self.assertEqual(self.send(), "ok")
        self.connection.Update2.assert_called_once_with(
            expected, 0x41, {"version-id": dbus.UInt64(17)}, timeout=5
        )

    def test_refuse_wrong_profile_or_identity(self):
        self.request["password"] = "synthetic"
        self.request["uuid"] = "other"
        self.assertEqual(self.send(), "profile")
        self.lookup.assert_not_called()
        self.request["uuid"] = "first"
        for identity in ("bob", "Alice@unrelated.example", "other\\alice"):
            self.settings["802-1x"]["identity"] = identity
            self.assertEqual(self.send(), "identity")
        self.settings["802-1x"]["identity"] = "alice@corp.example"
        self.settings["802-1x"]["password-flags"] = 2
        self.assertEqual(self.send(), "profile")
        self.settings["802-1x"]["password-flags"] = 0
        self.settings["802-1x"]["eap"] = ["tls"]
        self.assertEqual(self.send(), "profile")
        self.connection.Update2.assert_not_called()


if __name__ == "__main__":
    unittest.main()
