import os
import stat
import subprocess
import tempfile
import unittest
from unittest.mock import MagicMock, patch

import device_agent


class FakeCompleted:
    def __init__(self, stdout="", stderr="", returncode=0):
        self.stdout = stdout
        self.stderr = stderr
        self.returncode = returncode


class TestDeviceAgentCloud(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def _make_prov(self):
        with patch.object(device_agent, "find_tool", side_effect=lambda name, *a, **kw: "/usr/bin/" + name):
            return device_agent.Provisioner(self.tmp.name, "test-avd", 5, lambda m: None, start_adb=False)

    def test_parse_ssh_command_vsphone_and_rejection(self):
        cmd = "ssh -oStrictHostKeyChecking=accept-new s@129.227.134.130 -p 1824 -L 63831:localhost:1 -Nf adb connect localhost:63831"
        got = device_agent.parse_ssh_command(cmd)
        self.assertEqual(got["ssh_user"], "s")
        self.assertEqual(got["ssh_host"], "129.227.134.130")
        self.assertEqual(got["ssh_port"], 1824)
        self.assertEqual(got["local_port"], 63831)
        self.assertEqual(got["remote_target"], "localhost:1")

        # Reject shell-injection / invalid hostnames
        with self.assertRaises(ValueError):
            device_agent.parse_ssh_command("ssh s@1.2.3.4;id -p 1824 -L 63831:localhost:1")
        with self.assertRaises(ValueError):
            device_agent.parse_ssh_command("ssh s@1.2.3.4 -p 1824 -L 80:localhost:1")

    def test_register_hides_key_and_enforces_0600(self):
        p = self._make_prov()
        secret = "SUPER_SECRET_SSH_CONNECTION_KEY=="
        res = p.register_cloud_device({
            "id": "vsphone-hk1",
            "pad_code": "ATP5CJ511QD2Q1KJ",
            "ssh_command": "ssh -oStrictHostKeyChecking=accept-new s@129.227.134.130 -p 1824 -L 63831:localhost:1 -Nf",
            "ssh_key": secret,
        })
        self.assertTrue(res["ok"])
        self.assertTrue(res["device"]["key_set"])
        self.assertNotIn("ssh_key", res["device"])
        self.assertNotIn(secret, str(res))

        # File permissions must be 0600
        mode = stat.S_IMODE(os.stat(p.cloud_state_path).st_mode)
        self.assertEqual(mode, 0o600)
        # Askpass helper must be 0700 and contain no embedded secret
        ask_mode = stat.S_IMODE(os.stat(p.askpass_path).st_mode)
        self.assertEqual(ask_mode, 0o700)
        with open(p.askpass_path) as f:
            self.assertNotIn(secret, f.read())

        # Health must never leak key
        with patch.object(p, "_devices", return_value=[]):
            h = p.health()
        self.assertEqual(h["cloud_count"], 1)
        self.assertNotIn(secret, str(h))

    def test_ensure_cloud_uses_adb_reverse_and_lease_isolation(self):
        p = self._make_prov()
        p.register_cloud_device({
            "id": "vs-1",
            "ssh_command": "ssh s@129.227.134.130 -p 1824 -L 63831:localhost:1 -Nf",
            "ssh_key": "KEY1",
        })
        adb_calls = []

        def fake_run(args, timeout=120, check=False):
            adb_calls.append(args)
            return FakeCompleted("Success\n" if "install" in args else "package:com.paylite.uat\n")

        with patch.object(p, "_connect_cloud_locked", return_value=("localhost:63831", {"abi": "arm64-v8a", "android_version": "16", "model": "PKR110", "rooted": False})), \
             patch.object(p, "_devices", return_value=["localhost:63831", "emulator-5554"]), \
             patch.object(p, "_booted", return_value=True), \
             patch.object(p, "_run", side_effect=fake_run):
            out = p.ensure({"package": "com.paylite.uat", "proxy": "10.0.2.2:8788", "task_id": "2533", "prefer": "auto"})

        self.assertTrue(out["ok"])
        self.assertEqual(out["serial"], "localhost:63831")
        self.assertEqual(out["device_type"], "cloud_real")
        self.assertEqual(out["proxy_mode"], "adb_reverse")
        self.assertEqual(out["device_proxy"], "127.0.0.1:8788")
        self.assertTrue(any(c[-3:] == ["reverse", "tcp:8788", "tcp:8788"] for c in adb_calls))
        self.assertTrue(any(c[-3:] == ["global", "http_proxy", "127.0.0.1:8788"] for c in adb_calls))

        # A second task in auto mode must NOT steal the leased cloud phone; it falls back to local emulator-5554
        adb_calls.clear()
        with patch.object(p, "_devices", return_value=["localhost:63831", "emulator-5554"]), \
             patch.object(p, "_booted", return_value=True), \
             patch.object(p, "_probe_device_meta", return_value={"abi": "arm64-v8a", "is_emulator": True}), \
             patch.object(p, "_run", side_effect=fake_run):
            out2 = p.ensure({"package": "com.other.app", "proxy": "10.0.2.2:8788", "task_id": "2534", "prefer": "auto"})
        self.assertEqual(out2["serial"], "emulator-5554")
        self.assertEqual(out2["device_type"], "local_emulator")
        self.assertEqual(out2["proxy_mode"], "emulator_loopback")
        self.assertEqual(out2["device_proxy"], "10.0.2.2:8788")

    def test_release_cloud_is_non_destructive(self):
        p = self._make_prov()
        p.register_cloud_device({
            "id": "vs-1",
            "ssh_command": "ssh s@129.227.134.130 -p 1824 -L 63831:localhost:1 -Nf",
            "ssh_key": "KEY1",
        })
        fake_proc = MagicMock()
        fake_proc.poll.return_value = None
        p.cloud_procs["vs-1"] = fake_proc
        p.leases["localhost:63831"] = {"task_id": "2533", "is_cloud": True}

        adb_calls = []
        with patch.object(p, "_devices", return_value=["localhost:63831"]), \
             patch.object(p, "_run", side_effect=lambda args, **kw: (adb_calls.append(args), FakeCompleted())[1]):
            res = p.release({"serial": "localhost:63831", "shutdown": True})

        self.assertTrue(res["ok"])
        self.assertEqual(res["device_type"], "cloud_real")
        self.assertTrue(res["tunnel_closed"])
        # Must NEVER call `emu kill` on a cloud device
        self.assertFalse(any("emu" in c and "kill" in c for c in adb_calls))
        # Must clear proxy, remove reverse & forward, use pkill -x (never -f), disconnect adb, and terminate ssh
        self.assertTrue(any(c[-3:] == ["global", "http_proxy", ":0"] for c in adb_calls))
        self.assertTrue(any(c[-2:] == ["reverse", "--remove-all"] for c in adb_calls))
        self.assertTrue(any(c[-2:] == ["forward", "--remove-all"] for c in adb_calls))
        self.assertTrue(any("pkill -x frida-server" in " ".join(c) for c in adb_calls))
        self.assertFalse(any("pkill -f frida-server" in " ".join(c) for c in adb_calls))
        self.assertTrue(any(c[-2:] == ["disconnect", "localhost:63831"] for c in adb_calls))
        fake_proc.terminate.assert_called_once()
        # Cloud device remains registered for future re-use
        self.assertIn("vs-1", p.cloud_devices)
        self.assertNotIn("localhost:63831", p.leases)

    def test_vsphone_fleet_sync_and_capability_matching(self):
        p = self._make_prov()
        secret_tok = "SECRET_VS_TOKEN_NEVER_ECHO"
        fake_list = {
            "code": 200,
            "data": [{
                "userPads": [
                    {"padCode": "PAD_HK_16", "configName": "VIP", "androidVersion": "16", "armCountryMsg": "Hong Kong", "countryCode": "HK", "signExpirationTimeTamp": 1811000000000},
                    {"padCode": "PAD_VN_10", "configName": "VIP", "androidVersion": "10", "armCountryMsg": "Vietnam", "countryCode": "VN", "signExpirationTimeTamp": 1802000000000},
                    {"padCode": "PAD_KR_12", "configName": "SVIP", "androidVersion": "12", "armCountryMsg": "South Korea", "countryCode": "KR", "signExpirationTimeTamp": 1805000000000},
                ]
            }]
        }
        with patch.object(p, "_vsphone_api_call", return_value=fake_list), \
             patch.object(p, "_devices", return_value=[]):
            res = p.sync_vsphone_fleet({"token": secret_tok, "user_id": "59334283"})
        self.assertTrue(res["ok"])
        self.assertEqual(res["synced_count"], 3)
        self.assertNotIn(secret_tok, str(res))
        self.assertEqual(stat.S_IMODE(os.stat(p.vsphone_acct_path).st_mode), 0o600)

        with patch.object(p, "_devices", return_value=[]):
            self.assertEqual(p._pick_cloud_candidate_locked("t1", android_version="16", region="HK"), ["PAD_HK_16"])
            self.assertEqual(p._pick_cloud_candidate_locked("t1", region="KR"), ["PAD_KR_12"])
            self.assertEqual(p._pick_cloud_candidate_locked("t1", android_version="10", region="Vietnam"), ["PAD_VN_10"])

    def test_auto_refresh_pad_adb_uses_enabled_true(self):
        p = self._make_prov()
        p.vsphone_account = {"token": "TOK", "user_id": "59334283"}
        p.cloud_devices["PAD_HK_16"] = {
            "provider": "vsphone",
            "pad_code": "PAD_HK_16",
            "android_version": "16",
            "region": "Hong Kong",
            "ssh_host": "",
            "ssh_key": "",
            "local_port": 0,
            "meta": {},
        }
        calls = []

        def fake_vs(path, body=None, timeout=20):
            calls.append((path, body))
            if path == "userEquipment/padAdb":
                return {
                    "code": 200,
                    "data": {
                        "command": "ssh -oStrictHostKeyChecking=accept-new s@129.227.134.130 -p 1824 -L 63831:localhost:1 -Nf",
                        "key": "REFRESHED_24H_KEY==",
                        "expireTime": "2026-12-05 15:00:00",
                    },
                }
            if path == "utils/padInfo":
                return {"code": 200, "data": {"phoneNumber": "+85245710003", "simCountry": "HK", "simIso": "CMHK", "publicIp": "122.10.199.78"}}
            raise AssertionError("unexpected path: " + path)

        with patch.object(p, "_vsphone_api_call", side_effect=fake_vs), \
             patch.object(p, "_open_ssh_and_adb_locked", return_value=("localhost:63831", {"abi": "arm64-v8a", "rooted": True})):
            serial, _ = p._connect_cloud_locked("PAD_HK_16")

        self.assertEqual(serial, "localhost:63831")
        self.assertIn(("userEquipment/padAdb", {"padCode": "PAD_HK_16", "enabled": True}), calls)
        self.assertEqual(p.cloud_devices["PAD_HK_16"]["meta"]["phone_number"], "+85245710003")
        self.assertEqual(p.cloud_devices["PAD_HK_16"]["ssh_key"], "REFRESHED_24H_KEY==")

    def test_shutdown_all_tunnels_terminates_all_managed_ssh_procs(self):
        p = self._make_prov()
        p1, p2 = MagicMock(), MagicMock()
        p1.poll.return_value = None
        p2.poll.return_value = None
        p.cloud_procs["pad-1"] = p1
        p.cloud_procs["pad-2"] = p2
        p.shutdown_all_tunnels()
        p1.terminate.assert_called_once()
        p2.terminate.assert_called_once()
        self.assertEqual(len(p.cloud_procs), 0)


if __name__ == "__main__":
    unittest.main()
