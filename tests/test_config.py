import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from thumbturn import config as cfg
from thumbturn import paths


class ConfigDefaultsTest(unittest.TestCase):
    def test_missing_file_returns_defaults(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "nope.json"
            conf = cfg.load_config(path)
            self.assertEqual(conf.version, 1)
            self.assertEqual(conf.linux_account_for_ssh_key, "ssh-for-ai")
            self.assertEqual(conf.hosts, [])
            self.assertEqual(conf.gate.mode, "off")
            self.assertIsNone(conf.gate.expires_at)

    def test_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "cfg.json"
            original = cfg.ThumbturnConfig(
                linux_account_for_ssh_key="alice-key",
                hosts=[
                    cfg.HostEntry(host="box1", user="me", port=22, enabled=True),
                    cfg.HostEntry(
                        host="*.example.com",
                        user="agent",
                        port=2222,
                        enabled=False,
                        hostname="192.0.2.10",
                        remark="my box\nsecond line",
                    ),
                ],
                gate=cfg.GateState(mode="timed", armed_at=1000.0, expires_at=2800.0, minutes=30),
            )
            cfg.save_config(original, path)
            loaded = cfg.load_config(path)
            self.assertEqual(loaded.linux_account_for_ssh_key, "alice-key")
            self.assertEqual(len(loaded.hosts), 2)
            self.assertEqual(loaded.hosts[1].host, "*.example.com")
            self.assertFalse(loaded.hosts[1].enabled)
            self.assertEqual(loaded.hosts[1].port, 2222)
            self.assertEqual(loaded.hosts[1].hostname, "192.0.2.10")
            self.assertEqual(loaded.hosts[1].remark, "my box second line")  # CR/LF sanitized
            self.assertEqual(loaded.gate.mode, "timed")
            self.assertEqual(loaded.gate.expires_at, 2800.0)

    def test_host_fields_default_when_missing(self):
        entry = cfg.HostEntry.from_dict({"host": "box", "user": "me"})
        self.assertEqual(entry.hostname, "")
        self.assertEqual(entry.remark, "")
        # missing port still defaults to 22
        self.assertEqual(entry.port, 22)

    def test_remark_sanitized_and_capped(self):
        messy = "line1\r\nline2\rline3\x00\x07end" + "x" * 300
        remark = cfg.sanitize_remark(messy)
        self.assertNotIn("\n", remark)
        self.assertNotIn("\r", remark)
        self.assertNotIn("\x00", remark)
        self.assertLessEqual(len(remark), cfg.REMARK_MAX)
        entry = cfg.HostEntry(host="b", user="u", remark="  multi\nline   remark  ")
        self.assertEqual(entry.remark, "multi line remark")

    def test_hostname_validation(self):
        ok = cfg.HostEntry(host="b", user="u", hostname="192.0.2.1")
        self.assertEqual(ok.validate(), [])
        ok6 = cfg.HostEntry(host="b", user="u", hostname="2001:db8::1")
        self.assertEqual(ok6.validate(), [])
        bad = cfg.HostEntry(host="b", user="u", hostname="exam ple.com")
        self.assertTrue(bad.validate())

    def test_saved_file_is_pretty_printed(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "cfg.json"
            cfg.save_config(cfg.ThumbturnConfig(), path)
            raw = path.read_text(encoding="utf-8")
            self.assertIn("\n", raw)
            self.assertTrue(raw.endswith("\n"))
            json.loads(raw)  # must parse

    def test_invalid_json_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "cfg.json"
            path.write_text("{not json", encoding="utf-8")
            with self.assertRaises(cfg.ConfigError):
                cfg.load_config(path)

    def test_invalid_host_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "cfg.json"
            path.write_text(
                json.dumps({"hosts": [{"host": "bad host!", "user": "me", "port": 22, "enabled": True}]}),
                encoding="utf-8",
            )
            with self.assertRaises(cfg.ConfigError):
                cfg.load_config(path)

    def test_unknown_gate_mode_falls_back_to_off(self):
        gate = cfg.GateState.from_dict({"mode": "bogus"})
        self.assertEqual(gate.mode, "off")

    def test_xdg_config_home_respected(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = {"XDG_CONFIG_HOME": tmp, "PATH": os.environ.get("PATH", "")}
            with mock.patch.dict(os.environ, env, clear=True):
                resolved = paths.config_path()
                self.assertEqual(resolved, Path(tmp) / "Thumbturn" / "thumbturn.config.json")


class OptionsConfigTest(unittest.TestCase):
    def test_defaults_when_missing(self):
        with tempfile.TemporaryDirectory() as tmp:
            conf = cfg.load_config(Path(tmp) / "nope.json")
            self.assertFalse(conf.options.autostart)
            self.assertEqual(conf.options.window_state, "shown")
            self.assertEqual(conf.options.default_tab, "remotes")
            self.assertEqual(conf.options.color_scheme, "system")
            self.assertEqual(conf.options.zoom, 1.0)

    def test_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "cfg.json"
            original = cfg.ThumbturnConfig(
                options=cfg.OptionsState(
                    autostart=True,
                    window_state="minimized",
                    default_tab="gate",
                    color_scheme="dark",
                    zoom=2.0,
                )
            )
            cfg.save_config(original, path)
            loaded = cfg.load_config(path)
            self.assertTrue(loaded.options.autostart)
            self.assertEqual(loaded.options.window_state, "minimized")
            self.assertEqual(loaded.options.default_tab, "gate")
            self.assertEqual(loaded.options.color_scheme, "dark")
            self.assertEqual(loaded.options.zoom, 2.0)
            # round-trip again: survives a full save/load cycle
            cfg.save_config(loaded, path)
            self.assertEqual(cfg.load_config(path).options, loaded.options)

    def test_existing_config_without_options_gets_defaults(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "cfg.json"
            path.write_text(
                json.dumps({
                    "version": 1,
                    "linux_account_for_ssh_key": "ssh-for-ai",
                    "hosts": [],
                    "gate": {"mode": "off"},
                }),
                encoding="utf-8",
            )
            conf = cfg.load_config(path)
            self.assertEqual(conf.options.window_state, "shown")
            self.assertEqual(conf.options.zoom, 1.0)

    def test_partial_and_invalid_options_fall_back(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "cfg.json"
            path.write_text(
                json.dumps({
                    "options": {
                        "window_state": "bogus",
                        "default_tab": "bogus",
                        "color_scheme": "bogus",
                        "zoom": "bogus",
                        "autostart": True,
                    }
                }),
                encoding="utf-8",
            )
            conf = cfg.load_config(path)
            self.assertEqual(conf.options.window_state, "shown")
            self.assertEqual(conf.options.default_tab, "remotes")
            self.assertEqual(conf.options.color_scheme, "system")
            self.assertEqual(conf.options.zoom, 1.0)
            self.assertTrue(conf.options.autostart)

    def test_options_zoom_levels(self):
        for good in (0.25, 0.5, 1.0, 2.0, 4.0):
            self.assertEqual(cfg.OptionsState.from_dict({"zoom": good}).zoom, good)
        self.assertEqual(cfg.OptionsState.from_dict({"zoom": "2"}).zoom, 2.0)
        self.assertEqual(cfg.OptionsState.from_dict({"zoom": 3}).zoom, 1.0)

    def test_to_dict_contains_options(self):
        data = cfg.ThumbturnConfig().to_dict()
        self.assertIn("options", data)
        self.assertEqual(data["options"]["window_state"], "shown")


FP_A = "SHA256:" + "A" * 43
FP_B = "SHA256:" + "B" * 43


class KeyStatusConfigTest(unittest.TestCase):
    def test_default_unknown_and_roundtrip(self):
        entry = cfg.HostEntry.from_dict({"host": "nas", "user": "pc"})
        self.assertEqual(entry.key_status, cfg.KEY_UNKNOWN)
        self.assertEqual(entry.key_fingerprint, "")
        entry.key_status = cfg.KEY_PRESENT
        entry.key_fingerprint = FP_A
        again = cfg.HostEntry.from_dict(entry.to_dict())
        self.assertEqual((again.key_status, again.key_fingerprint), (cfg.KEY_PRESENT, FP_A))

    def test_status_without_valid_fingerprint_is_unknown(self):
        for fp in ("", "SHA256:short", "MD5:aa:bb"):
            entry = cfg.HostEntry.from_dict(
                {"host": "nas", "user": "pc", "key_status": "present", "key_fingerprint": fp})
            self.assertEqual((entry.key_status, entry.key_fingerprint), (cfg.KEY_UNKNOWN, ""), fp)

    def test_key_status_for_current_key_only(self):
        entry = cfg.HostEntry(host="nas", user="pc", key_status=cfg.KEY_ABSENT, key_fingerprint=FP_A)
        self.assertEqual(entry.key_status_for(FP_A), cfg.KEY_ABSENT)
        self.assertEqual(entry.key_status_for(FP_B), cfg.KEY_UNKNOWN)   # key re-created
        self.assertEqual(entry.key_status_for(None), cfg.KEY_UNKNOWN)   # key unreadable

    def test_invalid_value_falls_back_to_unknown(self):
        entry = cfg.HostEntry.from_dict({"host": "nas", "user": "pc", "key_status": "maybe"})
        self.assertEqual(entry.key_status, cfg.KEY_UNKNOWN)

    def test_persisted_in_config_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "thumbturn.config.json"
            conf = cfg.ThumbturnConfig()
            conf.hosts = [cfg.HostEntry(host="nas", user="pc", key_status=cfg.KEY_ABSENT,
                                        key_fingerprint=FP_A)]
            with mock.patch.dict(os.environ, {"THUMBTURN_CONFIG": str(path)}):
                cfg.save_config(conf)
                saved = json.loads(path.read_text())["hosts"][0]
                self.assertEqual((saved["key_status"], saved["key_fingerprint"]), ("absent", FP_A))
                loaded = cfg.load_config().hosts[0]
                self.assertEqual((loaded.key_status, loaded.key_fingerprint), (cfg.KEY_ABSENT, FP_A))

    def test_key_target_prefers_hostname_and_lowercases(self):
        self.assertEqual(
            cfg.HostEntry(host="nas", user="pc", port=2222, hostname="NAS.Example.org").key_target(),
            ("pc", 2222, "nas.example.org"),
        )
        self.assertEqual(cfg.HostEntry(host="Box1", user="pc").key_target(), ("pc", 22, "box1"))


class HostValidationTest(unittest.TestCase):
    def test_valid_hosts(self):
        for host in ["box1", "192.168.1.10", "*.example.com", "web-??.internal", "a.b-c.d"]:
            entry = cfg.HostEntry(host=host, user="alice", port=22)
            self.assertEqual(entry.validate(), [], host)

    def test_invalid_hosts(self):
        for host in ["", "white space", "semi;colon", "slash/x", "under_score", "quote'x"]:
            entry = cfg.HostEntry(host=host, user="alice", port=22)
            self.assertTrue(entry.validate(), host)

    def test_invalid_users(self):
        for user in ["", "1alice", "UPPER ok? no, uppercase fails".split(" ")[0].upper(), "a b", "-root"]:
            entry = cfg.HostEntry(host="box", user=user, port=22)
            self.assertTrue(entry.validate(), user)

    def test_valid_users(self):
        for user in ["alice", "_svc", "a", "a.b_c-d", "user1"]:
            entry = cfg.HostEntry(host="box", user=user, port=22)
            self.assertEqual(entry.validate(), [], user)

    def test_port_bounds(self):
        self.assertTrue(cfg.HostEntry(host="b", user="a", port=0).validate())
        self.assertTrue(cfg.HostEntry(host="b", user="a", port=65536).validate())
        self.assertEqual(cfg.HostEntry(host="b", user="a", port=1).validate(), [])
        self.assertEqual(cfg.HostEntry(host="b", user="a", port=65535).validate(), [])


if __name__ == "__main__":
    unittest.main()


class StartupTabTest(unittest.TestCase):
    def test_setup_tab_until_setup_is_complete(self):
        from thumbturn.app import startup_tab_index
        for tab in ("remotes", "gate", "bogus"):
            self.assertEqual(startup_tab_index(tab, False), 0, tab)
        self.assertEqual(startup_tab_index("remotes", True), 1)
        self.assertEqual(startup_tab_index("gate", True), 2)
        self.assertEqual(startup_tab_index("bogus", True), 1)
