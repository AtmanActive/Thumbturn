"""The per-remote IP limit (use_my_source_ip): Send key writes the key as
from="...",restrict,pty; Check key tells when the key there has other
options; Send key flashes while the key on the remote doesn't match."""

import json
import os
import shlex
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from thumbturn import backend, remotes_file
from thumbturn.config import (
    KEY_SOURCE_OTHER,
    ConfigError,
    HostEntry,
    ThumbturnConfig,
    normalize_source_ip,
)

KEY_TYPE = "ssh-ed25519"
BLOB = "AAAAC3NzaC1lZDI1NTE5AAAAIThumbturnTestBlob+/="
COMMENT = "ssh-for-ai-gate@box"
OTHER = "ssh-rsa AAAAother other@x\n"
FP = "SHA256:" + "A" * 43


def run_remote(command, home):
    """The remote half of a key command, run locally with ``home`` as $HOME."""
    proc = subprocess.run(["sh", "-c", shlex.split(command)[-1]],
                          env={"HOME": home, "PATH": os.environ["PATH"]},
                          capture_output=True, text=True, timeout=10)
    return proc.returncode, proc.stdout


class NormalizeTest(unittest.TestCase):
    def test_valid(self):
        self.assertEqual(normalize_source_ip(""), ("", ""))
        self.assertEqual(normalize_source_ip("  "), ("", ""))
        self.assertEqual(normalize_source_ip(" 203.0.113.7 "), ("203.0.113.7", ""))
        self.assertEqual(normalize_source_ip("2001:DB8::1"), ("2001:db8::1", ""))
        self.assertEqual(normalize_source_ip("198.51.100.0/24, 2001:db8::/32"),
                         ("198.51.100.0/24,2001:db8::/32", ""))

    def test_invalid(self):
        for text, part in (("foo", "not an IP"), ("203.0.113.7,", "empty item"),
                           ("198.51.100.5/24", "host bits set"), ("fe80::1%eth0", "zone"),
                           ('1.2.3.4"', "not an IP"), ("*", "not an IP"),
                           ("!1.2.3.4", "not an IP"), ("1.2.3.4 5.6.7.8", "not an IP"),
                           (",".join(["10.0.0.1"] * 17), "at most")):
            value, error = normalize_source_ip(text)
            self.assertIn(part, error, text)
            self.assertEqual(value, text.strip())

    def test_key_options_refuses_anything_not_normalized(self):
        self.assertEqual(backend.key_options(""), "")
        self.assertEqual(backend.key_options("203.0.113.7"), 'from="203.0.113.7",restrict,pty')
        for bad in ('1.2.3.4"', "1.2.3.4' ; rm", "a b"):
            with self.assertRaises(ValueError):
                backend.key_options(bad)


class HostEntryTest(unittest.TestCase):
    def test_round_trip_and_normalized(self):
        h = HostEntry(host="web1", user="deploy", use_my_source_ip=" 2001:DB8::1 ",
                      key_status="present", key_fingerprint=FP, key_source_ip="2001:db8::1")
        self.assertEqual(h.use_my_source_ip, "2001:db8::1")
        again = HostEntry.from_dict(json.loads(json.dumps(h.to_dict())))
        self.assertEqual((again.use_my_source_ip, again.key_source_ip), ("2001:db8::1", "2001:db8::1"))

    def test_old_config_has_no_limit(self):
        h = HostEntry.from_dict({"host": "web1", "user": "deploy", "key_status": "present",
                                 "key_fingerprint": FP})
        self.assertEqual((h.use_my_source_ip, h.key_source_ip), ("", ""))

    def test_key_source_only_with_the_key_present(self):
        for status in ("absent", "unknown"):
            h = HostEntry(host="a", user="b", key_status=status, key_fingerprint=FP,
                          key_source_ip="203.0.113.7")
            self.assertEqual(h.key_source_ip, "")
        h = HostEntry(host="a", user="b", key_status="present", key_fingerprint=FP,
                      key_source_ip="garbage")
        self.assertEqual(h.key_source_ip, KEY_SOURCE_OTHER)

    def test_invalid_limit_is_a_validation_error(self):
        with self.assertRaises(ConfigError) as ctx:
            HostEntry.from_dict({"host": "web1", "user": "deploy", "use_my_source_ip": "nope"})
        self.assertIn("IP limit", str(ctx.exception))

    def test_export_carries_the_limit_not_the_remote_state(self):
        h = HostEntry(host="web1", user="deploy", use_my_source_ip="203.0.113.7",
                      key_status="present", key_fingerprint=FP, key_source_ip="203.0.113.7")
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "remotes.json")
            remotes_file.write_export(Path(path), [h])
            data = json.load(open(path))
            self.assertEqual(data["hosts"][0]["use_my_source_ip"], "203.0.113.7")
            self.assertNotIn("key_source_ip", data["hosts"][0])
            back = remotes_file.read_import(Path(path))[0]
        self.assertEqual((back.use_my_source_ip, back.key_source_ip), ("203.0.113.7", ""))


class SendWithLimitTest(unittest.TestCase):
    def send(self, home, ip):
        return run_remote(backend.build_send_key_command(
            "203.0.113.9", "alice", 22, KEY_TYPE, BLOB, comment=COMMENT, source_ip=ip), home)

    def check(self, home, ip):
        return run_remote(backend.build_check_key_command(
            "203.0.113.9", "alice", 22, KEY_TYPE, BLOB, source_ip=ip), home)

    def test_limit_added_then_changed_then_removed(self):
        with tempfile.TemporaryDirectory() as home:
            ak = os.path.join(home, ".ssh", "authorized_keys")
            self.assertEqual(self.send(home, "")[0], 0)
            open(ak, "a").write(OTHER)
            # Adding a limit replaces the plain line; other keys stay.
            rc, out = self.send(home, "203.0.113.7")
            self.assertEqual(rc, 0)
            self.assertIn("replacing", out)
            self.assertEqual(open(ak).read(),
                             OTHER + f'from="203.0.113.7",restrict,pty {KEY_TYPE} {BLOB} {COMMENT}\n')
            self.assertEqual(open(ak + ".thumbturn-bak").read(), f"{KEY_TYPE} {BLOB} {COMMENT}\n" + OTHER)
            # The same again changes nothing.
            before = open(ak).read()
            rc, out = self.send(home, "203.0.113.7")
            self.assertEqual((rc, open(ak).read()), (0, before))
            self.assertIn("not changed", out)
            # A list.
            self.assertEqual(self.send(home, "10.0.0.1,2001:db8::/32")[0], 0)
            self.assertIn('from="10.0.0.1,2001:db8::/32",restrict,pty', open(ak).read())
            # Blank again: a plain line.
            self.assertEqual(self.send(home, "")[0], 0)
            self.assertEqual(open(ak).read(), OTHER + f"{KEY_TYPE} {BLOB} {COMMENT}\n")

    def test_duplicates_and_crlf_become_one_line(self):
        with tempfile.TemporaryDirectory() as home:
            os.makedirs(os.path.join(home, ".ssh"))
            ak = os.path.join(home, ".ssh", "authorized_keys")
            open(ak, "w").write(f"{KEY_TYPE} {BLOB} a\r\n" + OTHER + f"no-pty\t{KEY_TYPE}  {BLOB}\r\n")
            self.assertEqual(self.check(home, "203.0.113.7")[0], backend.CHECK_RC_OTHER_OPTIONS)
            self.assertEqual(self.send(home, "203.0.113.7")[0], 0)
            self.assertEqual(open(ak).read(),
                             OTHER + f'from="203.0.113.7",restrict,pty {KEY_TYPE} {BLOB} {COMMENT}\n')

    def test_check_compares_the_options(self):
        with tempfile.TemporaryDirectory() as home:
            self.send(home, "203.0.113.7")
            rc, out = self.check(home, "203.0.113.7")
            self.assertEqual(rc, 0)
            self.assertIn("with the IP limit 203.0.113.7", out)
            for other in ("", "198.51.100.0/24"):
                rc, out = self.check(home, other)
                self.assertEqual(rc, backend.CHECK_RC_OTHER_OPTIONS, other)
                self.assertIn("Send key again", out)
            ak = os.path.join(home, ".ssh", "authorized_keys")
            self.assertFalse(os.path.exists(ak + ".thumbturn-bak"))  # check is read-only


class KeyResultTest(unittest.TestCase):
    def fake(self, hosts):
        conf = ThumbturnConfig()
        conf.hosts = hosts
        return SimpleNamespace(
            _config=conf, _config_error="", _persist=mock.Mock(return_value=True),
            keyStatusUpdated=mock.Mock(), keySourceIpUpdated=mock.Mock(), toast=mock.Mock(),
            _current_key_fingerprint=lambda: FP)

    def test_exit_mapping(self):
        f = backend.key_source_from_exit
        self.assertEqual(f("send", 0, "203.0.113.7"), "203.0.113.7")
        self.assertIsNone(f("send", 255, "203.0.113.7"))
        self.assertEqual(f("check", 0, ""), "")
        self.assertEqual(f("check", backend.CHECK_RC_OTHER_OPTIONS, ""), KEY_SOURCE_OTHER)
        self.assertEqual(f("check", backend.CHECK_RC_ABSENT, "1.2.3.4"), "")
        self.assertIsNone(f("check", backend.CHECK_RC_ERROR, ""))
        self.assertEqual(f("remove", 0, ""), "")

    def apply(self, hosts, action, rc, ip):
        fake = self.fake(hosts)
        backend.Backend._apply_key_result(fake, {"action": action, "user": "deploy", "port": 22,
                                                 "address": "192.0.2.10", "fingerprint": FP,
                                                 "source_ip": ip}, rc)
        return fake

    def test_send_then_check_then_remove(self):
        h = HostEntry(host="web1", user="deploy", hostname="192.0.2.10", use_my_source_ip="203.0.113.7")
        fake = self.apply([h], "send", 0, "203.0.113.7")
        self.assertEqual((h.key_status, h.key_source_ip), ("present", "203.0.113.7"))
        fake.keySourceIpUpdated.emit.assert_called_once_with("deploy", 22, "192.0.2.10", "203.0.113.7")
        self.assertIn("IP limit 203.0.113.7", fake.toast.emit.call_args[0][0])
        fake = self.apply([h], "check", backend.CHECK_RC_OTHER_OPTIONS, "198.51.100.1")
        self.assertEqual((h.key_status, h.key_source_ip), ("present", KEY_SOURCE_OTHER))
        self.assertIn("Send key again", fake.toast.emit.call_args[0][0])
        self.apply([h], "remove", 0, "")
        self.assertEqual((h.key_status, h.key_source_ip), ("absent", ""))

    def test_no_answer_changes_nothing(self):
        h = HostEntry(host="web1", user="deploy", hostname="192.0.2.10", key_status="present",
                      key_fingerprint=FP, key_source_ip="203.0.113.7")
        fake = self.apply([h], "send", 255, "")
        self.assertEqual(h.key_source_ip, "203.0.113.7")
        fake.keySourceIpUpdated.emit.assert_not_called()


class BackendSlotsTest(unittest.TestCase):
    def test_send_refuses_an_invalid_limit(self):
        fake = SimpleNamespace(
            toast=mock.Mock(),
            _validate_key_action=lambda *a: ("192.0.2.10", "deploy", 22, ""))
        with mock.patch.object(backend, "audit"):
            backend.Backend.sendPublicKey(fake, "web1", "deploy", 22, "192.0.2.10", "198.51.100.5/24")
        self.assertIn("host bits set", fake.toast.emit.call_args[0][0])

    def test_send_passes_the_normalized_limit(self):
        launched = {}
        fake = SimpleNamespace(
            toast=mock.Mock(), keyuser="ssh-for-ai",
            _validate_key_action=lambda *a: ("192.0.2.10", "deploy", 22, ""),
            _launch_key_terminal=lambda command, *a, **kw: launched.update(command=command, **kw))
        with mock.patch.object(backend, "audit"), \
                mock.patch.object(backend, "read_public_key_fields", return_value=(KEY_TYPE, BLOB)), \
                mock.patch.object(backend, "read_public_key_comment", return_value=COMMENT), \
                mock.patch.object(backend.shutil, "which", return_value="/usr/bin/ssh"):
            backend.Backend.sendPublicKey(fake, "web1", "deploy", 22, "192.0.2.10", " 2001:DB8::1 ")
        self.assertIn('from="2001:db8::1",restrict,pty', launched["command"])
        self.assertEqual(launched["track"]["source_ip"], "2001:db8::1")

    def test_table_rows_keep_the_remote_state(self):
        # QML rows carry the key status (no fingerprint) and the known limit.
        rows = [{"host": "web1", "user": "deploy", "hostname": "192.0.2.10", "port": 22,
                 "use_my_source_ip": "203.0.113.7", "key_status": "present",
                 "key_source_ip": "203.0.113.7"}]
        hosts, error = backend.Backend._parse_hosts(SimpleNamespace(), json.dumps(rows))
        self.assertEqual(error, None)
        self.assertEqual((hosts[0].key_status, hosts[0].key_source_ip), ("present", "203.0.113.7"))
        fake = SimpleNamespace(_current_key_fingerprint=lambda: None)
        backend.Backend._stamp_key_fingerprints(fake, hosts)  # key unreadable
        self.assertEqual((hosts[0].key_status, hosts[0].key_source_ip), ("unknown", ""))

    def test_source_ip_check_and_lookup(self):
        self.assertEqual(backend.Backend.sourceIpCheck(None, "2001:DB8::1"),
                         {"value": "2001:db8::1", "error": ""})
        self.assertTrue(backend.Backend.sourceIpCheck(None, "x")["error"])
        conf = ThumbturnConfig()
        conf.hosts = [HostEntry(host="web1", user="deploy", hostname="192.0.2.10", key_status="present",
                                key_fingerprint=FP, key_source_ip="203.0.113.7")]
        fake = SimpleNamespace(_config=conf, _current_key_fingerprint=lambda: FP)
        self.assertEqual(backend.Backend.keySourceIpFor(fake, "deploy", 22, "192.0.2.10"), "203.0.113.7")
        fake._current_key_fingerprint = lambda: "SHA256:" + "B" * 43
        self.assertEqual(backend.Backend.keySourceIpFor(fake, "deploy", 22, "192.0.2.10"), "")


if __name__ == "__main__":
    unittest.main()
