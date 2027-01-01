import unittest
import urllib.parse

from PySide6.QtGui import QColor

from thumbturn import backend


class SetupArgvTest(unittest.TestCase):
    def test_setup_argv_uses_root_owned_wrapper(self):
        argv = backend.setup_argv("create-account", "ssh-for-ai", "alice")
        self.assertEqual(
            argv,
            [
                "pkexec",
                "/usr/local/sbin/thumbturn-admin",
                "create-account",
                "--keyuser",
                "ssh-for-ai",
                "--desktop-user",
                "alice",
            ],
        )

    def test_wrapper_path_constant(self):
        self.assertEqual(backend.THUMBTURN_ADMIN, "/usr/local/sbin/thumbturn-admin")
        # The wrapper, not the repo file, is what pkexec authorizes.
        self.assertNotIn("/usr/bin/python3", backend.THUMBTURN_ADMIN)

    def test_argv_shape_for_all_actions(self):
        for action in ("create-account", "install-packages", "install-scripts",
                       "install-systemd", "create-key"):
            argv = backend.setup_argv(action, "ssh-for-ai", "bob")
            self.assertEqual(argv[0], "pkexec")
            self.assertEqual(argv[1], "/usr/local/sbin/thumbturn-admin")
            self.assertEqual(argv[2], action)


class SendPublicKeyHelpersTest(unittest.TestCase):
    KEY_TYPE = "ssh-ed25519"
    BLOB = "AAAAC3NzaC1lZDI1NTE5AAAAIThumbturnTestBlob+/="
    LINE = f"{KEY_TYPE} {BLOB} ssh-for-ai-gate@box"

    def run_send(self, home, comment="ssh-for-ai-gate@box"):
        """Run the remote half of the Send key command against ``home``."""
        import os, shlex, subprocess
        cmd = backend.build_send_key_command("203.0.113.9", "alice", 22,
                                             self.KEY_TYPE, self.BLOB, comment=comment)
        proc = subprocess.run(["sh", "-c", shlex.split(cmd)[-1]],
                              env={"HOME": home, "PATH": os.environ["PATH"]},
                              capture_output=True, text=True, timeout=10)
        return proc.returncode, proc.stdout

    def test_command_shape(self):
        import shlex
        argv = shlex.split(backend.build_send_key_command(
            "203.0.113.9", "alice", 2222, self.KEY_TYPE, self.BLOB, comment="c@d"))
        self.assertEqual(argv[:4], ["ssh", "-p", "2222", "alice@203.0.113.9"])
        self.assertEqual(len(argv), 5)
        self.assertIn(f"{self.KEY_TYPE} {self.BLOB} c@d", argv[-1])

    def test_unsafe_comment_dropped(self):
        cmd = backend.build_send_key_command("h", "u", 22, self.KEY_TYPE, self.BLOB,
                                             comment="evil'; rm -rf ~")
        self.assertNotIn("evil", cmd)

    def test_creates_ssh_dir_and_file_with_private_modes(self):
        import os, stat, tempfile
        with tempfile.TemporaryDirectory() as home:
            rc, out = self.run_send(home)
            self.assertEqual(rc, 0)
            self.assertIn("key added", out)
            ak = os.path.join(home, ".ssh", "authorized_keys")
            self.assertEqual(open(ak).read(), self.LINE + "\n")
            self.assertEqual(stat.S_IMODE(os.stat(os.path.dirname(ak)).st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(os.stat(ak).st_mode), 0o600)

    def test_never_adds_twice(self):
        import os, tempfile
        with tempfile.TemporaryDirectory() as home:
            self.assertEqual(self.run_send(home)[0], 0)
            rc, out = self.run_send(home)
            self.assertEqual(rc, 0)
            self.assertIn("not changed", out)
            ak = os.path.join(home, ".ssh", "authorized_keys")
            self.assertEqual(open(ak).read().count(self.BLOB), 1)

    def test_existing_key_with_other_comment_is_left_alone(self):
        import os, tempfile
        with tempfile.TemporaryDirectory() as home:
            os.makedirs(os.path.join(home, ".ssh"))
            ak = os.path.join(home, ".ssh", "authorized_keys")
            existing = f'{self.KEY_TYPE} {self.BLOB} older-comment\n'
            open(ak, "w").write(existing)
            rc, out = self.run_send(home)
            self.assertEqual((rc, open(ak).read()), (0, existing))
            self.assertIn("not changed", out)

    def test_existing_key_with_other_options_is_replaced(self):
        # Send key writes the key as wanted (here: no IP limit): a line with
        # other options is replaced, other keys stay, a backup is kept.
        import os, tempfile
        with tempfile.TemporaryDirectory() as home:
            os.makedirs(os.path.join(home, ".ssh"))
            ak = os.path.join(home, ".ssh", "authorized_keys")
            other = "ssh-rsa AAAAother other@x\n"
            existing = other + f'restrict {self.KEY_TYPE} {self.BLOB} older-comment\n'
            open(ak, "w").write(existing)
            rc, out = self.run_send(home)
            self.assertEqual((rc, open(ak).read()), (0, other + self.LINE + "\n"))
            self.assertEqual(open(ak + ".thumbturn-bak").read(), existing)

    def test_appends_after_last_line_without_newline(self):
        import os, tempfile
        with tempfile.TemporaryDirectory() as home:
            os.makedirs(os.path.join(home, ".ssh"))
            ak = os.path.join(home, ".ssh", "authorized_keys")
            open(ak, "w").write("ssh-rsa AAAAother other@x")  # no trailing newline
            self.assertEqual(self.run_send(home)[0], 0)
            self.assertEqual(open(ak).read(), "ssh-rsa AAAAother other@x\n" + self.LINE + "\n")

    def test_terminal_argv_carries_only_a_script_path(self):
        # Regression: Konsole expands $VARS in -e arguments, so the command
        # (with the remote's "$HOME") must never be passed in the argv.
        for emulator in ("konsole", "x-terminal-emulator", "xterm"):
            argv = backend.build_terminal_argv(emulator, "/run/x/script.sh")
            self.assertEqual(argv[0], emulator)
            self.assertEqual(argv[-3:], ["bash", "-l", "/run/x/script.sh"])
        argv = backend.build_terminal_argv("gnome-terminal", "/run/x/script.sh")
        self.assertEqual(argv, ["gnome-terminal", "--", "bash", "-l", "/run/x/script.sh"])
        argv = backend.build_terminal_argv("xfce4-terminal", "/run/x/script.sh")
        self.assertEqual(argv, ["xfce4-terminal", "--command", "bash -l /run/x/script.sh"])
        with self.assertRaises(ValueError):
            backend.build_terminal_argv("rxvt-unicode", "/run/x/script.sh")

    def test_terminal_script_is_private_runs_and_deletes_itself(self):
        import os, stat, subprocess, tempfile
        from unittest import mock
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(os.environ, {"XDG_RUNTIME_DIR": tmp}):
                out = os.path.join(tmp, "out")
                script = backend.write_terminal_script(f"echo \"$HOME\" > {out}")
                self.assertEqual(stat.S_IMODE(os.stat(script).st_mode), 0o600)
                self.assertEqual(stat.S_IMODE(os.stat(script.parent).st_mode), 0o700)
                subprocess.run(["bash", str(script)], env=dict(os.environ, HOME="/remote/home"),
                               check=True, timeout=10)
                self.assertEqual(open(out).read().strip(), "/remote/home")
                self.assertFalse(script.exists())

    def test_find_terminal_emulator_order(self):
        available = {"xterm"}
        which = lambda name: "/usr/bin/" + name if name in available else None
        self.assertEqual(backend.find_terminal_emulator(which=which), "xterm")
        self.assertIsNone(backend.find_terminal_emulator(which=lambda name: None))


class TintedSvgTest(unittest.TestCase):
    PREFIX = "data:image/svg+xml;utf8,"

    def _decode(self, uri: str) -> str:
        self.assertTrue(uri.startswith(self.PREFIX), uri[:40])
        return urllib.parse.unquote(uri[len(self.PREFIX):])

    def test_all_six_icons_tint(self):
        for name in ("setup", "remotes", "gate", "options", "gate-locked", "gate-armed", "refresh"):
            uri = backend.tinted_svg(name, QColor("#112233"))
            svg = self._decode(uri)
            self.assertIn("#112233", svg, name)
            self.assertNotIn("currentColor", svg, name)
            self.assertIn("<svg", svg, name)

    def test_gate_status_icons_are_distinct(self):
        locked = self._decode(backend.tinted_svg("gate-locked", QColor("#ffffff")))
        armed = self._decode(backend.tinted_svg("gate-armed", QColor("#ffffff")))
        self.assertNotEqual(locked, armed)

    def test_color_is_written_verbatim(self):
        svg = self._decode(backend.tinted_svg("setup", QColor("#a1b2c3")))
        self.assertIn('fill="#a1b2c3"', svg)

    def test_unknown_name_returns_empty(self):
        self.assertEqual(backend.tinted_svg("does-not-exist", QColor("#ffffff")), "")

    def test_icon_files_exist(self):
        for name in ("setup", "remotes", "gate", "options", "gate-locked", "gate-armed", "refresh"):
            self.assertTrue(backend._PAGE_ICONS[name].is_file(), name)


class RemovePublicKeyTest(unittest.TestCase):
    def test_command_contains_backup_awk_and_target(self):
        cmd = backend.build_remove_key_command("203.0.113.9", "alice", 2222, "QUJD123")
        self.assertIn("ssh -p 2222 alice@203.0.113.9", cmd)
        self.assertIn("cp -p \"$ak\" \"$ak.thumbturn-bak\"", cmd)
        self.assertIn("awk -v k=\"QUJD123\"", cmd)
        self.assertIn("index($0,k)==0", cmd)
        self.assertIn(".thumbturn-bak", cmd)

    def test_command_roundtrips_through_shlex(self):
        import shlex
        cmd = backend.build_remove_key_command("203.0.113.9", "alice", 2222, "QUJD123+/=")
        argv = shlex.split(cmd)
        self.assertEqual(argv[0], "ssh")
        self.assertIn("-p", argv)
        self.assertIn("alice@203.0.113.9", argv)
        # last argument is the remote one-liner as a single word
        self.assertIn("authorized_keys", argv[-1])
        self.assertIn("QUJD123+/=", argv[-1])

    def test_port_flag_omitted_for_default_port(self):
        import shlex
        cmd = backend.build_remove_key_command("203.0.113.9", "alice", 22, "QUJD123")
        argv = shlex.split(cmd)
        self.assertEqual(argv[0], "ssh")
        self.assertNotIn("-p", argv)
        self.assertEqual(argv[1], "alice@203.0.113.9")

    def test_port_flag_present_for_nondefault_port(self):
        import shlex
        cmd = backend.build_remove_key_command("203.0.113.9", "alice", 2222, "QUJD123")
        argv = shlex.split(cmd)
        self.assertEqual(argv[:3], ["ssh", "-p", "2222"])

    def test_command_quotes_unsafe_parts(self):
        import shlex
        cmd = backend.build_remove_key_command("host name", "al ice", 22, "QUJD123")
        argv = shlex.split(cmd)
        self.assertIn("al ice@host name", argv)

    def test_key_match_token_reads_blob(self):
        import os, tempfile
        with tempfile.NamedTemporaryFile("w", suffix=".pub", delete=False) as fh:
            fh.write("ssh-ed25519 AAAAB3NzaC1lZDI1NTE5AAAAIFakeBlobKeyDataComment== some comment\n")
            path = fh.name
        try:
            token, fallback = backend.key_match_token(path)
            self.assertEqual(token, "AAAAB3NzaC1lZDI1NTE5AAAAIFakeBlobKeyDataComment==")
            self.assertFalse(fallback)
        finally:
            os.unlink(path)

    def test_key_match_token_falls_back_to_basename(self):
        token, fallback = backend.key_match_token("/nonexistent/thumbturn_ed25519.pub")
        self.assertEqual(token, "thumbturn_ed25519")
        self.assertTrue(fallback)


class CheckPublicKeyTest(unittest.TestCase):
    KEY_TYPE = "ssh-ed25519"
    BLOB = "AAAAC3NzaC1lZDI1NTE5AAAAIThumbturnTestBlob+/="

    def command(self, port=22):
        return backend.build_check_key_command(
            "203.0.113.9", "alice", port, self.KEY_TYPE, self.BLOB
        )

    def run_remote(self, authorized_keys):
        """Run the remote half of the command locally against a fixture
        ~/.ssh/authorized_keys (None = file absent). Returns (rc, stdout)."""
        import os, shlex, subprocess, tempfile
        remote = shlex.split(self.command())[-1]
        with tempfile.TemporaryDirectory() as home:
            if authorized_keys is not None:
                os.makedirs(os.path.join(home, ".ssh"))
                with open(os.path.join(home, ".ssh", "authorized_keys"), "w") as fh:
                    fh.write(authorized_keys)
            ak = os.path.join(home, ".ssh", "authorized_keys")
            before = open(ak).read() if authorized_keys is not None else None
            proc = subprocess.run(
                ["sh", "-c", remote], env={"HOME": home, "PATH": os.environ["PATH"]},
                capture_output=True, text=True, timeout=10,
            )
            if authorized_keys is not None:
                # Read-only: same content, and no backup/temp files created.
                self.assertEqual(open(ak).read(), before)
                self.assertEqual(os.listdir(os.path.join(home, ".ssh")), ["authorized_keys"])
            else:
                self.assertEqual(os.listdir(home), [])
        return proc.returncode, proc.stdout

    def test_command_shape(self):
        import shlex
        argv = shlex.split(self.command(port=2222))
        self.assertEqual(argv[:4], ["ssh", "-p", "2222", "alice@203.0.113.9"])
        self.assertEqual(len(argv), 5)
        self.assertIn(self.BLOB, argv[-1])
        self.assertIn(self.KEY_TYPE, argv[-1])
        self.assertNotIn("-p", shlex.split(self.command(port=22)))

    def test_present(self):
        rc, out = self.run_remote(
            f"ssh-rsa AAAAother other@x\n{self.KEY_TYPE} {self.BLOB} thumbturn_ed25519\n"
        )
        self.assertEqual(rc, 0)
        self.assertIn("key IS present", out)
        self.assertIn("(1 matching line(s))", out)

    def test_present_with_other_options(self):
        # Still present, but not as Send key would write it (no IP limit
        # wanted here): a distinct code, so Send key can flash.
        rc, out = self.run_remote(f'from="10.0.0.0/8",restrict {self.KEY_TYPE} {self.BLOB} c\n')
        self.assertEqual(rc, backend.CHECK_RC_OTHER_OPTIONS)
        self.assertIn("key IS present", out)
        self.assertIn("but not with no options", out)
        self.assertEqual(backend.key_status_from_exit("check", rc), backend.KEY_PRESENT)
        self.assertEqual(backend.key_source_from_exit("check", rc, ""), "?")

    def test_absent_other_key_or_partial_match(self):
        rc, out = self.run_remote(
            "ssh-ed25519 AAAAsomeoneElse bob@x\n"
            f"ssh-rsa {self.BLOB} wrong-type\n"
            f"ssh-ed25519 {self.BLOB}EXTRA longer-blob\n"
            "# thumbturn_ed25519 mentioned in a comment only\n"
        )
        self.assertEqual(rc, backend.CHECK_RC_ABSENT)
        self.assertIn("key NOT present", out)

    def test_no_authorized_keys(self):
        rc, out = self.run_remote(None)
        self.assertEqual(rc, backend.CHECK_RC_NO_FILE)
        self.assertIn("there is no ", out)
        self.assertIn("/.ssh/authorized_keys on the remote", out)

    def test_broken_awk_is_an_error_not_absent(self):
        import os, shlex, subprocess, tempfile
        remote = shlex.split(self.command())[-1]
        with tempfile.TemporaryDirectory() as home:
            os.makedirs(os.path.join(home, ".ssh"))
            open(os.path.join(home, ".ssh", "authorized_keys"), "w").write("x\n")
            fakebin = os.path.join(home, "bin")
            os.makedirs(fakebin)
            with open(os.path.join(fakebin, "awk"), "w") as fh:
                fh.write("#!/bin/sh\nexit 2\n")
            os.chmod(os.path.join(fakebin, "awk"), 0o755)
            proc = subprocess.run(["sh", "-c", remote], timeout=10,
                                  env={"HOME": home, "PATH": fakebin + ":/usr/bin:/bin"})
            self.assertEqual(proc.returncode, backend.CHECK_RC_ERROR)

    def test_read_public_key_fields(self):
        import os, tempfile
        with tempfile.NamedTemporaryFile("w", suffix=".pub", delete=False) as fh:
            fh.write(f"\n{self.KEY_TYPE} {self.BLOB} thumbturn_ed25519\n")
            path = fh.name
        try:
            self.assertEqual(backend.read_public_key_fields(path), (self.KEY_TYPE, self.BLOB))
        finally:
            os.unlink(path)
        self.assertIsNone(backend.read_public_key_fields("/nonexistent/x.pub"))

    def test_read_public_key_fields_rejects_unsafe_type(self):
        import os, tempfile
        with tempfile.NamedTemporaryFile("w", suffix=".pub", delete=False) as fh:
            fh.write(f'ssh"ed25519 {self.BLOB}\n')
            path = fh.name
        try:
            self.assertIsNone(backend.read_public_key_fields(path))
        finally:
            os.unlink(path)


class KeyStatusTrackingTest(unittest.TestCase):
    def test_exit_code_mapping(self):
        f = backend.key_status_from_exit
        self.assertEqual(f("send", 0), "present")
        self.assertIsNone(f("send", 1))
        self.assertIsNone(f("send", backend.CHECK_RC_ERROR))
        self.assertIsNone(f("check", backend.CHECK_RC_ERROR))
        self.assertEqual(f("check", 0), "present")
        self.assertEqual(f("check", backend.CHECK_RC_ABSENT), "absent")
        self.assertEqual(f("check", backend.CHECK_RC_NO_FILE), "absent")
        for rc in (1, 2, 127, 255):  # ssh / shell failures say nothing
            self.assertIsNone(f("check", rc))
        self.assertEqual(f("remove", 0), "absent")
        self.assertIsNone(f("remove", 255))
        self.assertIsNone(f("bogus", 0))

    def test_wrapper_writes_exit_code_atomically(self):
        import os, subprocess, tempfile
        with tempfile.TemporaryDirectory() as tmp:
            result = os.path.join(tmp, "res ult")  # space: quoting matters
            for command, expected in (("true", "0"), ("sh -c 'exit 10'", "10")):
                subprocess.run(["bash", "-c", backend.wrap_with_result_file(command, result)],
                               check=False, timeout=10)
                with open(result) as fh:
                    self.assertEqual(fh.read().strip(), expected)
                self.assertFalse(os.path.exists(result + ".tmp"))

    FP = "SHA256:" + "A" * 43
    FP_NEW = "SHA256:" + "B" * 43

    def fake_backend(self, hosts, current_fp=FP):
        from types import SimpleNamespace
        from unittest import mock
        from thumbturn.config import ThumbturnConfig
        conf = ThumbturnConfig()
        conf.hosts = hosts
        fake = SimpleNamespace(
            _config=conf, _config_error="", _persist=mock.Mock(return_value=True),
            keyStatusUpdated=mock.Mock(), keySourceIpUpdated=mock.Mock(), toast=mock.Mock(),
            _key_pending={}, _key_timer=mock.Mock(),
            _current_key_fingerprint=lambda: current_fp,
        )
        fake._known_ssh_server = lambda t: backend.Backend._known_ssh_server(fake, t)
        fake._merge_ssh_servers = lambda h: backend.Backend._merge_ssh_servers(fake, h)
        return fake

    def test_result_updates_all_matching_saved_hosts(self):
        from thumbturn.config import HostEntry
        hosts = [
            HostEntry(host="nas", user="pc", hostname="192.168.150.200"),
            HostEntry(host="nas-alias", user="pc", hostname="192.168.150.200"),
            HostEntry(host="nas2", user="pc", port=2222, hostname="192.168.150.200"),
            HostEntry(host="other", user="root", hostname="192.168.150.200"),
        ]
        fake = self.fake_backend(hosts)
        track = {"action": "check", "user": "pc", "port": 22, "address": "192.168.150.200",
                 "fingerprint": self.FP}
        backend.Backend._apply_key_result(fake, track, 0)
        self.assertEqual([h.key_status for h in hosts], ["present", "present", "unknown", "unknown"])
        self.assertEqual([h.key_fingerprint for h in hosts], [self.FP, self.FP, "", ""])
        fake._persist.assert_called_once()
        fake.keyStatusUpdated.emit.assert_called_once_with("pc", 22, "192.168.150.200", "present")

        backend.Backend._apply_key_result(fake, dict(track, action="remove"), 0)
        self.assertEqual(hosts[0].key_status, "absent")

    def test_inconclusive_result_changes_nothing(self):
        from thumbturn.config import HostEntry
        hosts = [HostEntry(host="nas", user="pc", key_status="present", key_fingerprint=self.FP)]
        fake = self.fake_backend(hosts)
        track = {"action": "check", "user": "pc", "port": 22, "address": "nas", "fingerprint": self.FP}
        backend.Backend._apply_key_result(fake, track, 255)
        self.assertEqual(hosts[0].key_status, "present")
        fake._persist.assert_not_called()
        fake.keyStatusUpdated.emit.assert_not_called()
        self.assertIn("unchanged", fake.toast.emit.call_args[0][0])

    def test_result_ignored_when_key_changed_during_flow(self):
        from thumbturn.config import HostEntry
        hosts = [HostEntry(host="nas", user="pc")]
        fake = self.fake_backend(hosts, current_fp=self.FP_NEW)
        track = {"action": "send", "user": "pc", "port": 22, "address": "nas", "fingerprint": self.FP}
        backend.Backend._apply_key_result(fake, track, 0)
        self.assertEqual(hosts[0].key_status, "unknown")
        fake.keyStatusUpdated.emit.assert_not_called()
        self.assertIn("changed", fake.toast.emit.call_args[0][0])

    def test_load_shows_statuses_only_for_current_key(self):
        import json
        from thumbturn.config import HostEntry
        hosts = [HostEntry(host="a", user="pc", key_status="present", key_fingerprint=self.FP),
                 HostEntry(host="b", user="pc", key_status="absent", key_fingerprint=self.FP_NEW)]
        fake = self.fake_backend(hosts, current_fp=self.FP)
        rows = json.loads(backend.Backend.loadHostsJson(fake))
        self.assertEqual([r["key_status"] for r in rows], ["present", "unknown"])
        self.assertNotIn("key_fingerprint", rows[0])
        self.assertEqual(backend.Backend.keyStatusFor(fake, "pc", 22, "A"), "present")
        self.assertEqual(backend.Backend.keyStatusFor(fake, "pc", 22, "b"), "unknown")
        fake = self.fake_backend(hosts, current_fp=None)  # key unreadable
        rows = json.loads(backend.Backend.loadHostsJson(fake))
        self.assertEqual([r["key_status"] for r in rows], ["unknown", "unknown"])

    def test_save_stamps_current_fingerprint(self):
        from thumbturn.config import HostEntry
        hosts = [HostEntry(host="a", user="pc"), HostEntry(host="b", user="pc")]
        hosts[0].key_status = "present"  # as sent by QML: no fingerprint
        fake = self.fake_backend([], current_fp=self.FP)
        backend.Backend._stamp_key_fingerprints(fake, hosts)
        self.assertEqual([(h.key_status, h.key_fingerprint) for h in hosts],
                         [("present", self.FP), ("unknown", "")])
        hosts[0].key_status = "present"
        backend.Backend._stamp_key_fingerprints(self.fake_backend([], current_fp=None), hosts)
        self.assertEqual((hosts[0].key_status, hosts[0].key_fingerprint), ("unknown", ""))

    def test_save_round_trip_keeps_key_status(self):
        # Regression: rows from QML (collectJson) carry key_status but no
        # fingerprint; Save/Apply used to drop every status to unknown.
        import json
        from unittest import mock
        from thumbturn.config import HostEntry
        hosts = [HostEntry(host="nas-pc", user="pc", hostname="192.168.150.200",
                           key_status="present", key_fingerprint=self.FP),
                 HostEntry(host="mele", user="mele", key_status="absent", key_fingerprint=self.FP),
                 HostEntry(host="new", user="pc")]
        fake = self.fake_backend(hosts)
        fake._parse_hosts = lambda j: backend.Backend._parse_hosts(fake, j)
        fake._stamp_key_fingerprints = lambda h: backend.Backend._stamp_key_fingerprints(fake, h)
        rows = json.loads(backend.Backend.loadHostsJson(fake))
        qml_rows = [{k: r[k] for k in ("host", "hostname", "user", "port", "remark",
                                       "enabled", "key_status")} for r in reversed(rows)]
        with mock.patch.object(backend.audit, "log"):
            out = backend.Backend.saveHosts(fake, json.dumps(qml_rows))
        self.assertTrue(out["ok"], out)
        # Success is a toast; the Remotes status line is cleared.
        self.assertTrue(out["toasted"])
        fake.toast.emit.assert_called_once_with("Saved 3 host(s).")
        self.assertEqual([(h.host, h.key_status, h.key_fingerprint) for h in fake._config.hosts],
                         [("new", "unknown", ""), ("mele", "absent", self.FP),
                          ("nas-pc", "present", self.FP)])
        rows = json.loads(backend.Backend.loadHostsJson(fake))
        self.assertEqual([r["key_status"] for r in rows], ["unknown", "absent", "present"])
        # A bogus status from QML is not trusted.
        qml_rows[0]["key_status"] = "maybe"
        with mock.patch.object(backend.audit, "log"):
            backend.Backend.saveHosts(fake, json.dumps(qml_rows))
        self.assertEqual(fake._config.hosts[0].key_status, "unknown")

    def test_poll_picks_up_result_file(self):
        import os, tempfile, time
        from unittest import mock
        fake = self.fake_backend([])
        fake._apply_key_result = mock.Mock()
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(os.environ, {"XDG_RUNTIME_DIR": tmp}):
                directory = backend.paths.key_results_dir()
                directory.mkdir(parents=True)
                track = {"action": "send", "user": "pc", "port": 22, "address": "nas"}
                fake._key_pending = {"tok1": dict(track, started=time.monotonic()),
                                     "tok2": dict(track, started=time.monotonic())}
                (directory / "tok1").write_text("0\n")
                backend.Backend._poll_key_results(fake)
                fake._apply_key_result.assert_called_once()
                self.assertEqual(fake._apply_key_result.call_args[0][1], 0)
                self.assertFalse((directory / "tok1").exists())
                self.assertEqual(list(fake._key_pending), ["tok2"])
                fake._key_timer.stop.assert_not_called()

                (directory / "tok2").write_text("255\n")
                backend.Backend._poll_key_results(fake)
                self.assertEqual(fake._key_pending, {})
                fake._key_timer.stop.assert_called_once()

    def test_fingerprint_matches_ssh_keygen(self):
        import os, shutil, subprocess, tempfile
        if not shutil.which("ssh-keygen"):
            self.skipTest("ssh-keygen not installed")
        with tempfile.TemporaryDirectory() as tmp:
            key = os.path.join(tmp, "k")
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "test", "-f", key],
                           check=True, timeout=30)
            out = subprocess.run(["ssh-keygen", "-l", "-E", "sha256", "-f", key + ".pub"],
                                 check=True, capture_output=True, text=True, timeout=30).stdout
            self.assertEqual(backend.public_key_fingerprint(key + ".pub"), out.split()[1])
        self.assertIsNone(backend.key_fingerprint("not base64!"))
        self.assertIsNone(backend.public_key_fingerprint("/nonexistent/k.pub"))

    def test_key_link_icon_registered(self):
        self.assertTrue(backend._PAGE_ICONS["key-link"].is_file())


class EnvFileTest(unittest.TestCase):
    def test_missing(self):
        r = backend.read_env_file("/nonexistent/thumbturn.env")
        self.assertEqual((r["exists"], r["text"], r["error"]), (False, "", ""))

    def test_reads_text(self):
        import os, tempfile
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "thumbturn.env")
            open(path, "w").write("KEY_USER=ssh-for-ai\nDESKTOP_USER=alice\n")
            r = backend.read_env_file(path)
            self.assertEqual((r["exists"], r["error"], r["truncated"]), (True, "", False))
            self.assertEqual(r["text"], "KEY_USER=ssh-for-ai\nDESKTOP_USER=alice\n")

    def test_unreadable_reports_error(self):
        import os, tempfile
        if os.geteuid() == 0:
            self.skipTest("root can read anything")
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "thumbturn.env")
            open(path, "w").write("X=1\n")
            os.chmod(path, 0)
            r = backend.read_env_file(path)
            self.assertTrue(r["exists"])
            self.assertTrue(r["error"])
            self.assertEqual(r["text"], "")

    def test_large_file_truncated_and_bad_utf8_replaced(self):
        import os, tempfile
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "thumbturn.env")
            open(path, "wb").write(b"\xff" + b"a" * (backend.ENV_FILE_MAX_BYTES + 10))
            r = backend.read_env_file(path)
            self.assertTrue(r["truncated"])
            self.assertEqual(len(r["text"]), backend.ENV_FILE_MAX_BYTES)
            self.assertTrue(r["text"].startswith("\ufffd"))


if __name__ == "__main__":
    unittest.main()


class TestConnectionTest(unittest.TestCase):
    """The Remotes tab's Test button: an interactive ssh user@alias."""

    def test_command_uses_the_alias_and_keeps_the_exit_status(self):
        import os, shlex, subprocess, tempfile
        command = backend.build_test_ssh_command("ai-box", "pc")
        self.assertTrue(command.startswith("ssh pc@ai-box;"))
        self.assertNotIn("-p", shlex.split(command.split(";")[0]))  # the alias's config decides the port
        with tempfile.TemporaryDirectory() as tmp:
            fake = os.path.join(tmp, "ssh")
            with open(fake, "w") as fh:
                fh.write('#!/bin/sh\necho "fake ssh $*"\nexit 3\n')
            os.chmod(fake, 0o755)
            proc = subprocess.run(["bash", "-c", command], capture_output=True, text=True,
                                  env={"PATH": f"{tmp}:{os.environ['PATH']}"}, timeout=10)
        self.assertEqual(proc.returncode, 3)
        self.assertIn("fake ssh pc@ai-box", proc.stdout)
        self.assertIn("Thumbturn: ssh exited with status 3", proc.stdout)

    def fake(self):
        from types import SimpleNamespace
        from unittest import mock
        return SimpleNamespace(toast=mock.Mock(), _launch_key_terminal=mock.Mock(return_value=True),
                               _send_key_fallback=mock.Mock())

    def test_invalid_input_is_refused(self):
        for alias, user in (("", "pc"), ("web*", "pc"), ("-oFoo", "pc"), ("a b", "pc"),
                            ("ai-box", ""), ("ai-box", "Bad User")):
            fake = self.fake()
            backend.Backend.testConnection(fake, alias, user, True)
            fake._launch_key_terminal.assert_not_called()
            fake.toast.emit.assert_called_once()
            self.assertTrue(fake.toast.emit.call_args[0][0].startswith("Test:"), (alias, user))

    def test_opens_a_terminal_by_alias(self):
        from unittest import mock
        with mock.patch.object(backend.shutil, "which", lambda name: "/usr/bin/" + name):
            fake = self.fake()
            backend.Backend.testConnection(fake, " ai-box ", "pc", True)
            args, kwargs = fake._launch_key_terminal.call_args
            self.assertEqual(args[0], backend.build_test_ssh_command("ai-box", "pc"))
            self.assertEqual(kwargs["component"], "thumbturn-ssh-test")
            self.assertEqual(kwargs["note"], "")
            self.assertNotIn("track", kwargs)  # no key status from a test
            off = self.fake()
            backend.Backend.testConnection(off, "ai-box", "pc", False)
            self.assertIn("not ticked", off._launch_key_terminal.call_args[1]["note"])


class ApplyHostsToastTest(unittest.TestCase):
    """A successful Apply reports through a toast; a failure stays on the page."""

    def run_apply(self, result):
        from types import SimpleNamespace
        from unittest import mock
        fake = SimpleNamespace(
            toast=mock.Mock(), _parse_hosts=mock.Mock(return_value=([], None)),
            _stamp_key_fingerprints=mock.Mock(), _merge_ssh_servers=mock.Mock(),
            _config=SimpleNamespace(hosts=None),
            _persist=mock.Mock(return_value=True), keyuser="ssh-for-ai")
        with mock.patch.object(backend.sshconfig, "apply_config", return_value=result), \
                mock.patch.object(backend.audit, "log"):
            return fake, backend.Backend.applyHosts(fake, "[]")

    def test_success_is_a_toast(self):
        from thumbturn.sshconfig import ApplyResult
        fake, out = self.run_apply(ApplyResult(True, "ssh config updated and validated"))
        fake.toast.emit.assert_called_once_with("ssh config updated and validated")
        self.assertEqual(out, {"ok": True, "saved": True,
                               "message": "ssh config updated and validated", "toasted": True})

    def test_backup_note_goes_into_the_toast(self):
        from thumbturn.sshconfig import ApplyResult
        fake, out = self.run_apply(ApplyResult(True, "ssh config updated and validated",
                                               backup_created=True))
        self.assertIn("config.thumbturn-bak", fake.toast.emit.call_args[0][0])
        self.assertTrue(out["toasted"])

    def test_failure_is_not_a_toast(self):
        from thumbturn.sshconfig import ApplyResult
        fake, out = self.run_apply(ApplyResult(False, "ssh -G rejected the config"))
        fake.toast.emit.assert_not_called()
        self.assertEqual(out, {"ok": False, "saved": True,
                               "message": "ssh -G rejected the config"})


class HostsInSyncSlotTest(unittest.TestCase):
    """backend.hostsInSyncWithSshConfig: what makes the Remotes tab's Apply blink."""

    def test_uses_parsed_rows_and_cached_keyword_probe(self):
        from types import SimpleNamespace
        from unittest import mock

        from thumbturn import backend, sshconfig
        from thumbturn.config import HostEntry

        hosts = [HostEntry(host="box1", user="alice", port=22, enabled=True)]
        fake = SimpleNamespace(_parse_hosts=lambda js: (hosts, ""), keyuser="ssh-for-ai", _ssh_keywords=None)
        fake._ssh_keyword_support = lambda: backend.Backend._ssh_keyword_support(fake)
        with mock.patch.object(sshconfig, "probe_ssh_keyword", return_value=False) as probe, \
                mock.patch.object(sshconfig, "in_sync", return_value=True) as in_sync:
            self.assertTrue(backend.Backend.hostsInSyncWithSshConfig(fake, "[]"))
            self.assertTrue(backend.Backend.hostsInSyncWithSshConfig(fake, "[]"))
        self.assertEqual(probe.call_count, 2)  # two keywords, once per app run
        in_sync.assert_called_with(hosts, "ssh-for-ai", password_auth=False, kbd_interactive=False)

    def test_rows_apply_would_refuse_are_not_applied(self):
        from types import SimpleNamespace

        from thumbturn import backend

        fake = SimpleNamespace(_parse_hosts=lambda js: ([], "row 1: port out of range"))
        self.assertFalse(backend.Backend.hostsInSyncWithSshConfig(fake, "[]"))
