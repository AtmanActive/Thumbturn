import shutil
import unittest

from thumbturn import paths, sshconfig
from thumbturn.config import HostEntry

HOSTS = [
    HostEntry(host="box1", user="alice", port=22, enabled=True),
    HostEntry(host="box2.example.com", user="bob", port=2222, enabled=True),
]

HOSTS_RICH = [
    HostEntry(host="jump", user="alice", port=22, enabled=True,
              hostname="203.0.113.9", remark="bastion in the DC"),
    HostEntry(host="web1", user="deploy", port=2222, enabled=True, remark="no newlines\nhere"),
    HostEntry(host="plain", user="alice", port=22, enabled=True),
]
KEY_USER = "ssh-for-ai"

USER_CONFIG = (
    "# my own comment\n"
    "Host personal\n"
    "    HostName personal.example.com\n"
    "\n"
    "Host *\n"
    "    ServerAliveInterval 60\n"
)


def render(hosts=HOSTS):
    return sshconfig.render_block(hosts, KEY_USER, password_auth=True, kbd_interactive=True)


class RenderTest(unittest.TestCase):
    def test_block_contents(self):
        block = render()
        self.assertIn("# BEGIN thumbturn (managed; do not edit)", block)
        self.assertIn("# END thumbturn (managed; do not edit)", block)
        self.assertIn("Host box1\n", block)
        self.assertIn("User alice\n", block)
        self.assertIn("Port 22\n", block)
        self.assertIn("Host box2.example.com\n", block)
        self.assertIn(f"IdentityFile /var/lib/{KEY_USER}/thumbturn_ed25519.pub", block)
        self.assertIn(f"IdentityAgent /run/{KEY_USER}/gate.sock", block)
        self.assertIn("IdentitiesOnly yes", block)
        self.assertIn("PasswordAuthentication yes", block)
        self.assertIn("KbdInteractiveAuthentication yes", block)
        self.assertLess(block.index("Host box1"), block.index("Host box2.example.com"))

    def test_hostname_and_remark_rendered(self):
        block = sshconfig.render_block(HOSTS_RICH, KEY_USER)
        self.assertIn("# Remark: bastion in the DC\nHost jump\n", block)
        self.assertIn("Host jump\n    HostName 203.0.113.9\n    User alice\n", block)
        # remark line always directly precedes its Host line
        lines = block.splitlines()
        for i, line in enumerate(lines):
            if line == "Host jump":
                self.assertEqual(lines[i - 1], "# Remark: bastion in the DC")
            if line == "Host web1":
                self.assertEqual(lines[i - 1], "# Remark: no newlines here")
        # remark line appears exactly where expected and is single-line
        self.assertEqual(sum(1 for l in lines if l.startswith("# Remark:")), 2)

    def test_hostname_and_remark_omitted_when_empty(self):
        block = sshconfig.render_block([HOSTS_RICH[2]], KEY_USER)
        self.assertIn("Host plain\n", block)
        self.assertNotIn("HostName", block)
        self.assertNotIn("# Remark:", block)

    def test_probes_can_omit_password_auth(self):
        block = sshconfig.render_block(HOSTS, KEY_USER, password_auth=False, kbd_interactive=False)
        self.assertNotIn("PasswordAuthentication", block)
        self.assertNotIn("KbdInteractiveAuthentication", block)


class MergeTest(unittest.TestCase):
    def test_merge_into_empty(self):
        merged = sshconfig.merge_config("", HOSTS, KEY_USER)
        self.assertTrue(merged.startswith("# BEGIN thumbturn"))
        self.assertIn("# END thumbturn (managed; do not edit)\n", merged)

    def test_user_content_preserved(self):
        merged = sshconfig.merge_config(USER_CONFIG, HOSTS, KEY_USER)
        self.assertIn("# my own comment", merged)
        self.assertIn("Host personal", merged)
        self.assertIn("Host *\n", merged)
        self.assertIn("ServerAliveInterval 60", merged)

    def test_block_precedes_user_content(self):
        merged = sshconfig.merge_config(USER_CONFIG, HOSTS, KEY_USER)
        self.assertLess(merged.index("# END thumbturn"), merged.index("# my own comment"))

    def test_merge_is_idempotent(self):
        once = sshconfig.merge_config(USER_CONFIG, HOSTS, KEY_USER)
        twice = sshconfig.merge_config(once, HOSTS, KEY_USER)
        self.assertEqual(once, twice)

    def test_old_block_replaced(self):
        old = sshconfig.merge_config(USER_CONFIG, HOSTS[:1], KEY_USER)
        new = sshconfig.merge_config(old, HOSTS, KEY_USER)
        self.assertIn("Host box2.example.com", new)
        self.assertEqual(new.count("# BEGIN thumbturn"), 1)
        self.assertEqual(new.count("# END thumbturn"), 1)
        self.assertEqual(new.count("Host box1\n"), 1)

    def test_strip_only_removes_markers_block(self):
        text = USER_CONFIG + "# BEGIN thumbturn (managed; do not edit)\nHost bogus\n# END thumbturn (managed; do not edit)\nHost trailing\n"
        stripped = sshconfig.strip_managed_block(text)
        self.assertNotIn("Host bogus", stripped)
        self.assertIn("Host trailing", stripped)
        self.assertIn("Host *", stripped)


class InSyncTest(unittest.TestCase):
    """Whether ~/.ssh/config holds what Apply would write (Apply blinks if not)."""

    def setUp(self):
        import tempfile
        from pathlib import Path

        self.tmp = tempfile.TemporaryDirectory()
        self.cfg = Path(self.tmp.name) / "config"

    def tearDown(self):
        self.tmp.cleanup()

    def apply(self, hosts):
        result = sshconfig.apply_config(hosts, KEY_USER, config_path=self.cfg,
                                        backup_path=str(self.cfg) + ".bak",
                                        validator=lambda path: (True, ""), probe=lambda kw: True)
        self.assertTrue(result.ok, result.message)

    def in_sync(self, hosts, **kwargs):
        return sshconfig.in_sync(hosts, KEY_USER, config_path=self.cfg, **kwargs)

    def test_in_sync_right_after_apply(self):
        self.cfg.write_text(USER_CONFIG, encoding="utf-8")
        self.apply(HOSTS_RICH)
        self.assertTrue(self.in_sync(HOSTS_RICH))
        # Rows that are off are not written, so they do not count.
        off = HostEntry(host="spare", user="x", port=22, enabled=False)
        self.assertTrue(self.in_sync(HOSTS_RICH + [off]))

    def test_any_change_that_apply_would_write_is_out_of_sync(self):
        self.apply(HOSTS)
        import dataclasses
        for change in (dict(port=2223), dict(user="carol"), dict(hostname="198.51.100.1"),
                       dict(remark="new"), dict(enabled=False), dict(host="box9")):
            changed = [dataclasses.replace(HOSTS[0], **change), HOSTS[1]]
            self.assertFalse(self.in_sync(changed), change)
        self.assertFalse(self.in_sync(list(reversed(HOSTS))))   # order is written too
        self.assertFalse(self.in_sync(HOSTS[:1]))               # a host removed
        self.assertFalse(self.in_sync(HOSTS, password_auth=False))  # other auth lines

    def test_edits_to_the_file_itself_count(self):
        self.apply(HOSTS)
        text = self.cfg.read_text(encoding="utf-8")
        self.cfg.write_text(text.replace("    Port 2222\n", "    Port 2299\n"), encoding="utf-8")
        self.assertFalse(self.in_sync(HOSTS))
        # Outside the block is the user's own: no effect.
        self.apply(HOSTS)
        self.cfg.write_text(self.cfg.read_text(encoding="utf-8") + "Host extra\n", encoding="utf-8")
        self.assertTrue(self.in_sync(HOSTS))
        # CRLF line ends are still the same block.
        self.cfg.write_text(self.cfg.read_text(encoding="utf-8").replace("\n", "\r\n"), encoding="utf-8")
        self.assertTrue(self.in_sync(HOSTS))

    def test_no_block(self):
        off = [HostEntry(host="spare", user="x", port=22, enabled=False)]
        self.assertTrue(self.in_sync([]))      # no file, nothing to write
        self.assertTrue(self.in_sync(off))
        self.assertFalse(self.in_sync(HOSTS))
        self.cfg.write_text(USER_CONFIG, encoding="utf-8")
        self.assertTrue(self.in_sync(off))
        self.assertFalse(self.in_sync(HOSTS))
        # Apply with nothing on still writes an (empty) block: in sync too.
        self.apply(off)
        self.assertTrue(self.in_sync(off))

    def test_broken_or_doubled_blocks_are_out_of_sync(self):
        block = render()
        self.cfg.write_text(block + "\n" + block, encoding="utf-8")
        self.assertFalse(self.in_sync(HOSTS))
        self.cfg.write_text(block.replace(sshconfig.CONFIG_END + "\n", ""), encoding="utf-8")
        self.assertFalse(self.in_sync(HOSTS))

    def test_unreadable_is_out_of_sync(self):
        self.cfg.mkdir()  # reading a directory fails
        self.assertFalse(self.in_sync([]))


class ApplyTest(unittest.TestCase):
    def setUp(self):
        import tempfile

        self.tmp = tempfile.TemporaryDirectory()
        self.cfg = self.tmp.name + "/config"
        self.bak = self.tmp.name + "/config.thumbturn-bak"

    def tearDown(self):
        self.tmp.cleanup()

    def _apply(self, hosts=HOSTS, validator=lambda path: (True, ""), probe=lambda kw: True):
        return sshconfig.apply_config(
            hosts,
            KEY_USER,
            config_path=self.cfg,
            backup_path=self.bak,
            validator=validator,
            probe=probe,
        )

    def test_fresh_apply_creates_file(self):
        result = self._apply()
        self.assertTrue(result.ok, result.message)
        with open(self.cfg, encoding="utf-8") as fh:
            content = fh.read()
        self.assertIn("Host box1", content)

    def test_backup_created_once(self):
        with open(self.cfg, "w", encoding="utf-8") as fh:
            fh.write(USER_CONFIG)
        first = self._apply()
        self.assertTrue(first.ok)
        self.assertTrue(first.backup_created)
        with open(self.bak, encoding="utf-8") as fh:
            self.assertEqual(fh.read(), USER_CONFIG)
        second = self._apply()
        self.assertTrue(second.ok)
        self.assertFalse(second.backup_created)

    def test_validation_failure_restores_backup(self):
        with open(self.cfg, "w", encoding="utf-8") as fh:
            fh.write(USER_CONFIG)
        result = self._apply(validator=lambda path: (False, "boom"))
        self.assertFalse(result.ok)
        self.assertTrue(result.restored)
        with open(self.cfg, encoding="utf-8") as fh:
            self.assertEqual(fh.read(), USER_CONFIG)

    def test_validation_failure_without_previous_file_removes_new_file(self):
        result = self._apply(validator=lambda path: (False, "boom"))
        self.assertFalse(result.ok)
        import os

        self.assertFalse(os.path.exists(self.cfg))

    def test_only_enabled_hosts_are_written(self):
        hosts = [
            HostEntry(host="on", user="a", port=22, enabled=True),
            HostEntry(host="off", user="a", port=22, enabled=False),
        ]
        result = self._apply(hosts=hosts)
        self.assertTrue(result.ok)
        with open(self.cfg, encoding="utf-8") as fh:
            content = fh.read()
        self.assertIn("Host on", content)
        self.assertNotIn("Host off", content)

    def test_mode_is_0600(self):
        import os
        import stat

        self._apply()
        mode = stat.S_IMODE(os.stat(self.cfg).st_mode)
        self.assertEqual(mode, 0o600)

    @unittest.skipUnless(shutil.which("ssh"), "ssh not available")
    def test_generated_config_passes_real_ssh_g(self):
        # Real validator, mocked probes: this is exactly what the app does,
        # minus the network. ssh -G never connects.
        result = sshconfig.apply_config(
            HOSTS,
            KEY_USER,
            config_path=self.cfg,
            backup_path=self.bak,
            probe=lambda kw: True,
        )
        self.assertTrue(result.ok, result.message)


if __name__ == "__main__":
    unittest.main()
