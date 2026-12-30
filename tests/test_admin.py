"""Tests for the privileged helper's pure rendering helpers and CLI safety.

Nothing here executes a privileged operation: rendering functions are
pure, and CLI tests only exercise argument validation that exits before
touching the system.
"""

import unittest
from pathlib import Path
from unittest import mock

from thumbturn import admin


class RenderTest(unittest.TestCase):
    def test_render_env_contains_all_keys(self):
        env = admin.render_env("desktop", "ssh-for-ai", "/usr/bin/socat",
                               "/usr/bin/ssh-agent", "/usr/bin/ssh-add", "/usr/bin/setfacl")
        expected = [
            "DESKTOP_USER=desktop",
            "KEY_USER=ssh-for-ai",
            "KEY_HOME=/var/lib/ssh-for-ai",
            "PRIV_DIR=/var/lib/ssh-for-ai/private",
            "PRIV_KEY=/var/lib/ssh-for-ai/private/thumbturn_ed25519",
            "PUB_KEY=/var/lib/ssh-for-ai/thumbturn_ed25519.pub",
            "RUN_DIR=/run/ssh-for-ai",
            "AGENT_SOCK=/run/ssh-for-ai/agent.sock",
            "GATE_SOCK=/run/ssh-for-ai/gate.sock",
            "DEFAULT_ARM_MINUTES=30",
            "MAX_ARM_MINUTES=1800",
            "TIMER_UNIT=thumbturn-off",
            "AGENT_UNIT=thumbturn-agent.service",
            "GATE_UNIT=thumbturn-gate.service",
            "SSH_AGENT=/usr/bin/ssh-agent",
            "SSH_ADD=/usr/bin/ssh-add",
            "SOCAT=/usr/bin/socat",
            "SETFACL=/usr/bin/setfacl",
            "LOCK_FILE=/run/thumbturn/thumbturn.lock",
            "SBIN=/usr/local/sbin",
            "LOG_SOCK=/run/thumbturn/log.sock",
            "THUMBTURN_RUN=/run/thumbturn",
            "THUMBTURN_LIB=/var/lib/thumbturn",
        ]
        for line in expected:
            self.assertIn(line + "\n", env, line)

    def test_render_env_quotes_unsafe_values(self):
        env = admin.render_env("desk top", "ssh-for-ai", "/usr/bin/socat",
                               "/usr/bin/ssh-agent", "/usr/bin/ssh-add", "/usr/bin/setfacl")
        self.assertIn("DESKTOP_USER='desk top'\n", env)

    def test_agent_unit_rendering(self):
        unit = admin.render_agent_unit("ssh-for-ai")
        self.assertIn("User=ssh-for-ai", unit)
        self.assertIn("RuntimeDirectory=ssh-for-ai", unit)
        self.assertIn("ExecStart=/usr/local/sbin/thumbturn-agent-run", unit)
        self.assertNotIn("@", unit)
        self.assertIn("[Install]", unit)  # agent is enabled at boot

    def test_gate_unit_rendering(self):
        unit = admin.render_gate_unit("ssh-for-ai", "/usr/bin/socat")
        # socat runs as root; the tracker drops to the key user for the relay.
        self.assertNotIn("\nUser=", unit)
        self.assertIn("NoNewPrivileges=yes", unit)
        self.assertIn("/usr/bin/socat", unit)
        self.assertIn("/run/ssh-for-ai/gate.sock", unit)
        self.assertIn("EXEC:/usr/local/sbin/thumbturn-gate-track,nofork", unit)
        self.assertIn("/usr/local/sbin/thumbturn-grant-socket", unit)
        self.assertNotIn("@", unit)
        self.assertNotIn("WantedBy", unit)  # gate must never start at boot

    def test_log_units_render(self):
        with mock.patch.object(admin, "log_file_path", return_value="/var/log/thumbturn.log"):
            sock = admin.render_log_unit("thumbturn-log.socket", "alice")
            service = admin.render_log_unit("thumbturn-log@.service", "alice")
        self.assertIn("ListenStream=/run/thumbturn/log.sock", sock)
        self.assertIn("SocketUser=alice", sock)
        self.assertIn("SocketMode=0600", sock)
        self.assertIn("Accept=yes", sock)
        self.assertIn("WantedBy=sockets.target", sock)
        self.assertIn("ExecStart=/usr/local/sbin/thumbturn-logd", service)
        self.assertIn("ReadWritePaths=-/var/log/thumbturn.log", service)
        self.assertIn("StandardInput=socket", service)
        for text in (sock, service):
            self.assertNotRegex(text, r"@[A-Z_]+@")

    def test_polkit_rules_render(self):
        rules = admin.render_polkit_rules("alice")
        self.assertIn('"alice"', rules)
        self.assertIn("thumbturn.gate.arm", rules)
        self.assertIn("thumbturn.gate.disarm", rules)
        self.assertNotIn("@DESKTOP_USER@", rules)

    def test_polkit_policy_actions(self):
        policy = admin.render_polkit_policy()
        self.assertIn('id="thumbturn.gate.arm"', policy)
        self.assertIn('id="thumbturn.gate.disarm"', policy)
        self.assertIn("/usr/local/sbin/thumbturn-arm", policy)
        self.assertIn("/usr/local/sbin/thumbturn-disarm", policy)
        self.assertIn('<allow_active>auth_self</allow_active>', policy)
        self.assertNotIn("<allow_active>auth_admin</allow_active>", policy)
        self.assertIn("<allow_active>yes</allow_active>", policy)


class CliSafetyTest(unittest.TestCase):
    """Argument validation must exit before any privileged operation."""

    def _patched(self):
        import io
        import contextlib
        return contextlib.redirect_stderr(io.StringIO()), mock.patch.object(
            admin, "require_root", lambda: None
        )

    def test_non_root_run_never_writes_the_system_audit_log(self):
        # The unit tests run admin.main without root: a refused invocation
        # must not reach the real /var/log/thumbturn.log.
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            fake_log = Path(tmp) / "thumbturn.log"
            fake_log.write_text("", encoding="utf-8")
            quiet, patched = self._patched()
            with patched, quiet, mock.patch.object(admin, "log_file_path", lambda: str(fake_log)), \
                    mock.patch.object(admin, "_audit_path", None), \
                    mock.patch.object(admin.os, "geteuid", lambda: 1000):
                with self.assertRaises(SystemExit):
                    admin.main(["create-account", "--keyuser", "not a valid name!"])
            self.assertEqual(fake_log.read_text(encoding="utf-8"), "")

    def test_invalid_keyuser_rejected_before_any_work(self):
        quiet, patched = self._patched()
        with patched, quiet:
            with self.assertRaises(SystemExit) as cm:
                admin.main(["create-account", "--keyuser", "not a valid name!"])
        self.assertEqual(cm.exception.code, 1)

    def test_invalid_desktop_user_rejected(self):
        quiet, patched = self._patched()
        with patched, quiet:
            with self.assertRaises(SystemExit) as cm:
                admin.main(["create-account", "--keyuser", "okname", "--desktop-user", "bad name!"])
        self.assertEqual(cm.exception.code, 1)

    def test_same_user_rejected(self):
        quiet, patched = self._patched()
        with patched, quiet:
            with self.assertRaises(SystemExit) as cm:
                admin.main(["create-account", "--keyuser", "same", "--desktop-user", "same"])
        self.assertEqual(cm.exception.code, 1)


if __name__ == "__main__":
    unittest.main()
