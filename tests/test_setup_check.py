import os
import pwd
import stat
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from thumbturn import setup_check

CURRENT_USER = pwd.getpwuid(os.getuid()).pw_name


def fake_pwd_entry(name, uid, shell, home="/home/x"):
    entry = pwd.struct_passwd((name, "x", uid, 1000, "", home, shell))
    return entry


class CheckAccountTest(unittest.TestCase):
    def test_missing_account_fails(self):
        with mock.patch.object(setup_check.pwd, "getpwnam", side_effect=KeyError("nope")):
            result = setup_check.check_account("ssh-for-ai")
        self.assertFalse(result.ok)
        self.assertEqual(result.key, "account")
        self.assertEqual(result.action_label, "Create account")

    def test_root_uid_rejected(self):
        entry = fake_pwd_entry("ssh-for-ai", 0, "/usr/sbin/nologin")
        with mock.patch.object(setup_check.pwd, "getpwnam", return_value=entry):
            result = setup_check.check_account("ssh-for-ai")
        self.assertFalse(result.ok)
        self.assertIn("uid is 0", result.detail)

    def test_bash_shell_rejected(self):
        entry = fake_pwd_entry("ssh-for-ai", 900, "/bin/bash")
        with mock.patch.object(setup_check.pwd, "getpwnam", return_value=entry):
            result = setup_check.check_account("ssh-for-ai")
        self.assertFalse(result.ok)

    def test_nologin_shell_accepted(self):
        for shell in ("/usr/sbin/nologin", "/sbin/nologin"):
            entry = fake_pwd_entry("ssh-for-ai", 900, shell)
            with mock.patch.object(setup_check.pwd, "getpwnam", return_value=entry):
                result = setup_check.check_account("ssh-for-ai")
            self.assertTrue(result.ok, shell)


class CheckPackagesTest(unittest.TestCase):
    def test_all_present(self):
        result = setup_check.check_packages(which=lambda cmd: "/usr/bin/" + cmd)
        self.assertTrue(result.ok)

    def test_pkexec_required(self):
        self.assertIn("pkexec", setup_check.REQUIRED_COMMANDS)
        self.assertEqual(setup_check.REQUIRED_COMMANDS["pkexec"], "pkexec")
        which = lambda cmd: None if cmd == "pkexec" else "/usr/bin/" + cmd
        result = setup_check.check_packages(which=which)
        self.assertFalse(result.ok)
        self.assertIn("pkexec", result.detail)
        self.assertIn("privileged actions", result.detail)

    def test_missing_reports_names(self):
        which = lambda cmd: None if cmd in ("socat", "setfacl") else "/usr/bin/" + cmd
        result = setup_check.check_packages(which=which)
        self.assertFalse(result.ok)
        self.assertIn("socat", result.detail)
        self.assertIn("setfacl", result.detail)


class CheckScriptsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.assets = root / "assets"
        self.helper = root / "helper"  # absent unless a test makes it
        self.sbin = root / "sbin"
        self.actions = root / "actions"
        self.rules = root / "rules.d"
        for d in (self.assets / "scripts", self.sbin, self.actions, self.rules):
            d.mkdir(parents=True)
        for name in setup_check.HELPER_SCRIPTS:
            (self.assets / "scripts" / name).write_text(f"#!/bin/bash\n# {name}\n", encoding="utf-8")
        self.env_file = root / "thumbturn.env"
        self.log_file = root / "thumbturn.log"
        self.log_file.write_text("", encoding="utf-8")
        self.log_file.chmod(0o444)  # readable, not writable, as installed
        self.env_file.write_text(
            f"KEY_USER=ssh-for-ai\nLOG_FILE='{self.log_file}'\n", encoding="utf-8"
        )
        (self.actions / "thumbturn.policy").write_text("<policyconfig/>", encoding="utf-8")
        (self.rules / "thumbturn.rules").write_text(
            'if (subject.user != "somebody") { return polkit.Result.NO; }', encoding="utf-8"
        )

    def tearDown(self):
        self.tmp.cleanup()

    def _run(self, **overrides):
        kwargs = dict(
            sbin_dir=self.sbin,
            env_file=self.env_file,
            polkit_actions_dir=self.actions,
            polkit_rules_dir=self.rules,
            assets_dir=self.assets,
            desktop_user="somebody",
            helper_dir=self.helper,
        )
        kwargs.update(overrides)
        return setup_check.check_scripts(**kwargs)

    def _install_all(self):
        for name in setup_check.HELPER_SCRIPTS:
            dest = self.sbin / name
            dest.write_text((self.assets / "scripts" / name).read_text(encoding="utf-8"), encoding="utf-8")
            dest.chmod(0o755)

    def test_all_present_and_current(self):
        self._install_all()
        result = self._run()
        self.assertTrue(result.ok, result.detail)

    def test_missing_script_fails(self):
        result = self._run()
        self.assertFalse(result.ok)
        self.assertIn("missing", result.detail)

    def test_stale_script_fails(self):
        self._install_all()
        stale = self.sbin / "thumbturn-arm"
        stale.write_text("#!/bin/bash\n# tampered\n", encoding="utf-8")
        result = self._run()
        self.assertFalse(result.ok)
        self.assertIn("thumbturn-arm", result.detail)

    def _make_helper(self, **different):
        """The Setup helper's copy: the app's scripts, some with other content."""
        (self.helper / "assets" / "scripts").mkdir(parents=True)
        for name in setup_check.HELPER_SCRIPTS:
            text = different.get(name, (self.assets / "scripts" / name).read_text(encoding="utf-8"))
            (self.helper / "assets" / "scripts" / name).write_text(text, encoding="utf-8")

    def test_out_of_date_helper_is_named_as_the_cause(self):
        # The app was updated, the helper (bootstrap.sh's copy) was not:
        # Install scripts puts the old script back, so say what fixes it.
        old = "#!/bin/bash\n# old tamper check\n"
        self._install_all()
        (self.sbin / "thumbturn-tamper-check").write_text(old, encoding="utf-8")
        self._make_helper(**{"thumbturn-tamper-check": old})
        result = self._run()
        self.assertFalse(result.ok)
        self.assertTrue(result.detail.startswith(
            f"thumbturn-tamper-check: the Setup helper's own copy in {self.helper} is older"), result.detail)
        self.assertIn("sudo ./bootstrap.sh", result.detail)
        self.assertIn("(stale)", result.detail)

    def test_current_helper_is_not_blamed(self):
        self._install_all()
        (self.sbin / "thumbturn-arm").write_text("#!/bin/bash\n# tampered\n", encoding="utf-8")
        self._make_helper()
        result = self._run()
        self.assertFalse(result.ok)
        self.assertNotIn("bootstrap", result.detail)
        # And an up-to-date install passes whatever the helper holds.
        self._install_all()
        self.assertTrue(self._run().ok)

    def test_missing_env_file_fails(self):
        self._install_all()
        self.env_file.unlink()
        result = self._run()
        self.assertFalse(result.ok)
        self.assertIn("thumbturn.env", result.detail)

    def test_env_without_log_file_fails(self):
        self._install_all()
        self.env_file.write_text("KEY_USER=ssh-for-ai\n", encoding="utf-8")
        result = self._run()
        self.assertFalse(result.ok)
        self.assertIn("LOG_FILE", result.detail)

    def test_missing_audit_log_fails(self):
        self._install_all()
        self.log_file.unlink()
        result = self._run()
        self.assertFalse(result.ok)
        self.assertIn("audit log", result.detail)

    @unittest.skipIf(os.geteuid() == 0, "root can write anything")
    def test_writable_audit_log_fails(self):
        # The desktop user's entries go through the log service; a log they
        # can write to was set up by an older version.
        self._install_all()
        self.log_file.chmod(0o644)
        result = self._run()
        self.assertFalse(result.ok)
        self.assertIn("is writable by this user", result.detail)

    @unittest.skipIf(os.geteuid() == 0, "root can read anything")
    def test_unreadable_audit_log_fails(self):
        self._install_all()
        self.log_file.chmod(0o200)
        result = self._run()
        self.assertFalse(result.ok)
        self.assertIn("not readable", result.detail)

    def test_env_value_reads_quoted_values(self):
        self.assertEqual(setup_check.env_value(self.env_file, "LOG_FILE"), str(self.log_file))
        self.assertIsNone(setup_check.env_value(self.env_file, "NOPE"))

    def test_rules_without_desktop_user_fails(self):
        self._install_all()
        (self.rules / "thumbturn.rules").write_text("// no match here\n", encoding="utf-8")
        result = self._run()
        self.assertFalse(result.ok)


class CheckSystemdTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.sd = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def _write_units(self):
        from thumbturn import paths

        assets = paths.ASSETS_DIR
        agent = (assets / "systemd" / "thumbturn-agent.service").read_text(encoding="utf-8")
        agent = agent.replace("@KEY_USER@", "ssh-for-ai").replace("@SBIN@", "/usr/local/sbin")
        gate = (assets / "systemd" / "thumbturn-gate.service").read_text(encoding="utf-8")
        gate = (
            gate.replace("@KEY_USER@", "ssh-for-ai")
            .replace("@SBIN@", "/usr/local/sbin")
            .replace("@SOCAT@", shutil_which_socat())
        )
        (self.sd / "thumbturn-agent.service").write_text(agent, encoding="utf-8")
        (self.sd / "thumbturn-gate.service").write_text(gate, encoding="utf-8")
        for name in ("thumbturn-log.socket", "thumbturn-log@.service"):
            text = (assets / "systemd" / name).read_text(encoding="utf-8")
            text = (text.replace("@DESKTOP_USER@", "somebody")
                    .replace("@SBIN@", "/usr/local/sbin")
                    .replace("@LOG_FILE@", "/var/log/thumbturn.log"))
            (self.sd / name).write_text(text, encoding="utf-8")

    def _check(self, runner=None, **kwargs):
        kwargs.setdefault("helper_dir", self.sd / "no-helper")
        return setup_check.check_systemd(
            "ssh-for-ai", systemd_dir=self.sd, runner=runner or self._systemctl_runner(),
            desktop_user="somebody", log_file="/var/log/thumbturn.log", **kwargs)

    @staticmethod
    def _systemctl_runner(agent_state="enabled", gate_state="disabled", log_state="enabled"):
        def runner(argv, **kwargs):
            class Result:
                returncode = 0
                stderr = ""

                def __init__(self, stdout):
                    self.stdout = stdout

            unit = argv[-1]
            if "thumbturn-agent" in unit:
                return Result(agent_state + "\n")
            if "thumbturn-log" in unit:
                return Result(log_state + "\n")
            return Result(gate_state + "\n")

        return runner

    def test_all_good(self):
        self._write_units()
        result = self._check(self._systemctl_runner())
        self.assertTrue(result.ok, result.detail)

    def test_missing_unit_fails(self):
        result = self._check(self._systemctl_runner())
        self.assertFalse(result.ok)

    def test_modified_unit_fails(self):
        self._write_units()
        (self.sd / "thumbturn-agent.service").write_text("[Unit]\nDescription=evil\n", encoding="utf-8")
        result = self._check(self._systemctl_runner())
        self.assertFalse(result.ok)
        self.assertIn("agent", result.detail)

    def test_gate_enabled_fails(self):
        self._write_units()
        result = self._check(self._systemctl_runner(agent_state="enabled", gate_state="enabled"))
        self.assertFalse(result.ok)

    def test_gate_enabled_runtime_fails(self):
        self._write_units()
        result = self._check(self._systemctl_runner(agent_state="enabled", gate_state="enabled-runtime"))
        self.assertFalse(result.ok)

    def test_gate_alias_fails(self):
        self._write_units()
        result = self._check(self._systemctl_runner(agent_state="enabled", gate_state="alias"))
        self.assertFalse(result.ok)

    def test_gate_static_passes(self):
        # The gate unit has no [Install] section, so systemd reports "static".
        self._write_units()
        result = self._check(self._systemctl_runner(agent_state="enabled", gate_state="static"))
        self.assertTrue(result.ok, result.detail)

    def test_gate_masked_passes(self):
        self._write_units()
        result = self._check(self._systemctl_runner(agent_state="enabled", gate_state="masked"))
        self.assertTrue(result.ok, result.detail)

    def test_log_socket_disabled_fails(self):
        self._write_units()
        result = self._check(self._systemctl_runner(log_state="disabled"))
        self.assertFalse(result.ok)
        self.assertIn("thumbturn-log.socket", result.detail)

    def test_log_units_missing_fail(self):
        self._write_units()
        (self.sd / "thumbturn-log@.service").unlink()
        result = self._check()
        self.assertFalse(result.ok)
        self.assertIn("thumbturn-log@.service missing", result.detail)

    def test_log_unit_for_another_desktop_user_fails(self):
        self._write_units()
        result = setup_check.check_systemd(
            "ssh-for-ai", systemd_dir=self.sd, runner=self._systemctl_runner(),
            desktop_user="someone-else", log_file="/var/log/thumbturn.log",
            helper_dir=self.sd / "no-helper")
        self.assertFalse(result.ok)
        self.assertIn("thumbturn-log.socket differs", result.detail)

    def test_out_of_date_helper_unit_template_is_named(self):
        from thumbturn import paths
        self._write_units()
        unit = self.sd / "thumbturn-agent.service"
        unit.write_text(unit.read_text(encoding="utf-8") + "# old\n", encoding="utf-8")
        helper = self.sd / "helper"
        (helper / "assets" / "systemd").mkdir(parents=True)
        for name in ("thumbturn-agent.service", "thumbturn-gate.service",
                     "thumbturn-log.socket", "thumbturn-log@.service"):
            text = (paths.ASSETS_DIR / "systemd" / name).read_text(encoding="utf-8")
            (helper / "assets" / "systemd" / name).write_text(
                text + ("# old\n" if name == "thumbturn-agent.service" else ""), encoding="utf-8")
        result = self._check(helper_dir=helper)
        self.assertFalse(result.ok)
        self.assertTrue(result.detail.startswith("thumbturn-agent.service: the Setup helper's own copy"),
                        result.detail)
        self.assertIn("then click Install systemd units", result.detail)

    def test_agent_disabled_fails(self):
        self._write_units()
        result = self._check(self._systemctl_runner(agent_state="disabled"))
        self.assertFalse(result.ok)


def shutil_which_socat() -> str:
    import shutil

    return shutil.which("socat") or "/usr/bin/socat"


class CheckKeyTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name) / "keyhome"
        self.priv = self.home / "private"
        self.priv.mkdir(parents=True)
        os.chmod(self.home, 0o755)
        os.chmod(self.priv, 0o700)
        self.key = self.priv / "thumbturn_ed25519"
        self.key.write_text("PRIVATE KEY MATERIAL\n", encoding="utf-8")
        os.chmod(self.key, 0o600)
        self.pub = self.home / "thumbturn_ed25519.pub"
        self.pub.write_text("ssh-ed25519 AAAAtest comment\n", encoding="utf-8")
        os.chmod(self.pub, 0o644)

    def tearDown(self):
        self.tmp.cleanup()

    def test_private_key_ok_when_unreadable(self):
        result = setup_check.check_private_key(
            CURRENT_USER, key_home=str(self.home), access=lambda p, m: False
        )
        self.assertTrue(result.ok, result.detail)

    def test_private_key_fails_when_readable(self):
        result = setup_check.check_private_key(
            CURRENT_USER, key_home=str(self.home), access=lambda p, m: True
        )
        self.assertFalse(result.ok)
        self.assertIn("readable", result.detail)

    def test_private_key_wrong_mode(self):
        os.chmod(self.key, 0o644)
        result = setup_check.check_private_key(
            CURRENT_USER, key_home=str(self.home), access=lambda p, m: False
        )
        self.assertFalse(result.ok)
        self.assertIn("0644", result.detail)

    def test_private_key_missing(self):
        self.key.unlink()
        result = setup_check.check_private_key(
            CURRENT_USER, key_home=str(self.home), access=lambda p, m: False
        )
        self.assertFalse(result.ok)

    def test_public_key_ok(self):
        result = setup_check.check_public_key(
            CURRENT_USER, key_home=str(self.home), access=lambda p, m: True
        )
        self.assertTrue(result.ok, result.detail)

    def test_public_key_wrong_mode(self):
        os.chmod(self.pub, 0o600)
        result = setup_check.check_public_key(
            CURRENT_USER, key_home=str(self.home), access=lambda p, m: True
        )
        self.assertFalse(result.ok)

    def test_public_key_missing(self):
        self.pub.unlink()
        result = setup_check.check_public_key(
            CURRENT_USER, key_home=str(self.home), access=lambda p, m: True
        )
        self.assertFalse(result.ok)


class RenderUnitTest(unittest.TestCase):
    def test_render_unit_replaces_all_placeholders(self):
        from thumbturn import setup_check

        for template in ("thumbturn-agent.service", "thumbturn-gate.service",
                         "thumbturn-log.socket", "thumbturn-log@.service"):
            rendered = setup_check.render_unit(template, "ssh-for-ai", desktop_user="ssh-for-ai",
                                               log_file="/var/log/thumbturn.log")
            self.assertNotRegex(rendered, r"@[A-Z_]+@")
            self.assertIn("ssh-for-ai", rendered)


if __name__ == "__main__":
    unittest.main()
