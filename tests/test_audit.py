"""Audit log: line format, the app/admin writers, the shell logger and
the helper scripts. Nothing here touches the real /var/log or /etc."""

import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from thumbturn import audit, backend, paths, setup_check

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "thumbturn"))
import admin  # noqa: E402  (stdlib-only helper, imported as a module)

LINE_RE = re.compile(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}: \[([^\]]+)\] (.*)$")
SCRIPTS = paths.ASSETS_DIR / "scripts"
SYSTEMD = paths.ASSETS_DIR / "systemd"


def read_lines(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read().splitlines()


class FormatTest(unittest.TestCase):
    def test_app_line_format(self):
        line = audit.format_line("thumbturn-app", "started")
        self.assertTrue(line.endswith("\n"))
        m = LINE_RE.match(line.rstrip("\n"))
        self.assertIsNotNone(m, line)
        self.assertEqual(m.groups(), ("thumbturn-app", "started"))

    def test_admin_line_format_matches_app(self):
        when = 1_700_000_000
        self.assertEqual(
            admin.format_audit_line("x", "a\nb\r", when),
            audit.format_line("x", "a\nb\r", when),
        )

    def test_multiline_message_stays_on_one_line(self):
        line = audit.format_line("c", "one\ntwo\r\nthree")
        self.assertEqual(line.count("\n"), 1)
        self.assertIn("one | two  | three", line)


class AppWriterTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.log = Path(self.tmp.name) / "thumbturn.log"
        self.env = Path(self.tmp.name) / "thumbturn.env"
        # LOG_SOCK points into the temp dir too: without it audit.log falls
        # back to the real /run/thumbturn/log.sock and, on a machine where
        # Thumbturn is installed, writes into the real audit log.
        self.env.write_text(f"KEY_USER=ssh-for-ai\nLOG_FILE='{self.log}'\n"
                            f"LOG_SOCK={Path(self.tmp.name) / 'absent.sock'}\n", encoding="utf-8")
        self.addCleanup(audit.enable, False)

    def tearDown(self):
        self.tmp.cleanup()

    def test_log_path_from_env_file(self):
        self.assertEqual(audit.log_path(str(self.env)), str(self.log))

    def test_log_path_default(self):
        self.assertEqual(audit.log_path(str(self.env) + ".missing"), "/var/log/thumbturn.log")

    def test_disabled_by_default_writes_nothing(self):
        self.log.write_text("", encoding="utf-8")
        audit.enable(False)
        with mock.patch.object(paths, "ENV_FILE", str(self.env)):
            self.assertFalse(audit.log("nope"))
        self.assertEqual(self.log.read_text(encoding="utf-8"), "")

    def test_enabled_appends(self):
        self.log.write_text("existing\n", encoding="utf-8")
        audit.enable()
        with mock.patch.object(paths, "ENV_FILE", str(self.env)):
            self.assertTrue(audit.log("started"))
            self.assertTrue(audit.log("exited"))
        lines = read_lines(self.log)
        self.assertEqual(lines[0], "existing")
        self.assertEqual([LINE_RE.match(x).groups() for x in lines[1:]],
                         [("thumbturn-app", "started"), ("thumbturn-app", "exited")])

    def test_never_creates_the_file(self):
        audit.enable()
        with mock.patch.object(paths, "ENV_FILE", str(self.env)):
            self.assertFalse(audit.log("hello"))
        self.assertFalse(self.log.exists())


class AdminWriterTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.log = Path(self.tmp.name) / "thumbturn.log"
        self.log.write_text("", encoding="utf-8")
        patcher = mock.patch.object(admin, "_audit_path", str(self.log))
        patcher.start()
        self.addCleanup(patcher.stop)

    def tearDown(self):
        self.tmp.cleanup()

    def test_log_prints_and_audits(self):
        with mock.patch("builtins.print"):
            admin.log("wrote /etc/thumbturn.env")
            admin.log("journal tail", audit_it=False)
        lines = read_lines(self.log)
        self.assertEqual(len(lines), 1)
        self.assertEqual(LINE_RE.match(lines[0]).groups(),
                         ("thumbturn-admin", "wrote /etc/thumbturn.env"))

    def test_die_audits_the_error(self):
        with mock.patch("builtins.print"), self.assertRaises(SystemExit):
            admin.die("boom")
        self.assertEqual(LINE_RE.match(read_lines(self.log)[0]).group(2), "error: boom")

    def test_run_audits_command_and_status(self):
        admin.run(["true"])
        admin.run(["false"], audit_it=False)
        lines = read_lines(self.log)
        self.assertEqual(len(lines), 1)
        self.assertEqual(LINE_RE.match(lines[0]).group(2), "ran: true (exit 0)")

    def test_systemctl_queries_are_not_audited(self):
        with mock.patch.object(admin.subprocess, "run") as run:
            run.return_value = subprocess.CompletedProcess([], 0, "", "")
            admin._systemctl("is-active", "x.service")
            admin._systemctl("restart", "x.service")
        lines = read_lines(self.log)
        self.assertEqual(len(lines), 1)
        self.assertIn("ran: systemctl restart x.service (exit 0)", lines[0])

    def test_env_defines_log_file(self):
        env = admin.render_env("desktop", "ssh-for-ai", "/usr/bin/socat",
                               "/usr/bin/ssh-agent", "/usr/bin/ssh-add", "/usr/bin/setfacl")
        self.assertIn("LOG_FILE=/var/log/thumbturn.log\n", env)

    def test_acl_entries(self):
        with mock.patch.object(admin, "account_exists", return_value=True):
            self.assertEqual(admin.log_acl_entries("alice", "ssh-for-ai"),
                             ["u:alice:r", "u:ssh-for-ai:w"])
        with mock.patch.object(admin, "account_exists", return_value=False):
            self.assertEqual(admin.log_acl_entries("alice", "ssh-for-ai"), ["u:alice:r"])

    def test_log_file_path_from_env(self):
        env = Path(self.tmp.name) / "thumbturn.env"
        env.write_text("LOG_FILE=/var/log/other.log\n", encoding="utf-8")
        with mock.patch.object(admin, "ENV_FILE", str(env)):
            self.assertEqual(admin.log_file_path(), "/var/log/other.log")
        with mock.patch.object(admin, "ENV_FILE", str(env) + ".missing"):
            self.assertEqual(admin.log_file_path(), "/var/log/thumbturn.log")


class ScriptAssetsTest(unittest.TestCase):
    def test_admin_and_checks_install_the_same_scripts(self):
        self.assertEqual(tuple(admin.HELPER_SCRIPTS), tuple(setup_check.HELPER_SCRIPTS))
        for name in admin.HELPER_SCRIPTS:
            self.assertTrue((SCRIPTS / name).is_file(), name)

    def test_every_helper_script_logs_start_and_exit(self):
        for name in admin.HELPER_SCRIPTS:
            # Not bash, or logs per connection / per command under its own name.
            if name in ("thumbturn-log", "thumbturn-logd", "thumbturn-gate-conn",
                        "thumbturn-gate-track", "thumbturn-tamper-check"):
                continue
            text = (SCRIPTS / name).read_text(encoding="utf-8")
            self.assertIn(f'"${{SBIN}}/thumbturn-log" {name} ', text, name)
            self.assertRegex(text, r'audit "started', name)
            self.assertIn("""trap 'audit "exited (status $?)"' EXIT""", text, name)

    @unittest.skipUnless(shutil.which("bash"), "bash required")
    def test_installers_survive_a_missing_env_file(self):
        # On a fresh system there is no /etc/thumbturn.env yet; under
        # pipefail the LOG_FILE lookup must not end the script.
        repo = paths.PACKAGE_DIR.parent
        for name in ("bootstrap.sh", "install_requirements_as_sudo_instead_of_bootstrap.sh"):
            lines = (repo / name).read_text(encoding="utf-8").splitlines()
            lookups = [x for x in lines if x.startswith("LOG_FILE=") or x.startswith("set -")]
            self.assertTrue(any("/etc/thumbturn.env" in x for x in lookups), name)
            prologue = "\n".join(lookups).replace("/etc/thumbturn.env", "/nonexistent/thumbturn.env")
            res = subprocess.run(["bash", "-c", prologue + '\necho "reached ${LOG_FILE}"'],
                                 capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, (name, res.stderr))
            self.assertEqual(res.stdout.strip(), "reached /var/log/thumbturn.log", name)

    def test_uninstall_removes_every_installed_piece(self):
        text = (paths.PACKAGE_DIR.parent / "uninstall.sh").read_text(encoding="utf-8")
        for name in (*admin.HELPER_SCRIPTS, "thumbturn-admin"):
            self.assertIn(f"/usr/local/sbin/{name}", text, name)
        for piece in ("/etc/systemd/system/thumbturn-agent.service",
                      "/etc/systemd/system/thumbturn-gate.service",
                      "/etc/systemd/system/thumbturn-log.socket",
                      "/etc/systemd/system/thumbturn-log@.service",
                      "thumbturn-log.socket", "/run/thumbturn", "/var/lib/thumbturn",
                      "thumbturn-off.timer", "/usr/local/lib/thumbturn",
                      "/usr/share/polkit-1/actions/thumbturn.policy",
                      "/usr/share/polkit-1/actions/thumbturn-admin.policy",
                      "/etc/polkit-1/rules.d/thumbturn.rules", "chattr -a",
                      "autostart/thumbturn.desktop", "applications/thumbturn.desktop",
                      "hicolor/scalable/apps/thumbturn.svg", '"$CONFIG_HOME/Thumbturn"',
                      '"$CACHE_HOME/Thumbturn"', '"$RUNTIME_HOME/Thumbturn"',
                      '"$STATE_HOME/Thumbturnstaterc"', ".ssh/config.thumbturn-bak"):
            self.assertIn(piece, text, piece)

    def test_units_log_start_and_stop_without_blocking(self):
        for unit in ("thumbturn-agent.service", "thumbturn-gate.service"):
            text = (SYSTEMD / unit).read_text(encoding="utf-8")
            self.assertIn(f"ExecStartPre=-+@SBIN@/thumbturn-log {unit} ", text)
            self.assertIn(f"ExecStopPost=-+@SBIN@/thumbturn-log --unit-result {unit} ", text)


@unittest.skipUnless(shutil.which("bash"), "bash required")
class ShellLoggerTest(unittest.TestCase):
    """Runs copies of the scripts with /etc/thumbturn.env pointed at a
    temporary env file, and fake systemctl/setfacl on PATH."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.sbin = root / "sbin"
        self.bin = root / "bin"
        self.sbin.mkdir()
        self.bin.mkdir()
        self.log = root / "thumbturn.log"
        self.log.write_text("", encoding="utf-8")
        self.env = root / "thumbturn.env"
        self.env.write_text(
            "\n".join([
                f"SBIN={self.sbin}",
                f"LOG_FILE={self.log}",
                f"LOCK_FILE={root / 'run' / 'lock'}",
                f"THUMBTURN_RUN={root / 'run'}",
                f"RUN_DIR={root / 'no-such-run-dir'}",
                f"GATE_SOCK={root / 'gate.sock'}",
                "GATE_UNIT=thumbturn-gate.service",
                "TIMER_UNIT=thumbturn-off",
                "KEY_USER=ssh-for-ai",
                "DESKTOP_USER=alice",
                "SETFACL=/bin/true",
            ]) + "\n",
            encoding="utf-8",
        )
        for name in ("thumbturn-log", "thumbturn-disarm"):
            text = (SCRIPTS / name).read_text(encoding="utf-8")
            (self.sbin / name).write_text(text.replace("/etc/thumbturn.env", str(self.env)),
                                          encoding="utf-8")
            (self.sbin / name).chmod(0o755)
        self.calls = root / "systemctl.calls"
        fake = self.bin / "systemctl"
        fake.write_text(f'#!/bin/sh\necho "$*" >> {self.calls}\n', encoding="utf-8")
        fake.chmod(0o755)
        # The root helpers disarm runs after closing the gate, as stubs.
        self.helper_calls = root / "helpers.calls"
        for name in ("thumbturn-gate-track", "thumbturn-tamper-check"):
            stub = self.sbin / name
            stub.write_text(f'#!/bin/sh\necho "{name} $*" >> {self.helper_calls}\n', encoding="utf-8")
            stub.chmod(0o755)

    def tearDown(self):
        self.tmp.cleanup()

    def _env(self, **extra):
        env = {"PATH": f"{self.bin}:/usr/bin:/bin", "HOME": self.tmp.name}
        env.update(extra)
        return env

    def entries(self):
        return [LINE_RE.match(x).groups() for x in read_lines(self.log)]

    def test_logger_line_and_unit_result(self):
        subprocess.run([str(self.sbin / "thumbturn-log"), "comp", "hello", "world"],
                       check=True, env=self._env())
        subprocess.run([str(self.sbin / "thumbturn-log"), "--unit-result", "x.service", "stopped"],
                       check=True,
                       env=self._env(SERVICE_RESULT="success", EXIT_CODE="exited", EXIT_STATUS="0"))
        subprocess.run([str(self.sbin / "thumbturn-log"), "comp", "a\nb"], check=True, env=self._env())
        self.assertEqual(self.entries(), [
            ("comp", "hello world"),
            ("x.service", "stopped (result: success, exit: exited 0)"),
            ("comp", "a | b"),
        ])

    def test_logger_never_fails(self):
        self.log.unlink()
        self.log.mkdir()  # unwritable target
        proc = subprocess.run([str(self.sbin / "thumbturn-log"), "comp", "x"], env=self._env())
        self.assertEqual(proc.returncode, 0)

    def test_disarm_logs_every_step(self):
        proc = subprocess.run([str(self.sbin / "thumbturn-disarm")], env=self._env(PKEXEC_UID="1000"),
                              capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        entries = self.entries()
        self.assertTrue(all(c == "thumbturn-disarm" for c, _ in entries), entries)
        messages = [m for _, m in entries]
        self.assertEqual(messages[0], "started (by uid 1000 via pkexec)")
        self.assertIn("stopped thumbturn-gate.service", messages)
        self.assertIn("disarmed", messages)
        self.assertEqual(messages[-1], "exited (status 0)")
        # Close first, then sever, then check the remotes.
        calls = self.calls.read_text(encoding="utf-8").splitlines()
        self.assertEqual(calls[0], "stop thumbturn-gate.service")
        self.assertEqual(self.helper_calls.read_text(encoding="utf-8").splitlines(),
                         ["thumbturn-gate-track sever", "thumbturn-tamper-check verify"])
        self.assertTrue((Path(self.tmp.name) / "run").is_dir())

    def test_disarm_from_timer_names_the_timer(self):
        subprocess.run([str(self.sbin / "thumbturn-disarm")], env=self._env(INVOCATION_ID="abc"),
                       check=True, capture_output=True)
        self.assertEqual(self.entries()[0][1], "started (by systemd (timer thumbturn-off expired))")


def load_script(name):
    """Import one of the Python helper scripts (they have no .py suffix)."""
    import importlib.machinery
    import importlib.util

    path = str(SCRIPTS / name)
    module_name = name.replace("-", "_")
    loader = importlib.machinery.SourceFileLoader(module_name, path)
    spec = importlib.util.spec_from_loader(module_name, loader)
    module = importlib.util.module_from_spec(spec)
    saved = sys.dont_write_bytecode
    sys.dont_write_bytecode = True  # never leave a __pycache__ in assets/
    try:
        loader.exec_module(module)
    finally:
        sys.dont_write_bytecode = saved
    return module


def load_gate_conn():
    return load_script("thumbturn-gate-conn")


class GateConnUnitTest(unittest.TestCase):
    def setUp(self):
        self.gc = load_gate_conn()

    def frame(self, mtype, payload=b""):
        import struct
        return struct.pack(">IB", len(payload) + 1, mtype) + payload

    def ext(self, name, rest=b""):
        import struct
        raw = name.encode()
        return self.frame(27, struct.pack(">I", len(raw)) + raw + rest)

    def test_reader_splits_messages_across_split_reads(self):
        reader = self.gc.MessageReader(1024)
        stream = self.frame(11) + self.frame(13, b"x" * 300) + self.frame(13, b"y") + self.frame(99)
        got = []
        for i in range(0, len(stream), 3):  # worst case: headers split mid-way
            got += reader.feed(stream[i:i + 3])
        self.assertEqual([t for t, _ in got], [11, 13, 13, 99])
        self.assertEqual(b"".join(f for _, f in got), stream)
        self.assertFalse(reader.incomplete)

    def test_reader_flags_partial_zero_and_oversized(self):
        partial = self.gc.MessageReader(1024)
        self.assertEqual(partial.feed(self.frame(14, b"sig")[:-1]), [])
        self.assertTrue(partial.incomplete)
        for bad in (b"\x00\x00\x00\x00\x05", self.frame(13, b"z" * 2000)):
            reader = self.gc.MessageReader(1024)
            reader.feed(bad)
            self.assertTrue(reader.broken)

    def test_reader_skips_payloads_it_does_not_keep(self):
        reader = self.gc.MessageReader(1 << 20, keep=lambda t: t != 17)
        got = reader.feed(self.frame(17, b"secret" * 1000) + self.frame(11))
        self.assertEqual(got, [(17, None), (11, self.frame(11))])

    def test_allow_list(self):
        refusal = self.gc.refusal
        self.assertIsNone(refusal(11, self.frame(11)))
        self.assertIsNone(refusal(13, self.frame(13, b"x")))
        self.assertIsNone(refusal(27, self.ext("session-bind@openssh.com", b"more")))
        self.assertIsNone(refusal(27, self.ext("query")))
        self.assertEqual(refusal(19, None), "remove all keys")
        self.assertEqual(refusal(22, None), "lock agent")
        self.assertEqual(refusal(17, None), "add key")
        self.assertEqual(refusal(99, None), "type 99")
        self.assertEqual(refusal(27, self.ext("evil\n@x")), "extension evil @x")
        self.assertEqual(refusal(27, self.frame(27, b"\x00\x00\x09\x00ab")), "extension (malformed)")

    def test_relay_refuses_in_order_and_logs(self):
        import socket
        client, client_end = socket.socketpair()
        agent, agent_end = socket.socketpair()
        logged = []
        log = type("Log", (), {"write": lambda self, m: logged.append(m)})()
        allow = type("Tracker", (), {"allow_sign": lambda self: True})()
        relay = self.gc.Relay(client, agent, log, allow)
        failure = self.frame(5)
        # list keys goes to the agent; remove-all must wait for its reply.
        relay.from_client(self.frame(11) + self.frame(19) + self.frame(13, b"data"))
        agent_end.settimeout(1)
        self.assertEqual(agent_end.recv(100), self.frame(11) + self.frame(13, b"data"))
        client_end.setblocking(False)
        with self.assertRaises(BlockingIOError):
            client_end.recv(100)  # no reply yet, not even the refusal
        relay.from_agent(self.frame(12, b"keys"))
        relay.from_agent(self.frame(14, b"sig"))
        client_end.setblocking(True)
        client_end.settimeout(1)
        want = self.frame(12, b"keys") + failure + self.frame(14, b"sig")
        got = b""
        while len(got) < len(want):
            got += client_end.recv(100)
        self.assertEqual(got, want)
        self.assertEqual(logged, ["refused: remove all keys (not on the gate's allow-list)"])
        self.assertEqual(relay.summary(), "requests: list keys ×1, remove all keys ×1, sign ×1; "
                                          "refused: remove all keys ×1; replies: key list ×1, signature ×1")
        # Past the first few, refusals are only counted.
        relay.from_client(self.frame(22, b"pw") * 7)
        self.assertEqual(len(logged), self.gc.REFUSALS_LOGGED)
        self.assertIn("only counted", logged[-1])
        self.assertIn("lock agent ×7", relay.summary())
        self.assertEqual(relay.from_client(self.frame(13, b"z" * (self.gc.REQUEST_MAX + 1))),
                         "malformed or oversized request")
        for s in (client, client_end, agent, agent_end):
            s.close()

    def test_sign_waits_for_the_tracker_and_is_refused_when_untracked(self):
        import socket
        client, client_end = socket.socketpair()
        agent, agent_end = socket.socketpair()
        logged = []
        log = type("Log", (), {"write": lambda self, m: logged.append(m)})()
        asked = []
        deny = type("Tracker", (), {"allow_sign": lambda self: asked.append(1) or False})()
        relay = self.gc.Relay(client, agent, log, deny)
        relay.from_client(self.frame(11) + self.frame(13, b"data"))
        agent_end.settimeout(1)
        self.assertEqual(agent_end.recv(100), self.frame(11))  # the sign never reached it
        self.assertEqual(asked, [1])  # list keys needs no tracking
        relay.from_agent(self.frame(12, b"keys"))
        client_end.settimeout(1)
        want = self.frame(12, b"keys") + self.frame(5)
        got = b""
        while len(got) < len(want):
            got += client_end.recv(100)
        self.assertEqual(got, want)
        self.assertEqual(logged, [f"refused: {self.gc.UNTRACKED} (the session could not be tracked)"])
        for s in (client, client_end, agent, agent_end):
            s.close()

    def test_tracker_without_a_parent_refuses(self):
        self.assertFalse(self.gc.Tracker().allow_sign())
        with mock.patch.dict(os.environ, {"THUMBTURN_TRACK_FD": "not-a-number"}):
            self.assertFalse(self.gc.Tracker.from_env().allow_sign())

    def test_tracker_asks_over_its_socket(self):
        import socket
        ours, theirs = socket.socketpair()
        tracker = self.gc.Tracker(os.dup(theirs.fileno()))
        theirs.close()
        ours.sendall(b"Y")  # answered before it is asked: fine for a stream
        self.assertTrue(tracker.allow_sign())
        self.assertEqual(ours.recv(1), b"S")
        ours.sendall(b"N")
        self.assertFalse(tracker.allow_sign())
        ours.close()
        self.assertFalse(tracker.allow_sign())  # parent gone: refuse

    def test_clean_makes_one_printable_line(self):
        self.assertEqual(self.gc.clean("a\nb\tc\x1b[31m"), "a b c [31m")

    def test_read_env(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = Path(tmp) / "env"
            env.write_text("AGENT_SOCK=/run/x/agent.sock\nLOG_FILE='/var/log/a b.log'\n# c\n",
                           encoding="utf-8")
            self.assertEqual(self.gc.read_env(str(env)),
                             {"AGENT_SOCK": "/run/x/agent.sock", "LOG_FILE": "/var/log/a b.log"})


# A client that holds a TCP connection (like ssh does) and asks the gate
# for a signature with the first key it lists; then waits to be severed.
SIGNING_CLIENT = r"""
import socket, struct, sys, time
gate, port = sys.argv[1], int(sys.argv[2])
tcp = socket.create_connection(("127.0.0.1", port))
agent = socket.socket(socket.AF_UNIX)
agent.connect(gate)
def request(mtype, payload=b""):
    agent.sendall(struct.pack(">IB", len(payload) + 1, mtype) + payload)
    size = struct.unpack(">I", agent.recv(4, socket.MSG_WAITALL))[0]
    body = agent.recv(size, socket.MSG_WAITALL)
    return body[0], body[1:]
kind, body = request(11)
assert kind == 12, kind
blob_len = struct.unpack(">I", body[4:8])[0]
blob = body[8:8 + blob_len]
s = lambda b: struct.pack(">I", len(b)) + b
kind, _ = request(13, s(blob) + s(b"data to sign") + struct.pack(">I", 0))
print("reply", kind, flush=True)
time.sleep(60)
"""


@unittest.skipUnless(all(shutil.which(c) for c in ("socat", "ssh-agent", "ssh-add", "ssh-keygen")),
                     "socat and openssh-client required")
class GateRelayLiveTest(unittest.TestCase):
    """Real socat + a private ssh-agent on temporary sockets: the gate's
    ExecStart shape, with the relay in front of the agent."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        t = Path(self.tmp.name)
        self.t = t
        self.log = t / "log"
        self.log.write_text("", encoding="utf-8")
        import pwd
        self.run_dir = t / "run"
        self.run_dir.mkdir(mode=0o755)
        sbin = t / "sbin"
        sbin.mkdir()
        env = t / "env"
        env.write_text(f"AGENT_SOCK={t / 'agent.sock'}\nLOG_FILE={self.log}\n"
                       f"KEY_USER={pwd.getpwuid(os.getuid()).pw_name}\nSBIN={sbin}\n"
                       f"THUMBTURN_RUN={self.run_dir}\n", encoding="utf-8")
        self.env_values = {"LOG_FILE": str(self.log), "THUMBTURN_RUN": str(self.run_dir)}
        for name in ("thumbturn-gate-conn", "thumbturn-gate-track"):
            script = sbin / name
            script.write_text((SCRIPTS / name).read_text(encoding="utf-8")
                              .replace("/etc/thumbturn.env", str(env)), encoding="utf-8")
            script.chmod(0o755)
        # As in the gate unit: socat runs the tracker, which runs the relay.
        relay = sbin / "thumbturn-gate-track"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "t", "-f", str(t / "k")],
                       check=True)
        self.procs = []
        self.procs.append(subprocess.Popen(["ssh-agent", "-D", "-a", str(t / "agent.sock")],
                                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        self._wait_for(t / "agent.sock")
        subprocess.run(["ssh-add", "-q", str(t / "k")], check=True,
                       env=self._env(t / "agent.sock"), stderr=subprocess.DEVNULL)
        self.procs.append(subprocess.Popen(
            ["socat", f"UNIX-LISTEN:{t / 'gate.sock'},fork,unlink-early,umask=0077",
             f"EXEC:{relay},nofork"], stderr=subprocess.DEVNULL))
        self._wait_for(t / "gate.sock")

    def tearDown(self):
        for proc in reversed(self.procs):
            proc.terminate()
            proc.wait(timeout=5)
        self.tmp.cleanup()

    @staticmethod
    def _wait_for(path):
        import time
        for _ in range(100):
            if path.exists():
                return
            time.sleep(0.05)
        raise AssertionError(f"{path} did not appear")

    @staticmethod
    def _env(sock):
        return {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "SSH_AUTH_SOCK": str(sock)}

    def _entries(self):
        return [LINE_RE.match(x).groups() for x in read_lines(self.log)]

    def _wait_for_entries(self, done, timeout=10.0):
        """The relay logs "closed" after the client is gone: poll, don't sleep."""
        import time
        deadline = time.monotonic() + timeout
        while True:
            entries = self._entries()
            if done(entries) or time.monotonic() > deadline:
                return entries
            time.sleep(0.05)

    def test_list_passes_and_an_untracked_sign_is_refused(self):
        gate = self.t / "gate.sock"
        listed = subprocess.run(["ssh-add", "-l"], env=self._env(gate), capture_output=True, text=True)
        self.assertEqual(listed.returncode, 0, listed.stderr)
        self.assertIn("ED25519", listed.stdout)
        # ssh-keygen holds no network connection STOP could end: no signature.
        msg = self.t / "msg"
        msg.write_text("hello\n", encoding="utf-8")
        signed = subprocess.run(["ssh-keygen", "-q", "-Y", "sign", "-f", str(self.t / "k.pub"),
                                 "-n", "file", str(msg)], env=self._env(gate), capture_output=True)
        self.assertNotEqual(signed.returncode, 0)
        self.assertFalse((self.t / "msg.sig").exists())
        entries = self._wait_for_entries(
            lambda es: sum(1 for c, m in es if c == "thumbturn-gate" and " closed " in m) >= 2)
        gate_msgs = [m for c, m in entries if c == "thumbturn-gate"]
        track_msgs = [m for c, m in entries if c == "thumbturn-gate-track"]
        self.assertEqual(len(gate_msgs), 5, entries)
        self.assertRegex(gate_msgs[0], r"^connection \d+ opened: pid \d+ uid \d+ \(.*\): ssh-add -l; parent: ")
        self.assertRegex(gate_msgs[1], r"closed \(normally\) .*requests: list keys ×1; refused: none; replies: key list ×1$")
        self.assertIn("ssh-keygen -q -Y sign", gate_msgs[2])
        self.assertIn("refused: sign (no network connection the gate could end at STOP)", gate_msgs[3])
        self.assertIn("refused: sign (no network connection", gate_msgs[4])
        self.assertTrue(any("no network connection found" in m and "signature withheld" in m
                            for m in track_msgs), track_msgs)
        self.assertFalse((self.run_dir / "gate-sessions").exists())

    def test_tracked_sign_is_recorded_and_severed(self):
        import socket
        import time
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        self.addCleanup(server.close)
        helper = subprocess.Popen(
            [sys.executable, "-I", "-c", SIGNING_CLIENT, str(self.t / "gate.sock"),
             str(server.getsockname()[1])],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.addCleanup(lambda: helper.poll() is None and helper.kill())
        accepted, _ = server.accept()
        self.addCleanup(accepted.close)
        self.assertEqual(helper.stdout.readline().strip(), "reply 14", helper.stderr.read()
                         if helper.poll() is not None else "")
        records = (self.run_dir / "gate-sessions").read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(records), 1)
        import json
        record = json.loads(records[0])
        self.assertEqual(record["pid"], helper.pid)
        self.assertEqual(record["uid"], os.getuid())
        self.assertTrue(record["inodes"])
        # STOP: the gate is closed, then everything it let through is ended.
        gt = load_script("thumbturn-gate-track")
        with mock.patch("builtins.print"):
            self.assertEqual(gt.sever(self.env_values), 0)
        self.assertEqual(helper.wait(timeout=10), -15)
        accepted.settimeout(5)
        self.assertEqual(accepted.recv(10), b"")  # the remote side sees the connection end
        severed = json.loads((self.run_dir / "severed.json").read_text(encoding="utf-8"))
        self.assertEqual([c["pid"] for c in severed["severed"]], [helper.pid])
        self.assertFalse((self.run_dir / "gate-sessions").exists())
        self._wait_for_entries(lambda es: any("STOP will end them" in m for _, m in es))
        text = self.log.read_text(encoding="utf-8")
        self.assertIn(f"severed a through-gate connection: pid {helper.pid}", text)
        self.assertIn("STOP will end them", text)

    def test_remove_all_and_lock_are_refused_and_the_key_stays(self):
        gate = self.t / "gate.sock"
        for argv in (["ssh-add", "-D"], ["ssh-add", "-d", str(self.t / "k.pub")]):
            res = subprocess.run(argv, env=self._env(gate), capture_output=True, text=True)
            self.assertNotEqual(res.returncode, 0, res.stdout)
        lock = subprocess.run(["ssh-add", "-x"], env=self._env(gate), input="pw\npw\n",
                              capture_output=True, text=True)
        self.assertNotEqual(lock.returncode, 0)
        direct = subprocess.run(["ssh-add", "-l"], env=self._env(self.t / "agent.sock"),
                                capture_output=True, text=True)
        self.assertEqual(direct.returncode, 0, direct.stderr)
        self.assertIn("ED25519", direct.stdout)
        import time
        time.sleep(0.3)
        text = self.log.read_text(encoding="utf-8")
        self.assertIn("refused: remove all keys (not on the gate's allow-list)", text)
        self.assertIn("refused: remove key (not on the gate's allow-list)", text)
        self.assertNotIn("pw", text.replace("pid", ""))


@unittest.skipUnless(shutil.which("bash"), "bash required")
class TerminalWrapperTest(unittest.TestCase):
    def test_wrap_logs_start_and_status_and_keeps_it(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "thumbturn.log"
            log.write_text("", encoding="utf-8")
            result = Path(tmp) / "rc"
            command = backend.wrap_with_audit(
                "echo hi; (exit 3)", "thumbturn-key-check", "check for the key on a@b:22", str(log)
            )
            command = backend.wrap_with_result_file(command, str(result))
            proc = subprocess.run(["bash", "-c", command], capture_output=True, text=True)
            self.assertEqual(proc.stdout, "hi\n")
            self.assertEqual(result.read_text(encoding="utf-8").strip(), "3")
            self.assertEqual([LINE_RE.match(x).groups() for x in read_lines(log)], [
                ("thumbturn-key-check", "started: check for the key on a@b:22"),
                ("thumbturn-key-check", "finished (exit 3)"),
            ])

    def test_wrap_skips_missing_log(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "absent.log"
            # An absent socket too, never the real /run/thumbturn/log.sock.
            command = backend.wrap_with_audit("true", "c", "x", str(log),
                                              str(Path(tmp) / "absent.sock"))
            proc = subprocess.run(["bash", "-c", command])
            self.assertEqual(proc.returncode, 0)
            self.assertFalse(log.exists())


if __name__ == "__main__":
    unittest.main()
