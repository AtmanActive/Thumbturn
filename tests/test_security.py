"""The protections added after the security review: the root log service
(thumbturn-logd), the tamper check of the remotes' authorized_keys
(thumbturn-tamper-check) and the app's side of both. Nothing here runs ssh,
touches /run, /var or /etc, or writes the real audit log."""

import base64
import json
import os
import pwd
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from thumbturn import audit, backend, gate, paths
from thumbturn.config import HostEntry, ThumbturnConfig

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_audit import LINE_RE, SCRIPTS, load_script, read_lines  # noqa: E402

ME = pwd.getpwuid(os.getuid()).pw_name


def pubkey(seed: bytes, comment: str = "") -> str:
    blob = (len(b"ssh-ed25519").to_bytes(4, "big") + b"ssh-ed25519"
            + (32).to_bytes(4, "big") + seed.ljust(32, b"\0")[:32])
    line = "ssh-ed25519 " + base64.b64encode(blob).decode()
    return line + (" " + comment if comment else "")


OURS = pubkey(b"thumbturn", "thumbturn@host")
USER_KEY = pubkey(b"user", "me@laptop")
EVIL = pubkey(b"evil", "agent@planted")


# --------------------------------------------------------------------------
# thumbturn-logd
# --------------------------------------------------------------------------

class LogdTest(unittest.TestCase):
    def setUp(self):
        self.logd = load_script("thumbturn-logd")

    def test_only_desktop_components_from_the_desktop_uid(self):
        lines, refusals = self.logd.entries(
            b"thumbturn-app\tstarted\nthumbturn-gate\tconnection 1 opened\n"
            b"thumbturn-key-send\tstarted: send\x1b[31m\n\nno tab here\n", 1000, 1000)
        self.assertEqual([LINE_RE.match(x.rstrip("\n")).groups() for x in lines],
                         [("thumbturn-app", "started"), ("thumbturn-key-send", "started: send [31m")])
        self.assertEqual(len(refusals), 2)
        self.assertIn("'thumbturn-gate'", refusals[0])
        self.assertIn("'notabhere'", refusals[1])

    def test_other_uids_are_refused(self):
        lines, refusals = self.logd.entries(b"thumbturn-app\tx\n", 1001, 1000)
        self.assertEqual(lines, [])
        self.assertIn("uid 1001", refusals[0])

    def test_long_messages_are_cut(self):
        line = self.logd.format_line("thumbturn-app", "x" * 5000)
        self.assertLess(len(line), self.logd.MESSAGE_MAX + 40)
        self.assertTrue(line.endswith("…\n"))

    def test_service_writes_a_connection_with_its_own_time_stamps(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            log = t / "log"
            log.write_text("", encoding="utf-8")
            env = t / "env"
            env.write_text(f"LOG_FILE={log}\nDESKTOP_USER={ME}\n", encoding="utf-8")
            script = t / "thumbturn-logd"
            script.write_text((SCRIPTS / "thumbturn-logd").read_text(encoding="utf-8")
                              .replace("/etc/thumbturn.env", str(env)), encoding="utf-8")
            script.chmod(0o755)
            ours, theirs = socket.socketpair()
            proc = subprocess.Popen([str(script)], stdin=theirs.fileno())
            theirs.close()
            ours.sendall(b"thumbturn-app\thello\n2020-01-01 00:00:00: [thumbturn-arm] armed\n")
            ours.shutdown(socket.SHUT_WR)
            self.assertEqual(proc.wait(timeout=10), 0)
            ours.close()
            got = [LINE_RE.match(x).groups() for x in read_lines(log)]
            self.assertEqual(got[0], ("thumbturn-app", "hello"))
            self.assertEqual(got[1][0], "thumbturn-logd")
            self.assertIn("refused an entry", got[1][1])
            self.assertEqual(len(got), 2)  # the forged line is not an entry of its own
            self.assertNotIn("[thumbturn-arm]", log.read_text(encoding="utf-8"))


# --------------------------------------------------------------------------
# The app's audit writer: socket first unless the file is writable
# --------------------------------------------------------------------------

class SocketServer:
    def __init__(self, path):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.bind(str(path))
        self.sock.listen(8)
        self.sock.settimeout(5)
        self.received = []

    def accept_one(self):
        conn, _ = self.sock.accept()
        with conn:
            data = b""
            while chunk := conn.recv(4096):
                data += chunk
        self.received.append(data)
        return data

    def close(self):
        self.sock.close()


class AuditSocketTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        t = Path(self.tmp.name)
        self.log = t / "thumbturn.log"
        self.sock_path = t / "log.sock"
        self.env = t / "thumbturn.env"
        self.env.write_text(f"LOG_FILE='{self.log}'\nLOG_SOCK={self.sock_path}\n", encoding="utf-8")
        self.server = SocketServer(self.sock_path)
        self.addCleanup(self.server.close)
        self.addCleanup(audit.enable, False)
        self.addCleanup(self.tmp.cleanup)

    def test_unwritable_log_goes_to_the_service(self):
        audit.enable()
        with mock.patch.object(paths, "ENV_FILE", str(self.env)):
            self.assertEqual(audit.log_sock(), str(self.sock_path))
            thread = threading.Thread(target=self.server.accept_one)
            thread.start()
            self.assertTrue(audit.log("two\nlines"))
            thread.join(5)
        self.assertEqual(self.server.received, [b"thumbturn-app\ttwo | lines\n"])
        self.assertFalse(self.log.exists())

    def test_no_service_no_entry(self):
        self.server.close()
        os.unlink(self.sock_path)
        audit.enable()
        with mock.patch.object(paths, "ENV_FILE", str(self.env)):
            self.assertFalse(audit.log("dropped"))

    @unittest.skipUnless(shutil.which("socat") and shutil.which("bash"), "socat and bash required")
    def test_terminal_wrapper_uses_the_service(self):
        command = backend.wrap_with_audit("(exit 4)", "thumbturn-key-check", "check a@b:22",
                                          str(self.log), str(self.sock_path))
        def serve_two():
            self.server.accept_one()
            self.server.accept_one()
        thread = threading.Thread(target=serve_two)
        thread.start()
        proc = subprocess.run(["bash", "-c", command])
        thread.join(10)
        self.assertEqual(proc.returncode, 4)
        self.assertEqual(self.server.received, [b"thumbturn-key-check\tstarted: check a@b:22\n",
                                                b"thumbturn-key-check\tfinished (exit 4)\n"])


# --------------------------------------------------------------------------
# thumbturn-tamper-check
# --------------------------------------------------------------------------

class TamperPartsTest(unittest.TestCase):
    def setUp(self):
        self.tc = load_script("thumbturn-tamper-check")

    def test_parse_target(self):
        self.assertEqual(self.tc.parse_target("me@host.example:2222"), ("me", "host.example", 2222))
        self.assertEqual(self.tc.parse_target("me@fe80::1:22"), ("me", "fe80::1", 22))
        for bad in ("host:22", "me@host", "me@host:0", "me@host:99999", "-o@host:22",
                    "me@-oProxyCommand=x:22", "me@ho st:22", "me@h*:22", "me@host:2a"):
            self.assertIsNone(self.tc.parse_target(bad), bad)

    def test_key_blob_and_description(self):
        self.assertEqual(self.tc.key_blob(USER_KEY), tuple(USER_KEY.split()[:2]))
        line = 'command="echo hi there",no-pty ' + EVIL
        self.assertEqual(self.tc.key_blob(line), tuple(EVIL.split()[:2]))
        text = self.tc.describe_line(line)
        self.assertRegex(text, r"^ssh-ed25519 SHA256:[A-Za-z0-9+/]{43} agent@planted \(options: ")
        self.assertIsNone(self.tc.key_blob("ssh-ed25519 notbase64!"))
        self.assertTrue(self.tc.describe_line("garbage").startswith("unparsable line"))

    def test_compare_and_classify(self):
        before = {".ssh/authorized_keys": {"lines": [USER_KEY, "# comment"]},
                  ".ssh/authorized_keys2": {"lines": []}}
        after = {".ssh/authorized_keys": {"lines": [USER_KEY, OURS, "  "]},
                 ".ssh/authorized_keys2": {"lines": [EVIL]}}
        ours = " ".join(OURS.split()[:2])
        added, removed = self.tc.compare(before, after, ours)
        self.assertEqual([(a["file"], a["thumbturn"]) for a in added],
                         [(".ssh/authorized_keys", True), (".ssh/authorized_keys2", False)])
        self.assertEqual(removed, [])
        self.assertEqual(self.tc.classify(added, removed), "tampered")
        self.assertEqual(self.tc.classify(added[:1], []), "unchanged")  # only our own key
        _, removed = self.tc.compare(after, before, ours)
        self.assertEqual(self.tc.classify([], [r for r in removed if r["thumbturn"]]), "unchanged")
        self.assertEqual(self.tc.classify([], removed), "changed")

    def test_parse_fetch_rejects_incomplete_or_spoofed_output(self):
        n = "thumbturn-abc"
        good = (f"\n{n} begin .ssh/authorized_keys\n{USER_KEY}\n\n{n} end .ssh/authorized_keys\n"
                f"\n{n} begin .ssh/authorized_keys2\n\n{n} missing .ssh/authorized_keys2\n"
                f"\n{n} end .ssh/authorized_keys2\n")
        files = self.tc.parse_fetch(good, n)
        self.assertIn(USER_KEY, files[".ssh/authorized_keys"]["lines"])
        self.assertEqual(files[".ssh/authorized_keys2"], {"state": "missing", "lines": []})
        self.assertIsNone(self.tc.parse_fetch(good.rsplit(f"{n} end", 1)[0], n))  # cut off
        self.assertIsNone(self.tc.parse_fetch(good.replace(n, "thumbturn-other"), n))
        self.assertIsNone(self.tc.parse_fetch(good + f"{n} begin /etc/passwd\n", n))

    @unittest.skipUnless(shutil.which("sh") and shutil.which("grep"), "sh and grep required")
    def test_remote_scripts_against_a_local_home(self):
        with tempfile.TemporaryDirectory() as home:
            ssh = Path(home) / ".ssh"
            ssh.mkdir(mode=0o700)
            keys = ssh / "authorized_keys"
            keys.write_text(f"{USER_KEY}\n{EVIL}\n{OURS}\n{EVIL}\n", encoding="utf-8")
            keys.chmod(0o600)
            inode = keys.stat().st_ino
            n = "thumbturn-0123"
            out = subprocess.run(["sh", "-c", self.tc.fetch_script(n)], cwd=home,
                                 capture_output=True, text=True, check=True).stdout
            files = self.tc.parse_fetch(out, n)
            self.assertEqual(files[".ssh/authorized_keys2"]["state"], "missing")
            self.assertEqual([x for x in files[".ssh/authorized_keys"]["lines"] if x],
                             [USER_KEY, EVIL, OURS, EVIL])
            subprocess.run(["sh", "-c", self.tc.removal_script(".ssh/authorized_keys", "T")],
                           cwd=home, input=EVIL + "\n", text=True, check=True)
            self.assertEqual(keys.read_text(encoding="utf-8"), f"{USER_KEY}\n{OURS}\n")
            self.assertEqual(keys.stat().st_ino, inode)  # rewritten in place
            self.assertEqual(oct(keys.stat().st_mode & 0o777), "0o600")
            backup = ssh / "authorized_keys.thumbturn-tamper-bak.T"
            self.assertIn(EVIL, backup.read_text(encoding="utf-8"))
            self.assertEqual(sorted(p.name for p in ssh.iterdir()),
                             ["authorized_keys", "authorized_keys.thumbturn-tamper-bak.T"])
            # Removing every line leaves an empty file, not a failure.
            subprocess.run(["sh", "-c", self.tc.removal_script(".ssh/authorized_keys", "U")],
                           cwd=home, input=f"{USER_KEY}\n{OURS}\n", text=True, check=True)
            self.assertEqual(keys.read_text(encoding="utf-8"), "")


class LocalRemote:
    """Stands in for ssh: runs the remote command with sh in a local
    directory per host."""

    homes: dict = {}
    calls: list = []

    def __init__(self, env, known_hosts_file):
        self.known_hosts = Path(known_hosts_file).read_text(encoding="utf-8")

    banners: dict = {}

    def banner(self, target):
        LocalRemote.calls.append(("banner", target))
        return LocalRemote.banners.get(target, (None, "Connection refused"))

    def run(self, user, host, port, command, stdin=""):
        LocalRemote.calls.append((user, host, port))
        home = LocalRemote.homes.get(host)
        if home is None:
            return 255, "", "ssh: connect to host: Connection refused"
        proc = subprocess.run(["sh", "-c", command], cwd=home, input=stdin,
                              capture_output=True, text=True)
        return proc.returncode, proc.stdout, proc.stderr


@unittest.skipUnless(shutil.which("sh") and shutil.which("grep"), "sh and grep required")
class TamperWindowTest(unittest.TestCase):
    def setUp(self):
        self.tc = load_script("thumbturn-tamper-check")
        # Reuse the real fetch/remove on top of the local runner.
        Remote = self.tc.Remote
        self.factory = type("Local", (LocalRemote,), {"fetch": Remote.fetch, "remove": Remote.remove})
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        t = Path(self.tmp.name)
        pub = t / "thumbturn_ed25519.pub"
        pub.write_text(OURS + "\n", encoding="utf-8")
        self.env = {"LOG_FILE": str(t / "log"), "THUMBTURN_RUN": str(t / "run"),
                    "THUMBTURN_LIB": str(t / "lib"), "PUB_KEY": str(pub),
                    "KEY_USER": ME, "DESKTOP_USER": ME}
        (t / "log").write_text("", encoding="utf-8")
        self.log = t / "log"
        LocalRemote.homes = {}
        LocalRemote.calls = []
        LocalRemote.banners = {}
        self.hosts = {}
        for host in ("a.example", "b.example"):
            home = t / host
            (home / ".ssh").mkdir(parents=True)
            (home / ".ssh" / "authorized_keys").write_text(f"{USER_KEY}\n{OURS}\n", encoding="utf-8")
            LocalRemote.homes[host] = str(home)
            self.hosts[host] = home / ".ssh" / "authorized_keys"
        self.ctx = self.tc.Context(self.env)
        self.known = mock.patch.object(self.tc, "desktop_known_hosts", return_value="[a.example]:22 key")
        self.known.start()
        self.addCleanup(self.known.stop)
        self.out = mock.patch("builtins.print")
        self.out.start()
        self.addCleanup(self.out.stop)

    def baseline(self, *targets):
        return self.tc.cmd_baseline(self.ctx, list(targets), self.factory)

    def verify(self):
        self.assertEqual(self.tc.cmd_verify(self.ctx, self.factory), 0)
        return json.loads(Path(self.ctx.report).read_text(encoding="utf-8"))

    def test_unchanged_window(self):
        self.assertEqual(self.baseline("me@a.example:22", "me@b.example:22", "bad target"), 0)
        window = json.loads(Path(self.ctx.window).read_text(encoding="utf-8"))
        self.assertEqual(window["targets"], ["me@a.example:22", "me@b.example:22"])
        self.assertEqual(window["known_hosts"], "[a.example]:22 key")
        self.assertEqual(oct(os.stat(self.ctx.window).st_mode & 0o777), "0o600")
        report = self.verify()
        self.assertEqual([h["status"] for h in report["hosts"]], ["unchanged", "unchanged"])
        self.assertFalse(report["alert"])
        self.assertFalse(os.path.exists(self.ctx.window))  # the window is closed
        self.assertEqual(oct(os.stat(self.ctx.report).st_mode & 0o777), "0o644")
        self.assertIn("skipped an invalid target", self.log.read_text(encoding="utf-8"))
        # No leftovers of the private known_hosts copies.
        self.assertEqual(sorted(os.listdir(self.env["THUMBTURN_RUN"])), ["ssh-servers.json", "tamper-report.json"])

    def test_ssh_servers_are_read_before_the_files_and_kept(self):
        a, b = "me@a.example:22", "me@b.example:22"
        LocalRemote.banners = {a: ("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5", ""),
                               b: (None, "Connection refused")}
        self.baseline(a, b)
        # Per remote: the banner first, then the files (ssh as the key account).
        for target in (a, b):
            host = target.split("@")[1].split(":")[0]
            i = LocalRemote.calls.index(("banner", target))
            self.assertLess(i, LocalRemote.calls.index(("me", host, 22)))
        saved = json.loads(Path(self.ctx.ssh_servers).read_text(encoding="utf-8"))
        self.assertEqual(oct(os.stat(self.ctx.ssh_servers).st_mode & 0o777), "0o644")
        self.assertEqual([(e["address"], e["port"], e["banner"], e["checked_by"]) for e in saved["servers"]],
                         [("a.example", 22, "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5", "gate-open")])
        log = self.log.read_text(encoding="utf-8")
        self.assertIn("me@a.example:22: SSH server: SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5", log)
        self.assertIn("me@b.example:22: SSH server not identified (Connection refused)", log)
        # Upgraded while the gate was open: kept, logged and in the report.
        LocalRemote.banners[a] = ("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.6", "")
        LocalRemote.banners[b] = ("SSH-2.0-dropbear_2022.83", "")
        report = self.verify()
        by_target = {h["target"]: h for h in report["hosts"]}
        self.assertEqual(by_target[a]["ssh_server_before"], "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5")
        self.assertEqual(by_target[a]["ssh_server"], "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.6")
        self.assertNotIn("ssh_server_before", by_target[b])  # nothing to compare with
        self.assertFalse(report["alert"])  # informative only
        self.assertIn("the SSH server changed while the gate was open", self.log.read_text(encoding="utf-8"))
        details = gate.read_tamper_report(self.ctx.report).details()
        self.assertIn("SSH server changed while the gate was open: "
                      "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5 → SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.6",
                      details)
        saved = json.loads(Path(self.ctx.ssh_servers).read_text(encoding="utf-8"))
        self.assertEqual(sorted((e["address"], e["banner"], e["checked_by"]) for e in saved["servers"]),
                         [("a.example", "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.6", "gate-close"),
                          ("b.example", "SSH-2.0-dropbear_2022.83", "gate-close")])

    def test_planted_key_is_removed_and_reported(self):
        self.baseline("me@a.example:22", "me@b.example:22")
        with open(self.hosts["a.example"], "a", encoding="utf-8") as fh:
            fh.write(f'no-pty {EVIL}\n')
        keys2 = self.hosts["b.example"].with_name("authorized_keys2")
        keys2.write_text(EVIL + "\n", encoding="utf-8")
        report = self.verify()
        by = {h["target"]: h for h in report["hosts"]}
        self.assertEqual(by["me@a.example:22"]["status"], "tampered-removed")
        self.assertEqual(by["me@b.example:22"]["status"], "tampered-removed")
        self.assertTrue(report["alert"])
        self.assertEqual(self.hosts["a.example"].read_text(encoding="utf-8"), f"{USER_KEY}\n{OURS}\n")
        self.assertEqual(keys2.read_text(encoding="utf-8"), "")
        self.assertIn("agent@planted", by["me@a.example:22"]["added"][0]["key"])
        self.assertNotIn(EVIL.split()[1], json.dumps(report))  # fingerprints, not keys
        text = self.log.read_text(encoding="utf-8")
        self.assertIn("TAMPERING: removed the key(s) added while the gate was open", text)
        self.assertEqual(len(list(self.hosts["a.example"].parent.glob("*.thumbturn-tamper-bak.*"))), 1)

    def test_removed_user_key_is_reported_not_restored(self):
        self.baseline("me@a.example:22")
        self.hosts["a.example"].write_text(f"{OURS}\n", encoding="utf-8")
        report = self.verify()
        self.assertEqual(report["hosts"][0]["status"], "changed")
        self.assertEqual(self.hosts["a.example"].read_text(encoding="utf-8"), f"{OURS}\n")

    def test_our_own_key_added_is_fine(self):
        self.hosts["a.example"].write_text(f"{USER_KEY}\n", encoding="utf-8")
        self.baseline("me@a.example:22")
        self.hosts["a.example"].write_text(f"{USER_KEY}\n{OURS}\n", encoding="utf-8")
        self.assertEqual(self.verify()["hosts"][0]["status"], "unchanged")

    def test_unreachable_hosts(self):
        self.baseline("me@a.example:22", "me@gone.example:22")
        del LocalRemote.homes["a.example"]
        report = self.verify()
        self.assertEqual([h["status"] for h in report["hosts"]], ["unreachable", "no-baseline"])
        self.assertTrue(report["alert"])
        self.assertFalse(gate.TamperReport(finished=1, hosts=report["hosts"][1:]).alert)

    def test_a_stale_window_is_checked_before_a_new_one(self):
        self.baseline("me@a.example:22")
        with open(self.hosts["a.example"], "a", encoding="utf-8") as fh:
            fh.write(EVIL + "\n")
        # No verify (a reboot); the next arm finds the old window first.
        self.baseline("me@b.example:22")
        report = json.loads(Path(self.ctx.report).read_text(encoding="utf-8"))
        self.assertEqual(report["hosts"][0]["target"], "me@a.example:22")
        self.assertEqual(report["hosts"][0]["status"], "tampered-removed")
        window = json.loads(Path(self.ctx.window).read_text(encoding="utf-8"))
        self.assertEqual(window["targets"], ["me@b.example:22"])

    def test_verify_without_a_window(self):
        report = self.verify()
        self.assertEqual(report["hosts"], [])
        self.assertIn("no tamper baseline", report["note"])

    def test_severed_list_goes_into_the_report(self):
        self.baseline("me@a.example:22")
        Path(self.ctx.severed).write_text(json.dumps(
            {"time": 1, "severed": [{"pid": 42, "uid": 1000, "cmd": "ssh x", "how": "SIGTERM"}]}),
            encoding="utf-8")
        report = self.verify()
        self.assertEqual(report["severed"][0]["pid"], 42)
        self.assertFalse(os.path.exists(self.ctx.severed))

    def test_refuses_a_directory_others_can_write(self):
        os.makedirs(self.env["THUMBTURN_LIB"])
        os.chmod(self.env["THUMBTURN_LIB"], 0o777)
        self.assertEqual(self.baseline("me@a.example:22"), 2)
        self.assertFalse(os.path.exists(self.ctx.window))

    def test_ssh_command_line(self):
        remote = self.tc.Remote(self.env, "/run/thumbturn/check-x/known_hosts")
        argv = remote.argv("me", "a.example", 2222, "true")
        joined = " ".join(argv)
        for option in ("-F /dev/null", "IdentityAgent=none", "BatchMode=yes",
                       "StrictHostKeyChecking=yes", "ProxyCommand=none", "ControlMaster=no",
                       "UserKnownHostsFile=/run/thumbturn/check-x/known_hosts"):
            self.assertIn(option, joined)
        self.assertEqual(argv[-7:-4], ["-p", "2222", "-l"])
        self.assertEqual(argv[-4:], ["me", "--", "a.example", "true"])


# --------------------------------------------------------------------------
# thumbturn-gate-track helpers (the live path is in test_audit)
# --------------------------------------------------------------------------

class GateTrackPartsTest(unittest.TestCase):
    def setUp(self):
        self.gt = load_script("thumbturn-gate-track")

    def test_end_processes_escalates(self):
        sent = []
        alive = {10: True, 11: True}
        def kill(pid, sig):
            sent.append((pid, sig))
            if pid == 11:
                alive[11] = False  # ends on SIGTERM
        how = self.gt.end_processes({10: None, 11: None}, kill=kill, alive=lambda p: alive[p],
                                    grace=0.05, sleep=lambda s: None)
        self.assertEqual(how, {10: "SIGKILL", 11: "SIGTERM"})
        self.assertIn((10, 9), sent)

    def test_load_records_skips_junk(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "gate-sessions"
            path.write_text('{"uid": 1, "inodes": [5, "x"]}\nnot json\n{"uid": "1", "inodes": []}\n',
                            encoding="utf-8")
            self.assertEqual(self.gt.load_records(str(path)), [{"uid": 1, "inodes": [5]}])

    def test_decide(self):
        # A child with no sockets at all: nothing STOP could end.
        child = subprocess.Popen([sys.executable, "-I", "-c", "import time; time.sleep(30)"],
                                 stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
        self.addCleanup(child.wait)
        self.addCleanup(child.kill)
        start = self.gt.proc_stat(child.pid)[1]
        records = []
        with mock.patch.object(self.gt, "audit") as logged:
            self.assertFalse(self.gt.decide({}, 1, child.pid, os.getuid(), start,
                                            record=lambda e, x: records.append(x) or True))
            self.assertIn("signature withheld", logged.call_args.args[1])
            # The pid now belongs to another process (start time differs).
            self.assertFalse(self.gt.decide({}, 1, child.pid, os.getuid(), start + 1))
            self.assertIn("is gone", logged.call_args.args[1])
        self.assertEqual(records, [])


# --------------------------------------------------------------------------
# The app: targets on the arm command, the report
# --------------------------------------------------------------------------

class AppTamperTest(unittest.TestCase):
    def test_targets(self):
        hosts = [HostEntry(host="a", user="me", port=22, hostname="a.example"),
                 HostEntry(host="b", user="me", port=2222),
                 HostEntry(host="off", user="me", enabled=False),
                 HostEntry(host="*.lan", user="me"),
                 HostEntry(host="v6", user="me", hostname="fe80::1"),
                 HostEntry(host="a2", user="me", port=22, hostname="A.example")]
        self.assertEqual(gate.tamper_targets(hosts),
                         ["me@a.example:22", "me@b:2222", "me@fe80::1:22"])
        self.assertEqual(gate.arm_command(30, ["me@b:2222"])[-2:], ["30", "me@b:2222"])
        self.assertEqual(gate.arm_command("permanent")[-1], "permanent")

    def write_report(self, path, **data):
        base = {"finished": 1700000000, "hosts": [], "severed": []}
        base.update(data)
        Path(path).write_text(json.dumps(base), encoding="utf-8")

    def test_report_reading_and_text(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "r.json"
            self.assertIsNone(gate.read_tamper_report(str(path)))
            path.write_text("{bad", encoding="utf-8")
            self.assertIsNone(gate.read_tamper_report(str(path)))
            self.write_report(path, hosts=[
                {"target": "me@a:22", "status": "tampered-removed", "detail": "removed 1",
                 "added": [{"file": ".ssh/authorized_keys", "key": "ssh-ed25519 SHA256:x evil",
                            "thumbturn": False}], "removed": []},
                {"target": "me@b:22", "status": "unchanged", "added": [], "removed": []}],
                severed=[{"pid": 5, "how": "SIGTERM", "cmd": "ssh b"}])
            report = gate.read_tamper_report(str(path))
            self.assertTrue(report.alert)
            self.assertTrue(report.tampered)
            self.assertIn("2 remote(s) checked", report.summary())
            self.assertIn("1 TAMPERED: added keys removed", report.summary())
            self.assertIn("1 connection(s) severed", report.summary())
            self.assertIn("added to .ssh/authorized_keys: ssh-ed25519 SHA256:x evil", report.details())
            self.assertIn("severed: pid 5 (SIGTERM): ssh b", report.details())

    def fake_backend(self, seen=0):
        return SimpleNamespace(_tamper=None, _tamper_ready=True,
                               _config=ThumbturnConfig(tamper_report_seen=seen),
                               _persist=mock.Mock(), tamperChanged=mock.Mock(),
                               tamperAlert=mock.Mock(), toast=mock.Mock())

    def test_backend_raises_a_new_report_once(self):
        report = gate.TamperReport(finished=100, hosts=[{"target": "t", "status": "tampered-removed"}])
        fake = self.fake_backend()
        with mock.patch.object(backend.gate, "read_tamper_report", return_value=report), \
                mock.patch.object(backend.audit, "log"):
            backend.Backend._refresh_tamper_report(fake)
            backend.Backend._refresh_tamper_report(fake)
        self.assertEqual(fake.tamperAlert.emit.call_count, 1)
        self.assertEqual(fake.tamperAlert.emit.call_args.args[0], "Remote tampering found")
        self.assertEqual(fake._config.tamper_report_seen, 100)
        self.assertEqual(fake.tamperChanged.emit.call_count, 1)

    def test_backend_toasts_a_clean_report(self):
        report = gate.TamperReport(finished=100, hosts=[{"target": "t", "status": "unchanged"}],
                                   severed=[{"pid": 1}])
        fake = self.fake_backend()
        with mock.patch.object(backend.gate, "read_tamper_report", return_value=report), \
                mock.patch.object(backend.audit, "log"):
            backend.Backend._refresh_tamper_report(fake)
        fake.tamperAlert.emit.assert_not_called()
        fake.toast.emit.assert_called_once_with("Gate closed: remotes unchanged; 1 connection(s) severed")

    def test_backend_waits_for_the_event_loop(self):
        fake = self.fake_backend()
        fake._tamper_ready = False
        with mock.patch.object(backend.gate, "read_tamper_report") as read:
            backend.Backend._refresh_tamper_report(fake)
        read.assert_not_called()

    def test_backend_ignores_a_report_already_seen(self):
        report = gate.TamperReport(finished=100, hosts=[{"target": "t", "status": "tampered-removed"}])
        fake = self.fake_backend(seen=100)
        with mock.patch.object(backend.gate, "read_tamper_report", return_value=report):
            backend.Backend._refresh_tamper_report(fake)
        fake.tamperAlert.emit.assert_not_called()
        fake._persist.assert_not_called()
        self.assertIs(fake._tamper, report)  # still shown on the Gate tab

    def test_config_round_trip(self):
        cfg = ThumbturnConfig(tamper_report_seen=123)
        self.assertEqual(ThumbturnConfig.from_dict(cfg.to_dict()).tamper_report_seen, 123)
        self.assertEqual(ThumbturnConfig.from_dict({"tamper_report_seen": "x"}).tamper_report_seen, 0)


if __name__ == "__main__":
    unittest.main()
