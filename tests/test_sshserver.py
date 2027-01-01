"""The SSH server of each remote: parsing its identification string, reading
it (over a local socket only), storing it in the config and export files,
and the app's side of the readings. Nothing here contacts a real remote."""

import json
import os
import socket
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from thumbturn import backend, remotes_file, sshserver
from thumbturn.config import HostEntry, ThumbturnConfig
from thumbturn.sshserver import SshServerInfo

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_audit import load_script  # noqa: E402

UBUNTU = "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5"


def info(address="192.0.2.10", port=22, banner=UBUNTU, at=1000, by="check-key"):
    return SshServerInfo(address=address, port=port, banner=banner, checked_at=at, checked_by=by)


class ParseBannerTest(unittest.TestCase):
    def test_known_servers(self):
        cases = {
            UBUNTU: ("OpenSSH", "9.6p1", "Ubuntu", "OpenSSH portable"),
            "SSH-2.0-OpenSSH_10.0p2 Debian-7": ("OpenSSH", "10.0p2", "Debian", "OpenSSH portable"),
            "SSH-2.0-OpenSSH_9.6": ("OpenSSH", "9.6", "", "OpenBSD's own release"),
            "SSH-2.0-OpenSSH_for_Windows_9.5": ("OpenSSH for Windows", "9.5", "", "Win32-OpenSSH"),
            "SSH-2.0-OpenSSH_8.9p1-hpn15v2": ("OpenSSH", "8.9p1", "", "HPN-SSH"),
            "SSH-2.0-dropbear_2022.83": ("Dropbear", "2022.83", "", "Dropbear"),
            "SSH-1.99-Cisco-1.25": ("Cisco SSH", "1.25", "", "Cisco IOS"),
            "SSH-2.0-Go": ("Go", "", "", "x/crypto/ssh"),
            "SSH-2.0-AWS_SFTP_1.1": ("AWS SFTP", "1.1", "", ""),
        }
        for banner, (product, version, vendor, lineage) in cases.items():
            p = sshserver.parse_banner(banner + "\r\n")
            self.assertEqual((p["product"], p["version"], p["vendor"]), (product, version, vendor), banner)
            self.assertIn(lineage, p["lineage"], banner)
            self.assertEqual(p["banner"], banner)
        p = sshserver.parse_banner(UBUNTU)
        self.assertEqual((p["protocol"], p["software"], p["comments"]),
                         ("2.0", "OpenSSH_9.6p1", "Ubuntu-3ubuntu13.5"))
        self.assertIn("packaged by Ubuntu (3ubuntu13.5)", p["lineage"])

    def test_not_identification_strings(self):
        for bad in (None, 7, "", "OpenSSH_9.6", "SSH-2.0-", "SSH--OpenSSH", "SSH-2.0-a\x1b[31m",
                    "SSH-2.0-Ünicode", "SSH-2.0-x\nSSH-2.0-y", "SSH-2.0-" + "a" * 250):
            self.assertIsNone(sshserver.parse_banner(bad), repr(bad))

    def test_summary_and_details(self):
        i = info(by="gate-open")
        self.assertEqual(i.summary(), "OpenSSH 9.6p1")
        details = i.details()
        self.assertTrue(details.startswith(UBUNTU + "\n"))
        self.assertIn("Lineage: OpenSSH portable", details)
        self.assertIn("Read from 192.0.2.10:22 when the gate opened, ", details)
        self.assertIn("before any host key check", details)
        odd = info(banner="SSH-2.0-9.31 FlowSsh: Bitvise SSH Server (WinSSHD) 9.31")
        self.assertEqual(odd.summary(), "9.31 FlowSsh: Bitvise SSH Server (WinSSHD) 9.31")


class ServerInfoStorageTest(unittest.TestCase):
    def test_round_trip_recomputes_the_derived_fields(self):
        data = info().to_dict()
        self.assertEqual((data["product"], data["version"], data["description"]),
                         ("OpenSSH", "9.6p1", "Ubuntu-3ubuntu13.5"))
        data["product"] = "Forged"  # derived fields are never read back
        again = SshServerInfo.from_dict(data)
        self.assertEqual(again, info())
        self.assertEqual(again.to_dict()["product"], "OpenSSH")

    def test_unusable_readings_are_dropped(self):
        good = info().to_dict()
        for key, value in (("banner", "nope"), ("port", 0), ("port", True), ("port", "22"),
                           ("checked_at", -1), ("checked_at", 1.5), ("checked_by", "me"),
                           ("address", "*.example"), ("address", "a b"), ("address", 5)):
            self.assertIsNone(SshServerInfo.from_dict(dict(good, **{key: value})), (key, value))
        self.assertIsNone(SshServerInfo.from_dict("x"))
        self.assertEqual(SshServerInfo.from_dict(dict(good, address="Box.EXAMPLE")).address, "box.example")

    def test_newest(self):
        self.assertIsNone(sshserver.newest(None, None))
        old, new = info(at=1), info(at=2)
        self.assertIs(sshserver.newest(None, old, new), new)
        self.assertIs(sshserver.newest(new, old), new)

    def test_host_entry_keeps_only_a_reading_of_its_own_server(self):
        h = HostEntry(host="box", user="pc", hostname="192.0.2.10", ssh_server=info())
        self.assertEqual(h.ssh_target(), ("192.0.2.10", 22))
        self.assertEqual(h.ssh_server, info())
        for other in (dict(hostname="192.0.2.11"), dict(port=2222), dict(hostname="")):
            kwargs = dict(host="box", user="pc", hostname="192.0.2.10", ssh_server=info())
            kwargs.update(other)
            self.assertIsNone(HostEntry(**kwargs).ssh_server, other)
        # By alias when there is no HostName; case does not matter.
        self.assertIsNotNone(HostEntry(host="NAS", user="pc", ssh_server=info(address="nas")).ssh_server)

    def test_config_round_trip(self):
        conf = ThumbturnConfig()
        conf.hosts = [HostEntry(host="box", user="pc", hostname="192.0.2.10", ssh_server=info()),
                      HostEntry(host="bare", user="pc")]
        data = json.loads(json.dumps(conf.to_dict()))
        self.assertIsNone(data["hosts"][1]["ssh_server"])
        back = ThumbturnConfig.from_dict(data)
        self.assertEqual(back.hosts[0].ssh_server, info())
        self.assertIsNone(back.hosts[1].ssh_server)
        # A broken reading is dropped, not a reason to refuse the config.
        data["hosts"][0]["ssh_server"]["banner"] = "\x00"
        self.assertIsNone(ThumbturnConfig.from_dict(data).hosts[0].ssh_server)
        # Configs from before 1.1.0 have no such key.
        del data["hosts"][0]["ssh_server"]
        self.assertIsNone(ThumbturnConfig.from_dict(data).hosts[0].ssh_server)


class ExportImportTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "remotes.json"

    def test_exported_and_imported(self):
        hosts = [HostEntry(host="box", user="pc", hostname="192.0.2.10", ssh_server=info()),
                 HostEntry(host="bare", user="pc")]
        remotes_file.write_export(self.path, hosts)
        data = json.loads(self.path.read_text())
        self.assertEqual(data["hosts"][0]["ssh_server"]["banner"], UBUNTU)
        self.assertEqual(data["hosts"][0]["ssh_server"]["lineage"].split(";")[0],
                         "OpenSSH portable (the OpenBSD project's OpenSSH, ported to other systems)")
        self.assertIsNone(data["hosts"][1]["ssh_server"])
        back = remotes_file.read_import(self.path)
        self.assertEqual(back[0].ssh_server, info())
        self.assertIsNone(back[1].ssh_server)

    def test_import_drops_a_reading_of_another_server(self):
        self.path.write_text(json.dumps({"format": "thumbturn-remotes", "hosts": [
            {"host": "box", "user": "pc", "hostname": "192.0.2.99", "ssh_server": info().to_dict()},
            {"host": "box2", "user": "pc", "hostname": "192.0.2.10", "ssh_server": {"banner": 5}},
        ]}))
        back = remotes_file.read_import(self.path)
        self.assertEqual([h.ssh_server for h in back], [None, None])

    def test_backend_import_prefers_the_newest_reading(self):
        conf = ThumbturnConfig()
        conf.hosts = [HostEntry(host="box", user="pc", hostname="192.0.2.10",
                                ssh_server=info(at=2000, banner="SSH-2.0-OpenSSH_10.0p2 Debian-7"))]
        fake = SimpleNamespace(_config=conf, toast=mock.Mock(), _current_key_fingerprint=lambda: None)
        fake._local_path = backend.Backend._local_path
        fake.keyStatusFor = lambda u, p, a: backend.Backend.keyStatusFor(fake, u, p, a)
        fake.keySourceIpFor = lambda u, p, a: backend.Backend.keySourceIpFor(fake, u, p, a)
        fake._known_ssh_server = lambda t: backend.Backend._known_ssh_server(fake, t)
        remotes_file.write_export(self.path, [
            HostEntry(host="b1", user="pc", hostname="192.0.2.10", ssh_server=info(at=1000)),
            HostEntry(host="b2", user="pc", hostname="192.0.2.10", port=2222,
                      ssh_server=info(port=2222, at=1000)),
            HostEntry(host="b3", user="pc", hostname="192.0.2.77")])
        with mock.patch.object(backend.audit, "log"):
            out = backend.Backend.importHosts(fake, str(self.path))
        rows = json.loads(out["rows"])
        self.assertEqual(rows[0]["ssh_server"]["banner"], "SSH-2.0-OpenSSH_10.0p2 Debian-7")
        self.assertEqual(rows[0]["ssh_summary"], "OpenSSH 10.0p2")
        self.assertEqual(rows[1]["ssh_server"]["banner"], UBUNTU)  # its own (other port)
        self.assertEqual((rows[2]["ssh_server"], rows[2]["ssh_summary"]), (None, ""))


class FakeSshServer:
    """A local TCP server that sends `reply` (bytes) and records what the
    client sent."""

    def __init__(self, reply, delay=0.0):
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(1)
        self.port = self.sock.getsockname()[1]
        self.reply, self.delay, self.received = reply, delay, b""
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def serve(self):
        conn, _ = self.sock.accept()
        with conn:
            conn.settimeout(2)
            time.sleep(self.delay)
            if self.reply:
                conn.sendall(self.reply)
            try:
                self.received = conn.recv(100)
            except OSError:
                pass

    def close(self):
        self.thread.join(3)
        self.sock.close()


class ProbeTest(unittest.TestCase):
    def setUp(self):
        self.tc = load_script("thumbturn-tamper-check")

    def probe_both(self, reply, timeout=2.0, delay=0.0):
        """The app's probe and the tamper check's copy must agree."""
        results = []
        for func in (lambda port: sshserver.probe("127.0.0.1", port, timeout=timeout),
                     lambda port: self.tc.read_banner("127.0.0.1", port, timeout=timeout)):
            server = FakeSshServer(reply, delay)
            try:
                results.append(func(server.port))
            finally:
                server.close()
            self.assertTrue(server.received.startswith(b"SSH-2.0-Thumbturn\r\n") or not reply)
        self.assertEqual(results[0][0], results[1][0])
        return results[0]

    def test_reads_the_identification_string(self):
        self.assertEqual(self.probe_both(UBUNTU.encode() + b"\r\n"), (UBUNTU, ""))
        # Lines before it are allowed (RFC 4253), and a bare LF ending too.
        self.assertEqual(self.probe_both(b"Welcome\r\nno SSH here\r\n" + UBUNTU.encode() + b"\n"),
                         (UBUNTU, ""))

    def test_failures(self):
        banner, error = self.probe_both(b"SSH-2.0-bad\x1b[31m\r\n")
        self.assertEqual((banner, error), (None, "the server's identification string is malformed"))
        banner, error = self.probe_both(b"HTTP/1.1 400 Bad Request\r\n" * 30)
        self.assertIsNone(banner)
        self.assertIn("no SSH identification string", error)
        banner, error = self.probe_both(b"", timeout=0.3)
        self.assertIsNone(banner)
        banner, error = sshserver.probe("127.0.0.1", self.free_port(), timeout=1)
        self.assertIsNone(banner)
        self.assertTrue(error)

    @staticmethod
    def free_port():
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        return port

    def test_gate_readings_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "ssh-servers.json")
            self.assertEqual(sshserver.read_gate_readings(path), [])
            Path(path).write_text(json.dumps({"servers": [
                info(by="gate-open").to_dict(), info(address="b", by="gate-close").to_dict(),
                info(address="c", by="check-key").to_dict(),  # not the gate's
                {"address": "d", "banner": "junk"}, "x"]}))
            self.assertEqual([i.address for i in sshserver.read_gate_readings(path)],
                             ["192.0.2.10", "b"])
            Path(path).write_text("[1, 2")
            self.assertEqual(sshserver.read_gate_readings(path), [])


class BackendReadingsTest(unittest.TestCase):
    def fake(self, hosts):
        conf = ThumbturnConfig()
        conf.hosts = hosts
        fake = SimpleNamespace(_config=conf, _config_error="", _persist=mock.Mock(return_value=True),
                               toast=mock.Mock(), sshServerUpdated=mock.Mock(), _ssh_probing=set(),
                               _ssh_file_stamp=None, _sshProbeDone=mock.Mock())
        for name in ("_known_ssh_server", "_merge_ssh_servers", "_record_ssh_server",
                     "_on_ssh_probe_done", "_refresh_ssh_servers", "_start_ssh_probe"):
            setattr(fake, name, getattr(backend.Backend, name).__get__(fake))
        return fake

    def setUp(self):
        patcher = mock.patch.object(backend.audit, "log")
        self.log = patcher.start()
        self.addCleanup(patcher.stop)

    def test_record_updates_every_remote_on_that_server(self):
        hosts = [HostEntry(host="a", user="pc", hostname="192.0.2.10"),
                 HostEntry(host="b", user="root", hostname="192.0.2.10"),
                 HostEntry(host="c", user="pc", hostname="192.0.2.10", port=2222),
                 HostEntry(host="d", user="pc", hostname="192.0.2.11")]
        fake = self.fake(hosts)
        fake._record_ssh_server(info(at=10))
        self.assertEqual([h.ssh_server is not None for h in hosts], [True, True, False, False])
        fake._persist.assert_called_once()
        address, port, fields = fake.sshServerUpdated.emit.call_args.args
        self.assertEqual((address, port, json.loads(fields)["ssh_summary"]),
                         ("192.0.2.10", 22, "OpenSSH 9.6p1"))
        self.assertIn("SSH server of 192.0.2.10:22 (on Check key): " + UBUNTU, self.log.call_args.args[0])
        # An older reading never replaces a newer one.
        fake._record_ssh_server(info(at=5, banner="SSH-2.0-OpenSSH_8.0"))
        self.assertEqual(hosts[0].ssh_server.banner, UBUNTU)
        self.assertEqual(fake._persist.call_count, 1)

    def test_probe_result(self):
        hosts = [HostEntry(host="a", user="pc", hostname="192.0.2.10")]
        fake = self.fake(hosts)
        fake._ssh_probing.add(("192.0.2.10", 22))
        fake._on_ssh_probe_done("192.0.2.10", 22, UBUNTU, "")
        self.assertEqual(hosts[0].ssh_server.checked_by, "check-key")
        self.assertAlmostEqual(hosts[0].ssh_server.checked_at, time.time(), delta=5)
        self.assertEqual(fake._ssh_probing, set())
        fake._on_ssh_probe_done("192.0.2.10", 22, "", "Connection refused")
        self.assertIn("Connection refused", fake.toast.emit.call_args.args[0])
        self.assertEqual(hosts[0].ssh_server.banner, UBUNTU)  # kept

    def test_probe_runs_in_the_background_once_per_server(self):
        fake = self.fake([])
        started = threading.Event()
        release = threading.Event()

        def slow_probe(address, port):
            started.set()
            release.wait(2)
            return UBUNTU, ""

        with mock.patch.object(backend.sshserver, "probe", side_effect=slow_probe) as probe:
            fake._start_ssh_probe("Box.Example", 22)
            self.assertTrue(started.wait(2))
            fake._start_ssh_probe("box.example", 22)  # already running
            release.set()
            for _ in range(100):
                if fake._sshProbeDone.emit.called:
                    break
                time.sleep(0.02)
        probe.assert_called_once_with("box.example", 22)
        fake._sshProbeDone.emit.assert_called_once_with("box.example", 22, UBUNTU, "")

    def test_check_key_reads_the_server_too(self):
        fake = SimpleNamespace(toast=mock.Mock(), keyuser="ssh-for-ai", _start_ssh_probe=mock.Mock(),
                               _launch_key_terminal=mock.Mock(return_value=True), _send_key_fallback=mock.Mock())
        fake._validate_key_action = lambda *a: backend.Backend._validate_key_action(fake, *a)
        with mock.patch.object(backend, "read_public_key_fields", return_value=("ssh-ed25519", "AAAA")), \
                mock.patch.object(backend.shutil, "which", return_value="/usr/bin/ssh"):
            backend.Backend.checkPublicKey(fake, "box", "pc", 2222, "192.0.2.10")
            backend.Backend.checkPublicKey(fake, "*.example", "pc", 22, "")
        fake._start_ssh_probe.assert_called_once_with("192.0.2.10", 2222)

    def test_gate_readings_are_picked_up_once(self):
        hosts = [HostEntry(host="a", user="pc", hostname="192.0.2.10",
                           ssh_server=info(at=50, banner="SSH-2.0-OpenSSH_8.0"))]
        fake = self.fake(hosts)
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "ssh-servers.json")
            with mock.patch.object(backend.paths, "SSH_SERVERS", path):
                fake._refresh_ssh_servers()  # no file yet
                Path(path).write_text(json.dumps({"servers": [info(at=40, by="gate-open").to_dict()]}))
                fake._refresh_ssh_servers()
                self.assertEqual(hosts[0].ssh_server.banner, "SSH-2.0-OpenSSH_8.0")  # older: ignored
                Path(path).write_text(json.dumps({"servers": [info(at=60, by="gate-close").to_dict()]}))
                os.utime(path, ns=(1, 1))
                fake._refresh_ssh_servers()
                self.assertEqual((hosts[0].ssh_server.banner, hosts[0].ssh_server.checked_by),
                                 (UBUNTU, "gate-close"))
                fake.sshServerUpdated.emit.reset_mock()
                fake._refresh_ssh_servers()  # unchanged file: not read again
                fake.sshServerUpdated.emit.assert_not_called()

    def test_save_keeps_the_newest_reading_per_server(self):
        saved = [HostEntry(host="a", user="pc", hostname="192.0.2.10", ssh_server=info(at=90))]
        fake = self.fake(saved)
        table = [HostEntry(host="a", user="pc", hostname="192.0.2.10", ssh_server=info(at=10)),
                 HostEntry(host="a2", user="root", hostname="192.0.2.10"),
                 HostEntry(host="n", user="pc", hostname="192.0.2.50")]
        fake._merge_ssh_servers(table)
        self.assertEqual([h.ssh_server.checked_at if h.ssh_server else None for h in table], [90, 90, None])

    def test_rows_for_the_table(self):
        self.assertEqual(backend.ssh_row_fields(None), {"ssh_server": None, "ssh_summary": "", "ssh_details": ""})
        fields = backend.ssh_row_fields(info())
        self.assertEqual(fields["ssh_server"]["banner"], UBUNTU)
        self.assertTrue(fields["ssh_details"].startswith(UBUNTU))


class LocalClientTest(unittest.TestCase):
    """This machine's ssh client, read once at start with ssh -V."""

    def test_version_lines(self):
        f = sshserver.parse_version_line
        self.assertEqual(f("OpenSSH_10.0p2 Debian-7+deb13u4, OpenSSL 3.5.10 1 Dec 2026\n"),
                         ("SSH-2.0-OpenSSH_10.0p2 Debian-7+deb13u4", "OpenSSL 3.5.10 1 Dec 2026"))
        self.assertEqual(f("OpenSSH_9.6p1, LibreSSL 3.3.6"), ("SSH-2.0-OpenSSH_9.6p1", "LibreSSL 3.3.6"))
        self.assertEqual(f("OpenSSH_for_Windows_9.5p1, LibreSSL 3.8.2"),
                         ("SSH-2.0-OpenSSH_for_Windows_9.5p1", "LibreSSL 3.8.2"))
        self.assertEqual(f("OpenSSH_9.6"), ("SSH-2.0-OpenSSH_9.6", ""))
        for bad in (None, "", "usage: ssh [-46AaCf...]", "ssh: command not found", "OpenSSH_9.6\x1b[31m"):
            self.assertIsNone(f(bad), repr(bad))

    def run_client(self, stderr="", stdout="", which="/usr/bin/ssh", error=None):
        calls = []

        def runner(argv, **kwargs):
            calls.append((argv, kwargs))
            if error:
                raise error
            return SimpleNamespace(returncode=0, stdout=stdout, stderr=stderr)

        result = sshserver.local_client(which=lambda name: which, runner=runner)
        return result, calls

    def test_reads_ssh_dash_v(self):
        (client, error), calls = self.run_client(
            stderr="OpenSSH_10.0p2 Debian-7+deb13u4, OpenSSL 3.5.10 1 Dec 2026\n")
        self.assertEqual(error, "")
        self.assertEqual(calls[0][0], ["/usr/bin/ssh", "-V"])
        self.assertEqual(calls[0][1]["timeout"], 5)
        self.assertEqual(client.summary(), "OpenSSH 10.0p2")  # as in the SSH server column
        details = client.details()
        self.assertTrue(details.startswith("SSH-2.0-OpenSSH_10.0p2 Debian-7+deb13u4\nSoftware: OpenSSH 10.0p2\n"))
        self.assertIn("packaged by Debian (7+deb13u4)", details)
        self.assertIn("Crypto library: OpenSSL 3.5.10 1 Dec 2026\nSSH protocol: 2.0", details)
        self.assertIn("Read from '/usr/bin/ssh -V' on this machine when Thumbturn started", details)

    def test_failures(self):
        (client, error), calls = self.run_client(which=None)
        self.assertEqual((client, error, calls), (None, "no ssh client found", []))
        (client, error), _ = self.run_client(stderr="garbage")
        self.assertIsNone(client)
        self.assertIn("gave no version", error)
        (client, error), _ = self.run_client(error=OSError("denied"))
        self.assertIsNone(client)
        self.assertIn("denied", error)

    def test_backend_properties(self):
        client = sshserver.LocalSshClient("/usr/bin/ssh", "SSH-2.0-OpenSSH_9.6", "", 0)
        fake = SimpleNamespace(_local_ssh=client, _local_ssh_error="")
        self.assertEqual(backend.Backend._get_local_ssh_summary(fake), "OpenSSH 9.6")
        self.assertTrue(backend.Backend._get_local_ssh_details(fake).startswith("SSH-2.0-OpenSSH_9.6\n"))
        fake = SimpleNamespace(_local_ssh=None, _local_ssh_error="no ssh client found")
        self.assertEqual(backend.Backend._get_local_ssh_summary(fake), "not found")
        self.assertIn("no ssh client found", backend.Backend._get_local_ssh_details(fake))


if __name__ == "__main__":
    unittest.main()
