import json
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from thumbturn import backend, remotes_file
from thumbturn.config import HostEntry, ThumbturnConfig

FP = "SHA256:" + "A" * 43


def sample_hosts():
    return [
        HostEntry(host="nas-pc", user="pc", hostname="192.168.150.200", remark="GMKtec",
                  key_status="present", key_fingerprint=FP),
        HostEntry(host="mele", user="mele", port=2222, enabled=False),
    ]


class RemotesFileTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_default_path_prefers_documents(self):
        self.assertEqual(remotes_file.default_export_path(self.dir),
                         self.dir / "thumbturn.remotes.export.json")
        (self.dir / "Documents").mkdir()
        self.assertEqual(remotes_file.default_export_path(self.dir),
                         self.dir / "Documents" / "thumbturn.remotes.export.json")

    def test_round_trip_leaves_out_key_data(self):
        path = self.dir / "out.json"
        remotes_file.write_export(path, sample_hosts())
        data = json.loads(path.read_text())
        self.assertEqual(data["format"], "thumbturn-remotes")
        self.assertEqual(data["version"], 1)
        self.assertNotIn("key_status", path.read_text())
        self.assertNotIn("SHA256", path.read_text())
        back = remotes_file.read_import(path)
        self.assertEqual([(h.host, h.user, h.port, h.enabled, h.hostname, h.remark, h.key_status)
                          for h in back],
                         [("nas-pc", "pc", 22, True, "192.168.150.200", "GMKtec", "unknown"),
                          ("mele", "mele", 2222, False, "", "", "unknown")])
        self.assertEqual([p.name for p in self.dir.iterdir()], ["out.json"])  # no temp left

    def test_export_overwrites_in_place(self):
        path = self.dir / "out.json"
        path.write_text("old")
        remotes_file.write_export(path, sample_hosts()[:1])
        self.assertEqual(len(remotes_file.read_import(path)), 1)

    def test_export_to_missing_folder_fails_cleanly(self):
        with self.assertRaises(remotes_file.RemotesFileError):
            remotes_file.write_export(self.dir / "nope" / "out.json", sample_hosts())

    def test_import_accepts_config_file_and_bare_list(self):
        cfg = self.dir / "cfg.json"
        conf = ThumbturnConfig()
        conf.hosts = sample_hosts()
        cfg.write_text(json.dumps(conf.to_dict()))
        self.assertEqual([h.host for h in remotes_file.read_import(cfg)], ["nas-pc", "mele"])
        bare = self.dir / "bare.json"
        bare.write_text(json.dumps([{"host": "a", "user": "pc", "key_status": "present",
                                     "key_fingerprint": FP}]))
        (h,) = remotes_file.read_import(bare)
        self.assertEqual((h.host, h.key_status, h.key_fingerprint), ("a", "unknown", ""))

    def test_import_refuses_bad_files(self):
        cases = {
            "notjson.json": "{nope",
            "other.json": json.dumps({"format": "something-else", "hosts": []}),
            "nohosts.json": json.dumps({"format": "thumbturn-remotes"}),
            "badrow.json": json.dumps([{"host": "ok", "user": "pc"}, {"host": "", "user": "pc"}]),
            "badport.json": json.dumps([{"host": "a", "user": "pc", "port": "x"}]),
            "notobj.json": json.dumps(["a"]),
        }
        for name, text in cases.items():
            (self.dir / name).write_text(text)
            with self.assertRaises(remotes_file.RemotesFileError, msg=name):
                remotes_file.read_import(self.dir / name)
        with self.assertRaises(remotes_file.RemotesFileError):
            remotes_file.read_import(self.dir / "missing.json")
        big = self.dir / "big.json"
        big.write_bytes(b" " * (remotes_file.IMPORT_MAX_BYTES + 1))
        with self.assertRaises(remotes_file.RemotesFileError):
            remotes_file.read_import(big)
        binary = self.dir / "bin.json"
        binary.write_bytes(b"\xff\xfe\x00")
        with self.assertRaises(remotes_file.RemotesFileError):
            remotes_file.read_import(binary)


class BackendExportImportTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        patcher = mock.patch.object(backend.audit, "log")
        self.audit = patcher.start()
        self.addCleanup(patcher.stop)

    def tearDown(self):
        self.tmp.cleanup()

    def fake(self, hosts):
        conf = ThumbturnConfig()
        conf.hosts = hosts
        fake = SimpleNamespace(_config=conf, toast=mock.Mock(),
                               _current_key_fingerprint=lambda: FP)
        fake._local_path = backend.Backend._local_path
        fake.keyStatusFor = lambda u, p, a: backend.Backend.keyStatusFor(fake, u, p, a)
        fake.keySourceIpFor = lambda u, p, a: backend.Backend.keySourceIpFor(fake, u, p, a)
        fake._known_ssh_server = lambda t: backend.Backend._known_ssh_server(fake, t)
        return fake

    def test_export_then_import_by_url(self):
        fake = self.fake(sample_hosts())
        url = backend.QUrl.fromLocalFile(str(self.dir / "my remotes.json")).toString()
        out = backend.Backend.exportHosts(fake, url)
        self.assertTrue(out["ok"], out)
        self.assertTrue(out["toasted"])
        self.assertTrue((self.dir / "my remotes.json").exists())
        fake.toast.emit.assert_called_once()
        out = backend.Backend.importHosts(fake, url)
        self.assertTrue(out["ok"], out)
        rows = json.loads(out["rows"])
        # Key status comes back from the saved config, for the current key.
        self.assertEqual([(r["host"], r["key_status"]) for r in rows],
                         [("nas-pc", "present"), ("mele", "unknown")])
        self.assertNotIn("key_fingerprint", rows[0])
        # Import does not touch the saved config.
        self.assertEqual(len(fake._config.hosts), 2)

    def test_errors_are_reported_not_toasted(self):
        fake = self.fake(sample_hosts())
        for out in (backend.Backend.exportHosts(fake, ""),
                    backend.Backend.importHosts(fake, ""),
                    backend.Backend.importHosts(fake, str(self.dir / "missing.json")),
                    backend.Backend.exportHosts(fake, str(self.dir / "no" / "x.json"))):
            self.assertFalse(out["ok"])
            self.assertNotIn("toasted", out)
        fake.toast.emit.assert_not_called()

    def test_default_url_names_the_export_file(self):
        url = backend.Backend.exportDefaultUrl(None)
        self.assertTrue(url.startswith("file:///"), url)
        self.assertTrue(url.endswith("/thumbturn.remotes.export.json"), url)


if __name__ == "__main__":
    unittest.main()
