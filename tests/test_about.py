import re
import tomllib
import unittest
from types import SimpleNamespace
from unittest import mock

import thumbturn
from thumbturn import backend, paths


class VersionTest(unittest.TestCase):
    def test_version_is_defined_once(self):
        # Whatever the version is (it changes with each release), it is
        # MAJOR.MINOR.PATCH and lives only in thumbturn/__init__.py.
        version = thumbturn.__version__
        self.assertRegex(version, r"^\d+\.\d+\.\d+$")
        with open(paths.REPO_ROOT / "pyproject.toml", "rb") as fh:
            project = tomllib.load(fh)
        self.assertNotIn("version", project["project"])  # no second copy
        self.assertIn("version", project["project"]["dynamic"])
        self.assertEqual(project["tool"]["setuptools"]["dynamic"]["version"],
                         {"attr": "thumbturn.__version__"})
        # Nothing else in the package hard-codes a version string.
        for path in paths.PACKAGE_DIR.rglob("*"):
            if path.suffix in (".py", ".qml") and path.name != "__init__.py":
                self.assertIsNone(re.search(rf"\b{re.escape(version)}\b", path.read_text()), path)

    def test_backend_exposes_it(self):
        self.assertEqual(backend.Backend._get_app_version(None), thumbturn.__version__)


class GateIconTest(unittest.TestCase):
    def test_icon_per_mode_matches_the_tray(self):
        self.assertEqual(paths.gate_icon("off"), paths.ICON_LOCKED)
        self.assertEqual(paths.gate_icon("timed"), paths.ICON_UNLOCKED)
        self.assertEqual(paths.gate_icon("permanent"), paths.ICON_UNLOCKED)
        self.assertEqual(paths.gate_icon("unknown"), paths.ICON_MAIN)
        for mode in ("off", "timed", "permanent", "unknown"):
            self.assertTrue(paths.gate_icon(mode).is_file(), mode)

    def test_url_follows_gate_mode(self):
        fake = SimpleNamespace(_gate=SimpleNamespace(mode="timed"))
        url = backend.Backend._get_gate_icon_url(fake)
        self.assertTrue(url.startswith("file:///") and url.endswith("/thumbturn-unlocked.svg"), url)


class RaysTest(unittest.TestCase):
    def test_rays_image_and_packaged_copy(self):
        self.assertTrue(paths.ABOUT_RAYS.is_file())
        packaged = paths.ASSETS_DIR / "icons" / "thumbturn_rays.png"
        self.assertEqual(packaged.read_bytes(), (paths.REPO_ROOT / "gfx" / "thumbturn_rays.png").read_bytes())
        data = paths.ABOUT_RAYS.read_bytes()
        width, height = int.from_bytes(data[16:20], "big"), int.from_bytes(data[20:24], "big")
        self.assertEqual((width, height), (1280, 640))  # AboutTab.qml assumes this size
        x, y = paths.RAYS_CROSSING
        self.assertTrue(0 < x < width and 0 < y < height)


class OpenUrlTest(unittest.TestCase):
    def test_only_https_is_opened(self):
        fake = SimpleNamespace(toast=mock.Mock())
        with mock.patch("PySide6.QtGui.QDesktopServices.openUrl", return_value=True) as opener:
            self.assertTrue(backend.Backend.openUrl(fake, "https://github.com/AtmanActive/Thumbturn"))
            for bad in ("file:///etc/passwd", "javascript:alert(1)", "", "http://example.com"):
                self.assertFalse(backend.Backend.openUrl(fake, bad), bad)
        opener.assert_called_once()
        fake.toast.emit.assert_not_called()

    def test_failure_is_toasted(self):
        fake = SimpleNamespace(toast=mock.Mock())
        with mock.patch("PySide6.QtGui.QDesktopServices.openUrl", return_value=False):
            self.assertFalse(backend.Backend.openUrl(fake, "https://github.com/AtmanActive/Thumbturn"))
        fake.toast.emit.assert_called_once()


if __name__ == "__main__":
    unittest.main()
