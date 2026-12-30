"""Autostart desktop-entry helpers (XDG autostart, temp XDG_CONFIG_HOME)."""

import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from thumbturn import desktop


class AutostartTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self._env = mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": self.tmp.name})
        self._env.start()
        self.addCleanup(self._env.stop)

    def autostart_file(self) -> Path:
        return Path(self.tmp.name) / "autostart" / "thumbturn.desktop"

    def test_default_is_disabled(self):
        self.assertFalse(desktop.autostart_is_enabled())

    def test_enable_creates_entry(self):
        desktop.autostart_enable()
        self.assertTrue(desktop.autostart_is_enabled())
        text = self.autostart_file().read_text(encoding="utf-8")
        self.assertIn("[Desktop Entry]", text)
        self.assertIn("Name=Thumbturn", text)
        self.assertIn("Exec=", text)
        self.assertIn("Icon=thumbturn", text)
        self.assertIn("X-GNOME-Autostart-enabled=true", text)
        self.assertIn("StartupWMClass=thumbturn", text)

    def test_disable_removes_entry(self):
        desktop.autostart_enable()
        desktop.autostart_disable()
        self.assertFalse(desktop.autostart_is_enabled())
        self.assertFalse(self.autostart_file().exists())

    def test_disable_when_absent_is_not_an_error(self):
        desktop.autostart_disable()  # must not raise

    def test_enable_twice_is_idempotent(self):
        desktop.autostart_enable()
        desktop.autostart_enable()
        self.assertTrue(desktop.autostart_is_enabled())


if __name__ == "__main__":
    unittest.main()
