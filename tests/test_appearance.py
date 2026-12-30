import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from thumbturn import appearance


def _hex(rgb):
    return "#%02x%02x%02x" % tuple(round(c * 255) for c in rgb)


class ParseTests(unittest.TestCase):
    def test_parse_colors_file(self):
        text = (
            "# comment\n[Colors:Window]\nBackgroundNormal=1,2,3\n"
            "[Colors:Header][Inactive]\nForegroundNormal=4,5,6\n"
        )
        groups = appearance.parse_colors_file(text)
        self.assertEqual(groups["Colors:Window"]["BackgroundNormal"], "1,2,3")
        self.assertEqual(groups["Colors:Header][Inactive"]["ForegroundNormal"], "4,5,6")

    def test_global_contrast_default_and_override(self):
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": tmp}):
                self.assertAlmostEqual(appearance.global_contrast(), 0.7)
                Path(tmp, "kdeglobals").write_text("[KDE]\ncontrast=4\n")
                self.assertAlmostEqual(appearance.global_contrast(), 0.4)


class PaletteMathTests(unittest.TestCase):
    """Expected values are what KF6 KColorScheme produces for Breeze."""

    def colors(self, scheme):
        return appearance.palette_colors(appearance.FALLBACK_SCHEMES[scheme], contrast=0.7)

    def test_dark_active_roles(self):
        active = self.colors("dark")["Active"]
        self.assertEqual(_hex(active["Window"]), "#202326")
        self.assertEqual(_hex(active["WindowText"]), "#fcfcfc")
        self.assertEqual(_hex(active["Base"]), "#141618")
        self.assertEqual(_hex(active["Highlight"]), "#3daee9")
        self.assertEqual(_hex(active["Light"]), "#40464c")
        self.assertEqual(_hex(active["Shadow"]), "#0b0c0d")

    def test_dark_inactive_and_disabled_selection(self):
        colors = self.colors("dark")
        self.assertEqual(_hex(colors["Inactive"]["Highlight"]), "#1b4155")
        self.assertEqual(_hex(colors["Disabled"]["Highlight"]), "#1f2124")
        self.assertEqual(_hex(colors["Disabled"]["HighlightedText"]), "#686a6c")

    def test_light_active_roles(self):
        active = self.colors("light")["Active"]
        self.assertEqual(_hex(active["Window"]), "#eff0f1")
        self.assertEqual(_hex(active["WindowText"]), "#232629")
        self.assertEqual(_hex(active["Base"]), "#ffffff")

    def test_fallback_used_when_file_missing(self):
        with mock.patch.object(appearance, "find_scheme_file", return_value=None):
            groups, path = appearance.load_scheme("dark")
        self.assertIsNone(path)
        self.assertIs(groups, appearance.FALLBACK_SCHEMES["dark"])


class ApplyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from PySide6.QtWidgets import QApplication

        cls.app = QApplication.instance() or QApplication([])

    def window_color(self):
        from PySide6.QtGui import QPalette

        return self.app.palette().color(QPalette.ColorRole.Window).name()

    def test_switches_live_and_back_to_system(self):
        system = self.window_color()
        with mock.patch.object(appearance, "find_scheme_file", return_value=None):
            self.assertTrue(appearance.apply_color_scheme(self.app, "dark"))
            self.assertEqual(self.window_color(), "#202326")
            self.assertTrue(appearance.apply_color_scheme(self.app, "light"))
            self.assertEqual(self.window_color(), "#eff0f1")
        self.assertTrue(appearance.apply_color_scheme(self.app, "system"))
        self.assertEqual(self.window_color(), system)
        self.assertEqual(self.app.property("KDE_COLOR_SCHEME_PATH"), "")

    def test_sets_kde_scheme_path_when_file_found(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp, "BreezeDark.colors")
            path.write_text(
                "[Colors:Window]\nBackgroundNormal=10,20,30\nForegroundNormal=250,250,250\n"
            )
            with mock.patch.object(appearance, "find_scheme_file", return_value=path):
                self.assertTrue(appearance.apply_color_scheme(self.app, "dark"))
            self.assertEqual(self.app.property("KDE_COLOR_SCHEME_PATH"), str(path))
            self.assertEqual(self.window_color(), "#0a141e")
        appearance.apply_color_scheme(self.app, "system")


if __name__ == "__main__":
    unittest.main()
