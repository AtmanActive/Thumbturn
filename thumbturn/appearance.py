"""Application of the configured color scheme ("system" | "light" | "dark").

Why not just ``QStyleHints.setColorScheme()``: on KDE Plasma the palette is
owned by the KDE platform theme (plasma-integration), which ignores that
hint, and the org.kde.desktop Qt Quick style (Kirigami) reads its colors
from KColorScheme, not from the hint. So we do what KDE's own
KColorSchemeManager does for per-app color schemes:

1. point the ``KDE_COLOR_SCHEME_PATH`` application property at the
   BreezeLight/BreezeDark ``.colors`` file (KColorScheme, and therefore
   Kirigami / org.kde.desktop controls, read their colors from it), and
2. set an application palette built from that same file, the way
   ``KColorScheme::createApplicationPalette`` does (QtWidgets, the QML
   ``palette`` and the tinted icons follow it).

"system" undoes both, falling back to the platform palette. The style hint
is still set as well, for platforms that honor it (e.g. GNOME via the
portal). When no ``.colors`` file is installed, embedded Breeze values are
used, so light/dark works on any desktop.

The palette math (KHCY color space, shades, state effects) is a port of
KF6 KColorScheme/KColorUtils, kept to what the palette needs.
"""

from __future__ import annotations

import math
from pathlib import Path

SCHEME_FILES = {"light": "BreezeLight", "dark": "BreezeDark"}

_COLOR_PATH_PROPERTY = "KDE_COLOR_SCHEME_PATH"

# Embedded copies of the relevant parts of BreezeLight/BreezeDark.colors,
# used when the files are not installed (non-KDE desktops).
_EFFECTS = {
    "ColorEffects:Disabled": {
        "ColorAmount": "0", "ColorEffect": "0", "ContrastAmount": "0.65",
        "ContrastEffect": "1", "IntensityAmount": "0.1", "IntensityEffect": "2",
    },
    "ColorEffects:Inactive": {"Enable": "false", "ChangeSelectionColor": "true"},
}


def _set(bg_alt, bg, fg_inactive, fg_link, fg, fg_visited):
    return {
        "BackgroundAlternate": bg_alt, "BackgroundNormal": bg,
        "ForegroundInactive": fg_inactive, "ForegroundLink": fg_link,
        "ForegroundNormal": fg, "ForegroundVisited": fg_visited,
    }


FALLBACK_SCHEMES = {
    "light": {
        **_EFFECTS,
        "Colors:Window": _set("227,229,231", "239,240,241", "112,125,138", "41,128,185", "35,38,41", "155,89,182"),
        "Colors:View": _set("247,247,247", "255,255,255", "112,125,138", "41,128,185", "35,38,41", "155,89,182"),
        "Colors:Button": _set("163,212,250", "252,252,252", "112,125,138", "41,128,185", "35,38,41", "155,89,182"),
        "Colors:Selection": _set("163,212,250", "61,174,233", "112,125,138", "253,188,75", "255,255,255", "155,89,182"),
        "Colors:Tooltip": _set("239,240,241", "247,247,247", "112,125,138", "41,128,185", "35,38,41", "155,89,182"),
    },
    "dark": {
        **_EFFECTS,
        "Colors:Window": _set("41,44,48", "32,35,38", "161,169,177", "29,153,243", "252,252,252", "155,89,182"),
        "Colors:View": _set("29,31,34", "20,22,24", "161,169,177", "29,153,243", "252,252,252", "155,89,182"),
        "Colors:Button": _set("30,87,116", "41,44,48", "161,169,177", "29,153,243", "252,252,252", "155,89,182"),
        "Colors:Selection": _set("30,87,116", "61,174,233", "161,169,177", "253,188,75", "252,252,252", "155,89,182"),
        "Colors:Tooltip": _set("32,35,38", "41,44,48", "161,169,177", "29,153,243", "252,252,252", "155,89,182"),
    },
}


# ---------------------------------------------------------------------------
# .colors file handling
# ---------------------------------------------------------------------------

def parse_colors_file(text: str) -> dict[str, dict[str, str]]:
    """Parse a KConfig-style .colors file into {group: {key: value}}."""
    groups: dict[str, dict[str, str]] = {}
    current: dict[str, str] | None = None
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("["):
            # "[Colors:Header][Inactive]" -> "Colors:Header][Inactive"
            current = groups.setdefault(line[1:-1] if line.endswith("]") else line[1:], {})
            continue
        if current is not None and "=" in line:
            key, value = line.split("=", 1)
            current[key.strip()] = value.strip()
    return groups


def find_scheme_file(scheme: str) -> Path | None:
    """Locate BreezeLight/BreezeDark.colors in the XDG data dirs."""
    name = SCHEME_FILES.get(scheme)
    if not name:
        return None
    try:
        from PySide6.QtCore import QStandardPaths

        found = QStandardPaths.locate(
            QStandardPaths.StandardLocation.GenericDataLocation,
            f"color-schemes/{name}.colors",
        )
        if found:
            return Path(found)
    except Exception:
        pass
    for base in ("/usr/share", "/usr/local/share"):
        candidate = Path(base) / "color-schemes" / f"{name}.colors"
        if candidate.is_file():
            return candidate
    return None


def load_scheme(scheme: str) -> tuple[dict[str, dict[str, str]], Path | None]:
    """Return (groups, file path or None when the embedded copy is used)."""
    path = find_scheme_file(scheme)
    if path is not None:
        try:
            groups = parse_colors_file(path.read_text(encoding="utf-8"))
            if "Colors:Window" in groups:
                return groups, path
        except OSError:
            pass
    return FALLBACK_SCHEMES[scheme], None


# ---------------------------------------------------------------------------
# KColorUtils / KHCY port (colors are (r, g, b) floats in 0..1)
# ---------------------------------------------------------------------------

_YC = (0.2126, 0.7152, 0.0722)  # Rec. 709, as in KColorSpaces


def _norm(v: float) -> float:
    return 0.0 if v < 0.0 else 1.0 if v > 1.0 else v


def _wrap(v: float) -> float:
    r = math.fmod(v, 1.0)
    return 1.0 + r if r < 0.0 else (r if r > 0.0 else 0.0)


def _gamma(v: float) -> float:
    return _norm(v) ** 2.2


def _igamma(v: float) -> float:
    return _norm(v) ** (1.0 / 2.2)


def _to_hcy(rgb):
    r, g, b = (_gamma(c) for c in rgb)
    y = r * _YC[0] + g * _YC[1] + b * _YC[2]
    p, n = max(r, g, b), min(r, g, b)
    d = 6.0 * (p - n)
    if n == p:
        h = 0.0
    elif r == p:
        h = (g - b) / d
    elif g == p:
        h = (b - r) / d + 1.0 / 3.0
    else:
        h = (r - g) / d + 2.0 / 3.0
    if r == g == b:
        c = 0.0
    else:
        c = max((y - n) / y if y else 0.0, (p - y) / (1 - y) if y < 1 else 0.0)
    return h, c, y


def _from_hcy(h, c, y):
    h, c, y = _wrap(h), _norm(c), _norm(y)
    hs = h * 6.0
    if hs < 1.0:
        th = hs; tm = _YC[0] + _YC[1] * th
    elif hs < 2.0:
        th = 2.0 - hs; tm = _YC[1] + _YC[0] * th
    elif hs < 3.0:
        th = hs - 2.0; tm = _YC[1] + _YC[2] * th
    elif hs < 4.0:
        th = 4.0 - hs; tm = _YC[2] + _YC[1] * th
    elif hs < 5.0:
        th = hs - 4.0; tm = _YC[2] + _YC[0] * th
    else:
        th = 6.0 - hs; tm = _YC[0] + _YC[2] * th
    if tm >= y:
        tp = y + y * c * (1.0 - tm) / tm
        to = y + y * c * (th - tm) / tm
        tn = y - y * c
    else:
        tp = y + (1.0 - y) * c
        to = y + (1.0 - y) * c * (th - tm) / (1.0 - tm)
        tn = y - (1.0 - y) * c * tm / (1.0 - tm)
    tp, to, tn = _igamma(tp), _igamma(to), _igamma(tn)
    if hs < 1.0:
        return (tp, to, tn)
    if hs < 2.0:
        return (to, tp, tn)
    if hs < 3.0:
        return (tn, tp, to)
    if hs < 4.0:
        return (tn, to, tp)
    if hs < 5.0:
        return (to, tn, tp)
    return (tp, tn, to)


def luma(rgb) -> float:
    return _to_hcy(rgb)[2]


def mix(c1, c2, bias: float):
    if bias <= 0.0 or math.isnan(bias):
        return c1
    if bias >= 1.0:
        return c2
    return tuple(a + (b - a) * bias for a, b in zip(c1, c2))


def _contrast_ratio(y1: float, y2: float) -> float:
    return (y1 + 0.05) / (y2 + 0.05) if y1 > y2 else (y2 + 0.05) / (y1 + 0.05)


def tint(base, color, amount: float):
    """KColorUtils::tint: shift base toward color, keeping its contrast."""
    if amount <= 0.0 or math.isnan(amount):
        return base
    if amount >= 1.0:
        return color
    base_luma = luma(base)
    rg = 1.0 + (_contrast_ratio(base_luma, luma(color)) + 1.0) * amount ** 3
    lo, hi = 0.0, 1.0
    result = base
    for _ in range(12):
        a = 0.5 * (lo + hi)
        h, c, y = _to_hcy(mix(base, color, a ** 0.3))
        result = _from_hcy(h, c, base_luma + (y - base_luma) * a)
        if _contrast_ratio(base_luma, luma(result)) > rg:
            hi = a
        else:
            lo = a
    return result


def darken(rgb, ky: float, kc: float = 1.0):
    h, c, y = _to_hcy(rgb)
    return _from_hcy(h, _norm(c * kc), _norm(y * (1.0 - ky)))


def lighten(rgb, ky: float, kc: float = 1.0):
    h, c, y = _to_hcy(rgb)
    return _from_hcy(h, 1.0 - _norm((1.0 - c) * kc), 1.0 - _norm((1.0 - y) * (1.0 - ky)))


def shade_by(rgb, ky: float, kc: float = 0.0):
    h, c, y = _to_hcy(rgb)
    return _from_hcy(h, _norm(c + kc), _norm(y + ky))


def shade(rgb, role: str, contrast: float):
    """KColorScheme::shade(color, role, contrast)."""
    contrast = max(-1.0, min(1.0, contrast))
    y = luma(rgb)
    yi = 1.0 - y
    if y < 0.006:
        amount = {"light": 0.05 + 0.95 * contrast, "mid": 0.01 + 0.20 * contrast,
                  "dark": 0.02 + 0.40 * contrast}.get(role, 0.03 + 0.60 * contrast)
        return shade_by(rgb, amount)
    if y > 0.93:
        amount = {"midlight": -0.02 - 0.20 * contrast, "dark": -0.06 - 0.60 * contrast,
                  "shadow": -0.10 - 0.90 * contrast}.get(role, -0.04 - 0.40 * contrast)
        return shade_by(rgb, amount)
    light_amount = (0.05 + y * 0.55) * (0.25 + contrast * 0.75)
    dark_amount = (-y) * (0.55 + contrast * 0.35)
    if role == "light":
        return shade_by(rgb, light_amount)
    if role == "midlight":
        return shade_by(rgb, (0.15 + 0.35 * yi) * light_amount)
    if role == "mid":
        return shade_by(rgb, (0.35 + 0.15 * y) * dark_amount)
    if role == "dark":
        return shade_by(rgb, dark_amount)
    return darken(shade_by(rgb, dark_amount), 0.5 + 0.3 * y)


# ---------------------------------------------------------------------------
# Palette construction (KColorScheme::createApplicationPalette)
# ---------------------------------------------------------------------------

def _rgb(value: str | None, default=(0.5, 0.5, 0.5)):
    try:
        parts = [int(p) for p in str(value).split(",")[:3]]
        if len(parts) == 3:
            return tuple(_norm(p / 255.0) for p in parts)
    except (TypeError, ValueError):
        pass
    return default


def _float(value, default: float) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


class _Effects:
    """KColorScheme StateEffects for the Inactive/Disabled color groups."""

    def __init__(self, groups, state: str):
        cfg = groups.get(f"ColorEffects:{state}", {})
        disabled = state == "Disabled"
        enabled = str(cfg.get("Enable", "true" if disabled else "false")).lower() == "true"
        self.intensity = self.color = self.contrast = 0
        if not enabled:
            return
        self.intensity = int(_float(cfg.get("IntensityEffect"), 2 if disabled else 0))
        self.color = int(_float(cfg.get("ColorEffect"), 0 if disabled else 1))
        self.contrast = int(_float(cfg.get("ContrastEffect"), 1 if disabled else 2))
        self.intensity_amount = _float(cfg.get("IntensityAmount"), 0.10 if disabled else 0.0)
        self.color_amount = _float(cfg.get("ColorAmount"), 0.0 if disabled else -0.9)
        self.contrast_amount = _float(cfg.get("ContrastAmount"), 0.65 if disabled else 0.25)
        self.effect_color = _rgb(cfg.get("Color"), (56 / 255, 56 / 255, 56 / 255) if disabled
                                 else (112 / 255, 111 / 255, 110 / 255))

    def background(self, rgb):
        if self.intensity == 1:
            rgb = shade_by(rgb, self.intensity_amount)
        elif self.intensity == 2:
            rgb = darken(rgb, self.intensity_amount)
        elif self.intensity == 3:
            rgb = lighten(rgb, self.intensity_amount)
        if self.color == 1:
            rgb = darken(rgb, 0.0, 1.0 - self.color_amount)
        elif self.color == 2:
            rgb = mix(rgb, self.effect_color, self.color_amount)
        elif self.color == 3:
            rgb = tint(rgb, self.effect_color, self.color_amount)
        return rgb

    def foreground(self, rgb, bg):
        if self.contrast == 1:
            rgb = mix(rgb, bg, self.contrast_amount)
        elif self.contrast == 2:
            rgb = tint(rgb, bg, self.contrast_amount)
        return self.background(rgb)


_SET_KEYS = ("BackgroundNormal", "BackgroundAlternate", "ForegroundNormal",
             "ForegroundInactive", "ForegroundLink", "ForegroundVisited")


def _raw_set(groups, set_name):
    cfg = groups.get(f"Colors:{set_name}", {})
    bg = _rgb(cfg.get("BackgroundNormal"))
    return {
        key: _rgb(cfg.get(key), bg if key.startswith("Background") else (0.0, 0.0, 0.0))
        for key in _SET_KEYS
    }


def color_set(groups, set_name: str, state: str) -> dict[str, tuple]:
    """KColorScheme(state, set) colors, with the state effects applied."""
    tint_with = None
    if set_name == "Selection" and state != "Active":
        inactive = groups.get("ColorEffects:Inactive", {})
        change = str(inactive.get("ChangeSelectionColor", inactive.get("Enable", "true"))).lower() == "true"
        if state == "Disabled":
            set_name = "Window"
        elif change:
            # Inactive selection: Window colors tinted toward the selection.
            set_name = "Window"
            tint_with = _raw_set(groups, "Selection")["BackgroundNormal"]
    colors = _raw_set(groups, set_name)
    if tint_with is not None:
        for key in ("BackgroundNormal", "BackgroundAlternate"):
            colors[key] = tint(colors[key], tint_with, 0.4)
    if state == "Active":
        return colors
    effects = _Effects(groups, state)
    bg = colors["BackgroundNormal"]
    return {
        key: effects.background(rgb) if key.startswith("Background") else effects.foreground(rgb, bg)
        for key, rgb in colors.items()
    }


def global_contrast() -> float:
    """KDE's global shade contrast (kdeglobals [KDE] contrast, default 7).

    KColorScheme takes it from kdeglobals, not from the scheme file.
    """
    import os

    base = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    try:
        text = (Path(base) / "kdeglobals").read_text(encoding="utf-8")
        return max(0.0, min(1.0, _float(parse_colors_file(text).get("KDE", {}).get("contrast"), 7.0) / 10.0))
    except OSError:
        return 0.7


def palette_colors(groups, contrast: float | None = None) -> dict[str, dict[str, tuple]]:
    """Compute {color group: {role: rgb}} like createApplicationPalette."""
    if contrast is None:
        contrast = global_contrast()
    tooltip = color_set(groups, "Tooltip", "Active")
    out: dict[str, dict[str, tuple]] = {}
    for state in ("Active", "Inactive", "Disabled"):
        window = color_set(groups, "Window", state)
        view = color_set(groups, "View", state)
        button = color_set(groups, "Button", state)
        selection = color_set(groups, "Selection", state)
        window_bg = window["BackgroundNormal"]
        roles = {
            "WindowText": window["ForegroundNormal"],
            "Window": window_bg,
            "Base": view["BackgroundNormal"],
            "Text": view["ForegroundNormal"],
            "Button": button["BackgroundNormal"],
            "ButtonText": button["ForegroundNormal"],
            "Highlight": selection["BackgroundNormal"],
            "HighlightedText": selection["ForegroundNormal"],
            # Tooltips use the active colors in every state (as KDE does).
            "ToolTipBase": tooltip["BackgroundNormal"],
            "ToolTipText": tooltip["ForegroundNormal"],
            "PlaceholderText": view["ForegroundInactive"],
            "Light": shade(window_bg, "light", contrast),
            "Midlight": shade(window_bg, "midlight", contrast),
            "Mid": shade(window_bg, "mid", contrast),
            "Dark": shade(window_bg, "dark", contrast),
            "Shadow": shade(window_bg, "shadow", contrast),
            "AlternateBase": view["BackgroundAlternate"],
            "Link": view["ForegroundLink"],
            "LinkVisited": view["ForegroundVisited"],
        }
        roles["Accent"] = roles["Highlight"]
        out[state] = roles
    return out


def build_palette(groups):
    from PySide6.QtGui import QColor, QPalette

    pal = QPalette()
    for state, roles in palette_colors(groups).items():
        group = getattr(QPalette.ColorGroup, state)
        for role_name, rgb in roles.items():
            role = getattr(QPalette.ColorRole, role_name, None)
            if role is None:  # e.g. Accent on Qt < 6.6
                continue
            pal.setColor(group, role, QColor.fromRgbF(*rgb))
    return pal


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------

def apply_color_scheme(app, scheme: str) -> bool:
    """Apply "system" | "light" | "dark" to the running application, live.

    Returns True when the scheme was applied, False on failure. Never raises.
    """
    scheme = str(scheme) if str(scheme) in ("system", "light", "dark") else "system"
    try:
        from PySide6.QtCore import Qt
        from PySide6.QtGui import QPalette

        # Platforms that honor the hint (GNOME, Windows, macOS) follow it;
        # Plasma ignores it, hence the explicit palette below.
        setter = getattr(app.styleHints(), "setColorScheme", None)
        if setter is not None:
            setter(
                {
                    "system": Qt.ColorScheme.Unknown,
                    "light": Qt.ColorScheme.Light,
                    "dark": Qt.ColorScheme.Dark,
                }[scheme]
            )

        if scheme == "system":
            # Back to the platform's own palette and KDE's global scheme.
            app.setProperty(_COLOR_PATH_PROPERTY, "")
            app.setPalette(QPalette())
            return True

        groups, path = load_scheme(scheme)
        # Kirigami / org.kde.desktop read KColorScheme, which honors this
        # property; it must be set before the palette-change event fires.
        app.setProperty(_COLOR_PATH_PROPERTY, str(path) if path else "")
        app.setPalette(build_palette(groups))
        return True
    except Exception:
        return False
