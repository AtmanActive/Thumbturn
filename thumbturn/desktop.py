"""Identity of the human sitting in front of the desktop.

Separate from the config file: this is who *we* are, not what is
configured. Kept tiny and stdlib-only.
"""

from __future__ import annotations

import getpass
import os
import pwd
import shutil
from pathlib import Path


def current_username() -> str:
    """Name of the account this process runs as."""
    try:
        return pwd.getpwuid(os.getuid()).pw_name
    except (KeyError, OSError):
        return getpass.getuser()


def current_uid() -> int:
    return os.getuid()


def current_home() -> str:
    try:
        return pwd.getpwuid(os.getuid()).pw_dir
    except (KeyError, OSError):
        return os.path.expanduser("~")


def home_of(username: str) -> str | None:
    try:
        return pwd.getpwnam(username).pw_dir
    except (KeyError, OSError):
        return None


def uid_of(username: str) -> int | None:
    try:
        return pwd.getpwnam(username).pw_uid
    except (KeyError, OSError):
        return None


def gid_of(username: str) -> int | None:
    try:
        return pwd.getpwnam(username).pw_gid
    except (KeyError, OSError):
        return None


def shell_of(username: str) -> str | None:
    try:
        return pwd.getpwnam(username).pw_shell
    except (KeyError, OSError):
        return None


def group_exists(name: str) -> bool:
    import grp

    try:
        grp.getgrnam(name)
        return True
    except KeyError:
        return False


def _exec_lines() -> tuple[str, str]:
    """Best-effort Exec line for the desktop entry.

    Prefers the installed `thumbturn` launcher; falls back to the current
    interpreter running the package from its source checkout.
    """
    if shutil.which("thumbturn"):
        return "thumbturn", ""
    import sys

    from . import paths

    return f"{sys.executable} -m thumbturn", f"Path={paths.PACKAGE_DIR.parent}\n"


def autostart_desktop_path() -> Path:
    xdg = os.environ.get("XDG_CONFIG_HOME")
    base = Path(xdg) if xdg else Path.home() / ".config"
    return base / "autostart" / "thumbturn.desktop"


def autostart_is_enabled() -> bool:
    try:
        return autostart_desktop_path().is_file()
    except OSError:
        return False


def desktop_entry_text(*, autostart: bool) -> str:
    exec_line, path_line = _exec_lines()
    lines = [
        "[Desktop Entry]",
        "Type=Application",
        "Name=Thumbturn",
        "Comment=On-demand SSH gate for AI agents",
        f"Exec={exec_line}",
        *([path_line.rstrip("\n")] if path_line else []),
        "Icon=thumbturn",
        "Terminal=false",
        "Categories=Utility;Network;Security;",
        "Keywords=ssh;gate;agent;security;",
        "StartupWMClass=thumbturn",
    ]
    if autostart:
        lines.append("X-GNOME-Autostart-enabled=true")
    return "\n".join(lines) + "\n"


def autostart_enable() -> None:
    """Write ~/.config/autostart/thumbturn.desktop. Raises OSError on failure."""
    path = autostart_desktop_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(desktop_entry_text(autostart=True), encoding="utf-8")
    os.replace(tmp, path)


def autostart_disable() -> None:
    """Remove ~/.config/autostart/thumbturn.desktop. Raises OSError on failure
    other than the file being absent."""
    path = autostart_desktop_path()
    try:
        path.unlink()
    except FileNotFoundError:
        pass
