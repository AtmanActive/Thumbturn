"""Resolve every filesystem path Thumbturn cares about.

Everything here is overridable through the environment so tests can point
at temporary directories instead of the real home:

* ``XDG_CONFIG_HOME`` / ``HOME`` influence the config location.
* ``THUMBTURN_CONFIG`` pins the exact config file path.
* ``THUMBTURN_SBIN`` / ``THUMBTURN_ENV_FILE`` influence the installed
  locations the app talks to (handy for tests and for source checkouts).
"""

from __future__ import annotations

import os
from pathlib import Path

PACKAGE_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKAGE_DIR.parent
ASSETS_DIR = PACKAGE_DIR / "assets"

# gfx/ ships with the repository; fall back to the packaged copies.
_GFX_REPO = REPO_ROOT / "gfx"
ICONS_DIR = _GFX_REPO if (_GFX_REPO / "thumbturn.svg").is_file() else ASSETS_DIR / "icons"
ICON_MAIN = ICONS_DIR / "thumbturn.svg"
ICON_LOCKED = ICONS_DIR / "thumbturn-locked.svg"
ICON_UNLOCKED = ICONS_DIR / "thumbturn-unlocked.svg"
# Background rays of the About tab; they cross at RAYS_CROSSING (pixels
# in the 1280x640 image), which the About tab puts behind the logo.
ABOUT_RAYS = ICONS_DIR / "thumbturn_rays.png"
RAYS_CROSSING = (289, 290)


def gate_icon(mode: str) -> Path:
    """The tray icon for a gate mode (also the About tab's logo):
    unlocked while armed, locked while off, the plain logo otherwise."""
    if mode in ("permanent", "timed"):
        return ICON_UNLOCKED
    if mode == "off":
        return ICON_LOCKED
    return ICON_MAIN

_ILLUSTRATIONS_REPO = _GFX_REPO / "koboyo"
ILLUSTRATIONS_DIR = (
    _ILLUSTRATIONS_REPO
    if (_ILLUSTRATIONS_REPO / "cartoon-setup-step.svg").is_file()
    else ASSETS_DIR / "icons" / "koboyo"
)
ICON_PAGE_SETUP = ILLUSTRATIONS_DIR / "cartoon-setup-step.svg"
ICON_PAGE_REMOTES = ILLUSTRATIONS_DIR / "cartoon-server-code-screen.svg"
ICON_PAGE_GATE = ILLUSTRATIONS_DIR / "cartoon-turning-key.svg"
ICON_PAGE_OPTIONS = ILLUSTRATIONS_DIR / "cartoon-about-window.svg"
ICON_GATE_LOCKED = ILLUSTRATIONS_DIR / "blockprint-badge-locked.svg"
ICON_GATE_ARMED = ILLUSTRATIONS_DIR / "blockprint-owner-role.svg"
ICON_REFRESH = ILLUSTRATIONS_DIR / "solid-refresh.svg"

# sfx/ ships with the repository; fall back to the packaged copies.
_SFX_REPO = REPO_ROOT / "sfx"
SFX_DIR = _SFX_REPO if (_SFX_REPO / "gate_on.wav").is_file() else ASSETS_DIR / "sfx"
SOUND_GATE_ON = SFX_DIR / "gate_on.wav"
SOUND_GATE_OFF = SFX_DIR / "gate_off.wav"
ICON_KEY_LINK = ILLUSTRATIONS_DIR / "solid-universal-link.svg"

APP_NAME = "Thumbturn"
# Menu entry installed by the Debian package. When present, the app does
# not write its own per-user copy (which would outlive the package).
SYSTEM_DESKTOP_ENTRY = Path(
    os.environ.get("THUMBTURN_SYSTEM_DESKTOP_ENTRY", "/usr/share/applications/thumbturn.desktop")
)
CONFIG_FILE_NAME = "thumbturn.config.json"

# Installed (root-owned) locations. These mirror what admin.py installs.
SBIN = os.environ.get("THUMBTURN_SBIN", "/usr/local/sbin")
ENV_FILE = os.environ.get("THUMBTURN_ENV_FILE", "/etc/thumbturn.env")
SYSTEMD_DIR = os.environ.get("THUMBTURN_SYSTEMD_DIR", "/etc/systemd/system")
POLKIT_ACTIONS_DIR = os.environ.get(
    "THUMBTURN_POLKIT_ACTIONS_DIR", "/usr/share/polkit-1/actions"
)
POLKIT_RULES_DIR = os.environ.get("THUMBTURN_POLKIT_RULES_DIR", "/etc/polkit-1/rules.d")
THUMBTURN_RUN = "/run/thumbturn"
THUMBTURN_LIB = "/var/lib/thumbturn"
# The Setup helper's own root-owned copy of admin.py and the assets, put
# there by bootstrap.sh. Setup installs scripts and units from this copy,
# never from the app's folder (which the desktop user can write to).
HELPER_LIB = "/usr/local/lib/thumbturn"
LOCK_FILE = f"{THUMBTURN_RUN}/thumbturn.lock"
LOG_SOCK = f"{THUMBTURN_RUN}/log.sock"
# Written by thumbturn-tamper-check when the gate closes (root, 0644).
TAMPER_REPORT = os.environ.get("THUMBTURN_TAMPER_REPORT", f"{THUMBTURN_RUN}/tamper-report.json")
# SSH server identification strings thumbturn-tamper-check read when the
# gate opened and closed (root, 0644).
SSH_SERVERS = os.environ.get("THUMBTURN_SSH_SERVERS", f"{THUMBTURN_RUN}/ssh-servers.json")

AGENT_UNIT = "thumbturn-agent"
GATE_UNIT = "thumbturn-gate"
TIMER_UNIT = "thumbturn-off"

DEFAULT_KEY_USER = "ssh-for-ai"
DEFAULT_ARM_MINUTES = 30
MAX_ARM_MINUTES = 1800
KEY_BASENAME = "thumbturn_ed25519"


def key_home(key_user: str) -> str:
    return f"/var/lib/{key_user}"


def priv_dir(key_user: str) -> str:
    return f"/var/lib/{key_user}/private"


def private_key(key_user: str) -> str:
    return f"/var/lib/{key_user}/private/{KEY_BASENAME}"


def public_key(key_user: str) -> str:
    return f"/var/lib/{key_user}/{KEY_BASENAME}.pub"


def run_dir(key_user: str) -> str:
    return f"/run/{key_user}"


def agent_sock(key_user: str) -> str:
    return f"/run/{key_user}/agent.sock"


def gate_sock(key_user: str) -> str:
    return f"/run/{key_user}/gate.sock"


def config_dir() -> Path:
    xdg = os.environ.get("XDG_CONFIG_HOME")
    base = Path(xdg) if xdg else Path.home() / ".config"
    return base / APP_NAME


def runtime_dir() -> Path:
    """Private per-user scratch dir: $XDG_RUNTIME_DIR/Thumbturn (tmpfs, 0700)
    when available, else ~/.cache/Thumbturn."""
    runtime = os.environ.get("XDG_RUNTIME_DIR")
    if runtime and Path(runtime).is_dir():
        return Path(runtime) / APP_NAME
    xdg = os.environ.get("XDG_CACHE_HOME")
    base = Path(xdg) if xdg else Path.home() / ".cache"
    return base / APP_NAME


def key_results_dir() -> Path:
    """Where key-flow terminals drop their exit codes."""
    return runtime_dir() / "key-results"


def terminal_scripts_dir() -> Path:
    """Where the scripts run in a terminal (Send/Check/Remove key) are put."""
    return runtime_dir() / "terminal"


def config_path() -> Path:
    override = os.environ.get("THUMBTURN_CONFIG")
    if override:
        return Path(override)
    return config_dir() / CONFIG_FILE_NAME


def ssh_dir() -> Path:
    return Path.home() / ".ssh"


def ssh_config_path() -> Path:
    override = os.environ.get("THUMBTURN_SSH_CONFIG")
    if override:
        return Path(override)
    return ssh_dir() / "config"


def ssh_backup_path() -> Path:
    return Path(str(ssh_config_path()) + ".thumbturn-bak")
