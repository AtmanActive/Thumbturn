"""Persistent configuration: ~/.config/Thumbturn/thumbturn.config.json.

Pretty-printed JSON, created on first save. Missing keys fall back to
defaults; type mismatches raise :class:`ConfigError` so callers can
surface a real message instead of silently running with garbage.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from . import paths
from .sshserver import SshServerInfo

CONFIG_VERSION = 1

HOST_RE = re.compile(r"^[A-Za-z0-9.*?\-]+$")
HOSTNAME_RE = re.compile(r"^[A-Za-z0-9.*?:\-]+$")
USER_RE = re.compile(r"^[a-z_][a-z0-9._-]*$")
REMARK_MAX = 200

GATE_OFF = "off"
GATE_PERMANENT = "permanent"
GATE_TIMED = "timed"
GATE_MODES = (GATE_OFF, GATE_PERMANENT, GATE_TIMED)

WINDOW_TRAY = "tray"       # start hidden, tray only
WINDOW_MINIMIZED = "minimized"
WINDOW_SHOWN = "shown"
WINDOW_STATES = (WINDOW_TRAY, WINDOW_MINIMIZED, WINDOW_SHOWN)

TAB_REMOTES = "remotes"
TAB_GATE = "gate"
DEFAULT_TABS = (TAB_REMOTES, TAB_GATE)

SCHEME_SYSTEM = "system"
SCHEME_LIGHT = "light"
SCHEME_DARK = "dark"
COLOR_SCHEMES = (SCHEME_SYSTEM, SCHEME_LIGHT, SCHEME_DARK)

ZOOM_LEVELS = (0.25, 0.5, 1.0, 2.0, 4.0)


class ConfigError(Exception):
    """Raised when the config file exists but cannot be understood."""


def sanitize_remark(text) -> str:
    """Make a remark safe for a single comment line: no CR/LF/control
    characters, collapsed whitespace, trimmed, capped at REMARK_MAX chars."""
    if not text:
        return ""
    text = str(text).replace("\r\n", " ").replace("\r", " ").replace("\n", " ")
    text = re.sub(r"[\x00-\x1f\x7f]", " ", text)
    text = re.sub(r"\s+", " ", text).strip()
    return text[:REMARK_MAX]


# Whether this machine's public key is in the remote's authorized_keys, as
# last reported by Send/Check/Remove key. Remotes can change on their own;
# this is only the last definitive answer Thumbturn got.
KEY_UNKNOWN = "unknown"
KEY_PRESENT = "present"
KEY_ABSENT = "absent"
KEY_STATUSES = (KEY_UNKNOWN, KEY_PRESENT, KEY_ABSENT)
# OpenSSH-style SHA256 fingerprint ("SHA256:" + unpadded base64 of 32 bytes)
# of the public key a key status was determined with.
KEY_FINGERPRINT_RE = re.compile(r"SHA256:[A-Za-z0-9+/]{43}")


# Per-remote IP limit for the key (Send key writes from="...",restrict,pty):
# blank, or a comma-separated list of IP addresses and CIDR networks.
SOURCE_IP_MAX_ITEMS = 16
# key_source_ip when the key is on the remote with other options than
# Thumbturn expected (found by Check key): Send key is due.
KEY_SOURCE_OTHER = "?"


def normalize_source_ip(text: str | None) -> tuple[str, str]:
    """(normalized value, "") or (original text, error). Blank is valid (no
    limit). Each item is an IPv4/IPv6 address or a CIDR network without
    host bits set (sshd rejects a from= entry like 192.0.2.5/24)."""
    raw = (text or "").strip()
    if not raw:
        return "", ""
    items = [part.strip() for part in raw.split(",")]
    if len(items) > SOURCE_IP_MAX_ITEMS:
        return raw, f"at most {SOURCE_IP_MAX_ITEMS} addresses"
    out: list[str] = []
    for item in items:
        if not item:
            return raw, "empty item in the list"
        try:
            if "/" in item:
                value = str(ipaddress.ip_network(item, strict=True))
            else:
                value = str(ipaddress.ip_address(item))
        except ValueError as exc:
            if "/" in item and "host bits set" in str(exc):
                return raw, f"{item}: host bits set (use the network address, e.g. {ipaddress.ip_network(item, strict=False)})"
            return raw, f"{item}: not an IP address or CIDR network"
        if "%" in value:
            return raw, f"{item}: zone IDs are not allowed"
        out.append(value)
    return ",".join(out), ""


@dataclass
class HostEntry:
    host: str
    user: str
    port: int = 22
    enabled: bool = True
    hostname: str = ""
    remark: str = ""
    key_status: str = KEY_UNKNOWN
    key_fingerprint: str = ""
    # The SSH server's identification string, last read from this remote's
    # address:port (Check key, gate open, gate close). Read-only in the UI.
    ssh_server: SshServerInfo | None = None
    # IP limit for the key on this remote (blank: none). Send key writes
    # it as from="...",restrict,pty in front of the key.
    use_my_source_ip: str = ""
    # The IP limit the key on the remote is known to carry, with key_status
    # "present": "" none, an address list, or KEY_SOURCE_OTHER. Send key
    # flashes while it differs from use_my_source_ip.
    key_source_ip: str = ""

    def __post_init__(self) -> None:
        self.hostname = (self.hostname or "").strip()
        self.remark = sanitize_remark(self.remark)
        if self.key_status not in KEY_STATUSES:
            self.key_status = KEY_UNKNOWN
        self.key_fingerprint = (self.key_fingerprint or "").strip()
        if not KEY_FINGERPRINT_RE.fullmatch(self.key_fingerprint):
            self.key_fingerprint = ""
        # A status means nothing without the key it was determined with.
        if self.key_status == KEY_UNKNOWN or not self.key_fingerprint:
            self.key_status = KEY_UNKNOWN
            self.key_fingerprint = ""
        value, error = normalize_source_ip(self.use_my_source_ip)
        self.use_my_source_ip = value if not error else (self.use_my_source_ip or "").strip()
        self.key_source_ip = self._clean_key_source(self.key_source_ip)
        if self.key_status != KEY_PRESENT:
            self.key_source_ip = ""
        # A reading belongs to the server it was read from: dropped when the
        # remote now points somewhere else.
        if self.ssh_server is not None and self.ssh_server.target() != self.ssh_target():
            self.ssh_server = None

    @staticmethod
    def _clean_key_source(value) -> str:
        value = (value or "").strip() if isinstance(value, str) else ""
        if value in ("", KEY_SOURCE_OTHER):
            return value
        normalized, error = normalize_source_ip(value)
        return KEY_SOURCE_OTHER if error else normalized

    def key_status_for(self, fingerprint: str | None) -> str:
        """The key status as it applies to the key with ``fingerprint``
        (the current public key): unknown if it was determined with
        another key, or if the current key can't be read."""
        if fingerprint and self.key_fingerprint == fingerprint:
            return self.key_status
        return KEY_UNKNOWN

    def key_target(self) -> tuple[str, int, str]:
        """(user, port, address) the key status belongs to; address is the
        HostName when set, else the Host alias, lower-cased."""
        address = (self.hostname or "").strip() or (self.host or "").strip()
        return (self.user or "").strip(), int(self.port), address.lower()

    def ssh_target(self) -> tuple[str, int]:
        """(address, port) of the SSH server: the same address as key_target."""
        _user, port, address = self.key_target()
        return address, port

    def validate(self) -> list[str]:
        errors: list[str] = []
        host = (self.host or "").strip()
        user = (self.user or "").strip()
        hostname = (self.hostname or "").strip()
        if not host:
            errors.append("host must not be empty")
        elif not HOST_RE.match(host):
            errors.append(
                f"host {host!r}: only letters, digits, '.', '*', '?' and '-' "
                "are allowed (ssh patterns)"
            )
        if hostname and not HOSTNAME_RE.match(hostname):
            errors.append(
                f"host {host!r}: HostName {hostname!r}: only letters, digits, '.', "
                "':', '*', '?' and '-' are allowed"
            )
        if not user:
            errors.append(f"host {host!r}: user must not be empty")
        elif not USER_RE.match(user):
            errors.append(
                f"host {host!r}: user {user!r} must match [a-z_][a-z0-9._-]*"
            )
        try:
            port = int(self.port)
        except (TypeError, ValueError):
            errors.append(f"host {host!r}: port must be an integer")
        else:
            if port < 1 or port > 65535:
                errors.append(f"host {host!r}: port {port} is outside 1..65535")
        _value, ip_error = normalize_source_ip(self.use_my_source_ip)
        if ip_error:
            errors.append(f"host {host!r}: IP limit: {ip_error}")
        return errors

    def to_dict(self) -> dict:
        return {
            "host": self.host.strip(),
            "user": self.user.strip(),
            "port": int(self.port),
            "enabled": bool(self.enabled),
            "hostname": self.hostname.strip(),
            "remark": sanitize_remark(self.remark),
            "key_status": self.key_status,
            "key_fingerprint": self.key_fingerprint,
            "ssh_server": self.ssh_server.to_dict() if self.ssh_server else None,
            "use_my_source_ip": self.use_my_source_ip,
            "key_source_ip": self.key_source_ip,
        }

    @classmethod
    def from_dict(cls, data: dict, index: int = 0) -> "HostEntry":
        if not isinstance(data, dict):
            raise ConfigError(f"hosts[{index}] must be an object")
        try:
            entry = cls(
                host=str(data.get("host", "")),
                user=str(data.get("user", "")),
                port=int(data.get("port", 22)),
                enabled=bool(data.get("enabled", True)),
                hostname=str(data.get("hostname", "")),
                remark=str(data.get("remark", "")),
                key_status=str(data.get("key_status", KEY_UNKNOWN)),
                key_fingerprint=str(data.get("key_fingerprint", "") or ""),
                ssh_server=SshServerInfo.from_dict(data.get("ssh_server")),
                use_my_source_ip=str(data.get("use_my_source_ip", "") or ""),
                key_source_ip=str(data.get("key_source_ip", "") or ""),
            )
        except (TypeError, ValueError) as exc:
            raise ConfigError(f"hosts[{index}]: {exc}") from exc
        errors = entry.validate()
        if errors:
            raise ConfigError("; ".join(errors))
        return entry


@dataclass
class GateState:
    mode: str = GATE_OFF  # "off" | "permanent" | "timed"
    armed_at: float | None = None
    expires_at: float | None = None
    minutes: int | None = None

    def to_dict(self) -> dict:
        return {
            "mode": self.mode,
            "armed_at": self.armed_at,
            "expires_at": self.expires_at,
            "minutes": self.minutes,
        }

    @classmethod
    def from_dict(cls, data) -> "GateState":
        if not isinstance(data, dict):
            return cls()
        mode = str(data.get("mode", GATE_OFF))
        if mode not in GATE_MODES:
            mode = GATE_OFF

        def _num(value):
            if value is None:
                return None
            try:
                return float(value)
            except (TypeError, ValueError):
                return None

        minutes = data.get("minutes")
        try:
            minutes = int(minutes) if minutes is not None else None
        except (TypeError, ValueError):
            minutes = None

        return cls(
            mode=mode,
            armed_at=_num(data.get("armed_at")),
            expires_at=_num(data.get("expires_at")),
            minutes=minutes,
        )


def _pick(value, allowed, default):
    return value if isinstance(value, str) and value in allowed else default


SOUND_VOLUME_DEFAULT = 70


def _pick_volume(value) -> int:
    """A sound volume in percent (0-100); the default when unusable."""
    if isinstance(value, bool):
        return SOUND_VOLUME_DEFAULT
    try:
        volume = int(round(float(value)))
    except (TypeError, ValueError, OverflowError):
        return SOUND_VOLUME_DEFAULT
    return min(100, max(0, volume))


def _pick_zoom(value) -> float:
    try:
        zoom = float(value)
    except (TypeError, ValueError):
        return 1.0
    for level in ZOOM_LEVELS:
        if abs(level - zoom) < 1e-9:
            return level
    return 1.0


@dataclass
class OptionsState:
    """User preferences for the Options tab. Stored in the "options" object."""

    autostart: bool = False
    # Shown by default: a new user starts on Setup and needs the window.
    window_state: str = WINDOW_SHOWN
    default_tab: str = TAB_REMOTES
    color_scheme: str = SCHEME_SYSTEM
    zoom: float = 1.0
    # Sounds when the gate is armed / disarmed.
    sound_enabled: bool = True
    sound_volume: int = SOUND_VOLUME_DEFAULT  # percent, 0-100

    def to_dict(self) -> dict:
        return {
            "autostart": bool(self.autostart),
            "window_state": self.window_state,
            "default_tab": self.default_tab,
            "color_scheme": self.color_scheme,
            "zoom": self.zoom,
            "sound_enabled": bool(self.sound_enabled),
            "sound_volume": int(self.sound_volume),
        }

    @classmethod
    def from_dict(cls, data) -> "OptionsState":
        if not isinstance(data, dict):
            return cls()
        return cls(
            autostart=bool(data.get("autostart", False)),
            window_state=_pick(data.get("window_state"), WINDOW_STATES, WINDOW_SHOWN),
            default_tab=_pick(data.get("default_tab"), DEFAULT_TABS, TAB_REMOTES),
            color_scheme=_pick(data.get("color_scheme"), COLOR_SCHEMES, SCHEME_SYSTEM),
            zoom=_pick_zoom(data.get("zoom", 1.0)),
            sound_enabled=bool(data.get("sound_enabled", True)),
            sound_volume=_pick_volume(data.get("sound_volume", SOUND_VOLUME_DEFAULT)),
        )


@dataclass
class ThumbturnConfig:
    version: int = CONFIG_VERSION
    linux_account_for_ssh_key: str = paths.DEFAULT_KEY_USER
    hosts: list[HostEntry] = field(default_factory=list)
    gate: GateState = field(default_factory=GateState)
    options: OptionsState = field(default_factory=OptionsState)
    # "finished" time stamp of the last tamper report the app has shown.
    tamper_report_seen: int = 0

    def to_dict(self) -> dict:
        return {
            "version": self.version,
            "linux_account_for_ssh_key": self.linux_account_for_ssh_key,
            "hosts": [h.to_dict() for h in self.hosts],
            "gate": self.gate.to_dict(),
            "options": self.options.to_dict(),
            "tamper_report_seen": self.tamper_report_seen,
        }

    @classmethod
    def from_dict(cls, data) -> "ThumbturnConfig":
        if not isinstance(data, dict):
            raise ConfigError("top level must be an object")
        key_user = data.get("linux_account_for_ssh_key", paths.DEFAULT_KEY_USER)
        if not isinstance(key_user, str) or not key_user.strip():
            raise ConfigError("linux_account_for_ssh_key must be a non-empty string")
        hosts_raw = data.get("hosts", [])
        if not isinstance(hosts_raw, list):
            raise ConfigError("hosts must be a list")
        hosts = [HostEntry.from_dict(h, i) for i, h in enumerate(hosts_raw)]
        gate = GateState.from_dict(data.get("gate", {}))
        options = OptionsState.from_dict(data.get("options", {}))
        try:
            version = int(data.get("version", CONFIG_VERSION))
        except (TypeError, ValueError):
            version = CONFIG_VERSION
        seen = data.get("tamper_report_seen", 0)
        if not isinstance(seen, int) or isinstance(seen, bool) or seen < 0:
            seen = 0
        return cls(
            version=version,
            linux_account_for_ssh_key=key_user.strip(),
            hosts=hosts,
            gate=gate,
            options=options,
            tamper_report_seen=seen,
        )


def load_config(path: os.PathLike | str | None = None) -> ThumbturnConfig:
    cfg_path = Path(path) if path else paths.config_path()
    if not cfg_path.exists():
        return ThumbturnConfig()
    try:
        raw = cfg_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigError(f"cannot read {cfg_path}: {exc}") from exc
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ConfigError(f"{cfg_path}: invalid JSON: {exc}") from exc
    return ThumbturnConfig.from_dict(data)


def save_config(cfg: ThumbturnConfig, path: os.PathLike | str | None = None) -> Path:
    cfg_path = Path(path) if path else paths.config_path()
    cfg_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = cfg_path.with_suffix(cfg_path.suffix + ".tmp")
    payload = json.dumps(cfg.to_dict(), indent=2, ensure_ascii=False) + "\n"
    tmp.write_text(payload, encoding="utf-8")
    os.replace(tmp, cfg_path)
    return cfg_path
