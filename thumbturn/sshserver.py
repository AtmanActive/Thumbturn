"""What SSH server a remote runs, as it announces itself.

Every SSH server starts a connection by sending an identification string
(RFC 4253, section 4.2), before any authentication:

    SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5
    SSH-<protocol>-<software> <comments>

Thumbturn reads it on Check key (here, as the desktop user) and whenever the
gate opens or closes (thumbturn-tamper-check, as root, right before it reads
the remote's authorized_keys) and keeps the last one per address:port. It is
what the server says about itself: informative, not proof (a server can
announce anything, and the banner is read before any host key is checked).
"""

from __future__ import annotations

import json
import re
import shutil
import socket
import subprocess
import time
from dataclasses import dataclass

# RFC 4253: at most 255 characters including CR LF; printable US-ASCII.
BANNER_MAX = 253
BANNER_RE = re.compile(r"SSH-(?P<protocol>[0-9][0-9.]{0,8})-(?P<software>[!-~]+)(?: (?P<comments>[ -~]*))?")
# Lines a server may send before its identification string.
MAX_PRE_LINES = 20
PROBE_TIMEOUT = 8.0  # seconds

CHECKED_BY_CHECK_KEY = "check-key"
CHECKED_BY_GATE_OPEN = "gate-open"
CHECKED_BY_GATE_CLOSE = "gate-close"
CHECKED_BY = {
    CHECKED_BY_CHECK_KEY: "on Check key",
    CHECKED_BY_GATE_OPEN: "when the gate opened",
    CHECKED_BY_GATE_CLOSE: "when the gate closed",
}

_ADDRESS_RE = re.compile(r"^[a-z0-9.:_-]{1,253}$")

# (pattern on the software field, product, lineage). The first match wins;
# group "version" is the version when the pattern has one.
_SOFTWARE = (
    (re.compile(r"OpenSSH_for_Windows_(?P<version>\S+)", re.I), "OpenSSH for Windows",
     "Win32-OpenSSH, Microsoft's port of OpenSSH portable"),
    (re.compile(r"OpenSSH_(?P<version>[0-9][^-_]*)[-_]hpn\S*", re.I), "OpenSSH",
     "HPN-SSH, the high-performance fork of OpenSSH portable"),
    (re.compile(r"OpenSSH_(?P<version>[0-9]\S*p[0-9]+\S*)"), "OpenSSH",
     "OpenSSH portable (the OpenBSD project's OpenSSH, ported to other systems)"),
    (re.compile(r"OpenSSH_(?P<version>[0-9]\S*)"), "OpenSSH",
     "OpenSSH (OpenBSD's own release)"),
    (re.compile(r"dropbear(?:_(?P<version>\S+))?", re.I), "Dropbear",
     "Dropbear, a small SSH server for embedded systems"),
    (re.compile(r"libssh2[_-](?P<version>\S+)", re.I), "libssh2", "libssh2 library"),
    (re.compile(r"libssh[_-](?P<version>\S+)", re.I), "libssh", "libssh library"),
    (re.compile(r"paramiko_(?P<version>\S+)", re.I), "Paramiko", "Paramiko (Python)"),
    (re.compile(r"AsyncSSH_(?P<version>\S+)", re.I), "AsyncSSH", "AsyncSSH (Python)"),
    (re.compile(r"Go"), "Go", "Go's golang.org/x/crypto/ssh"),
    (re.compile(r"ROSSSH"), "RouterOS SSH", "MikroTik RouterOS"),
    (re.compile(r"Cisco-(?P<version>\S+)"), "Cisco SSH", "Cisco IOS"),
    (re.compile(r"Sun_SSH_(?P<version>\S+)"), "Sun SSH", "Sun SSH (Solaris, derived from OpenSSH)"),
    (re.compile(r"mod_sftp(?:/(?P<version>\S+))?"), "mod_sftp", "ProFTPD's mod_sftp"),
)
# A distribution or vendor in the comments: "Ubuntu-3ubuntu13.5", "Debian-7".
_VENDOR_RE = re.compile(r"^(?P<vendor>[A-Za-z][A-Za-z]+)[-_](?P<build>\S+)")
# Generic "Name_1.2" / "Name-1.2" software fields.
_GENERIC_RE = re.compile(r"(?P<product>[A-Za-z][A-Za-z_.]*?)[_/-](?P<version>[0-9]\S*)")


def parse_banner(text) -> dict | None:
    """The parts of an identification string, or None when it is not one.
    Keys: banner, protocol, software, comments, product, version, vendor,
    vendor_build, lineage."""
    if not isinstance(text, str):
        return None
    banner = text.rstrip("\r\n")
    if len(banner) > BANNER_MAX:
        return None
    match = BANNER_RE.fullmatch(banner)
    if not match:
        return None
    software = match.group("software")
    comments = (match.group("comments") or "").strip()
    product, version, lineage = software, "", ""
    for pattern, name, line in _SOFTWARE:
        found = pattern.fullmatch(software)
        if found:
            product, lineage = name, line
            version = found.groupdict().get("version") or ""
            break
    else:
        found = _GENERIC_RE.fullmatch(software)
        if found:
            product, version = found.group("product").replace("_", " "), found.group("version")
        elif re.fullmatch(r"[0-9][0-9.]*", software):
            # Only a version number ("SSH-2.0-9.31 FlowSsh: Bitvise ..."):
            # the comments name the product.
            product, version = "", software
    vendor, vendor_build = "", ""
    found = _VENDOR_RE.match(comments)
    if found:
        vendor, vendor_build = found.group("vendor"), found.group("build")
    if vendor and lineage:
        lineage += f"; packaged by {vendor} ({vendor_build})"
    elif vendor:
        lineage = f"packaged by {vendor} ({vendor_build})"
    return {
        "banner": banner, "protocol": match.group("protocol"), "software": software,
        "comments": comments, "product": product, "version": version,
        "vendor": vendor, "vendor_build": vendor_build, "lineage": lineage,
    }


def _summary(banner: str) -> str:
    """"OpenSSH 9.6p1" for the Remotes tab (the rest is in _describe)."""
    p = parse_banner(banner) or {}
    if not p.get("product"):
        return " ".join(x for x in (p.get("software", ""), p.get("comments", "")) if x) or banner
    return " ".join(x for x in (p.get("product", ""), p.get("version", "")) if x) or banner


def _describe(banner: str) -> list[str]:
    """The tooltip lines every identification string gets."""
    p = parse_banner(banner) or {}
    lines = [banner]
    software = " ".join(x for x in (p.get("product", ""), p.get("version", "")) if x)
    if software:
        lines.append(f"Software: {software}")
    if p.get("lineage"):
        lines.append(f"Lineage: {p['lineage']}")
    if p.get("comments"):
        lines.append(f"Description: {p['comments']}")
    lines.append(f"SSH protocol: {p.get('protocol', '?')}")
    return lines


@dataclass
class SshServerInfo:
    """The last identification string read from address:port."""

    address: str      # lower-cased HostName (else Host alias), as the remote's key target
    port: int
    banner: str
    checked_at: int   # Unix time
    checked_by: str   # one of CHECKED_BY

    def parts(self) -> dict:
        return parse_banner(self.banner) or {}

    def summary(self) -> str:
        """Short text for the Remotes table: "OpenSSH 9.6p1" (the lineage
        and the rest are in details())."""
        return _summary(self.banner)

    def details(self) -> str:
        """Several lines for a tooltip."""
        when = time.strftime("%Y-%m-%d %H:%M", time.localtime(self.checked_at))
        lines = _describe(self.banner)
        how = CHECKED_BY.get(self.checked_by)
        lines.append(f"Read from {self.address}:{self.port}" + (f" {how}" if how else "") + f", {when}")
        lines.append("As the server announces itself, before any host key check.")
        return "\n".join(lines)

    def to_dict(self) -> dict:
        p = self.parts()
        return {
            "address": self.address,
            "port": int(self.port),
            "banner": self.banner,
            "checked_at": int(self.checked_at),
            "checked_by": self.checked_by,
            # Derived from the banner (for people reading the file); ignored
            # when read back, where they are worked out again.
            "protocol": p.get("protocol", ""),
            "product": p.get("product", ""),
            "version": p.get("version", ""),
            "lineage": p.get("lineage", ""),
            "description": p.get("comments", ""),
        }

    @classmethod
    def from_dict(cls, data) -> "SshServerInfo | None":
        """Validated copy of a stored reading, or None when it is unusable.
        Never raises: this is information, not configuration."""
        if not isinstance(data, dict):
            return None
        address = data.get("address")
        port = data.get("port")
        checked_at = data.get("checked_at")
        checked_by = data.get("checked_by")
        parts = parse_banner(data.get("banner"))
        if (not isinstance(address, str) or not _ADDRESS_RE.match(address.strip().lower())
                or isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535
                or isinstance(checked_at, bool) or not isinstance(checked_at, int) or checked_at < 0
                or checked_by not in CHECKED_BY or parts is None):
            return None
        return cls(address=address.strip().lower(), port=port, banner=parts["banner"],
                   checked_at=checked_at, checked_by=checked_by)

    def target(self) -> tuple[str, int]:
        return self.address, int(self.port)


def newest(*infos) -> "SshServerInfo | None":
    """The most recent of some readings (None ones ignored)."""
    found = [i for i in infos if i is not None]
    return max(found, key=lambda i: i.checked_at) if found else None


def probe(address: str, port: int, timeout: float = PROBE_TIMEOUT,
          client_id: str = "SSH-2.0-Thumbturn") -> tuple[str | None, str]:
    """Connect to address:port and read the server's identification string.
    Returns (banner, "") or (None, error). Sends Thumbturn's own
    identification string and closes before any key exchange, so the
    server logs an ordinary closed connection."""
    try:
        with socket.create_connection((address, int(port)), timeout=timeout) as sock:
            sock.settimeout(timeout)
            try:
                sock.sendall(client_id.encode("ascii") + b"\r\n")
            except OSError:
                pass  # some servers talk first and close early; read anyway
            data = b""
            deadline = time.monotonic() + timeout
            while True:
                lines = data.split(b"\n")
                for raw in lines[:-1]:
                    line = raw.rstrip(b"\r").decode("ascii", errors="replace")
                    if line.startswith("SSH-"):
                        if parse_banner(line) is None:
                            return None, "the server's identification string is malformed"
                        return line, ""
                if len(lines) - 1 > MAX_PRE_LINES or len(data) > 8192:
                    return None, "no SSH identification string from the server"
                if time.monotonic() > deadline:
                    return None, f"no SSH identification string within {timeout:g} s"
                chunk = sock.recv(1024)
                if not chunk:
                    return None, "the server closed the connection without identifying itself"
                data += chunk
    except socket.timeout:
        return None, f"no answer within {timeout:g} s"
    except OSError as exc:
        return None, exc.strerror or str(exc)


GATE_FILE_MAX_BYTES = 256 * 1024


def read_gate_readings(path: str) -> list[SshServerInfo]:
    """The readings thumbturn-tamper-check left in ``path`` (when the gate
    opened or closed). Unusable entries are skipped; never raises."""
    try:
        with open(path, "rb") as fh:
            raw = fh.read(GATE_FILE_MAX_BYTES + 1)
    except OSError:
        return []
    if len(raw) > GATE_FILE_MAX_BYTES:
        return []
    try:
        data = json.loads(raw.decode("utf-8", errors="replace"))
    except ValueError:
        return []
    servers = data.get("servers") if isinstance(data, dict) else None
    if not isinstance(servers, list):
        return []
    found = []
    for item in servers:
        info = SshServerInfo.from_dict(item)
        if info is not None and info.checked_by in (CHECKED_BY_GATE_OPEN, CHECKED_BY_GATE_CLOSE):
            found.append(info)
    return found


# --------------------------------------------------------------------------
# This machine: the SSH client connections originate from
# --------------------------------------------------------------------------

# "OpenSSH_10.0p2 Debian-7+deb13u4, OpenSSL 3.5.10 1 Dec 2026": the
# software (as in its identification string), then the crypto library.
_CLIENT_SOFTWARE_RE = re.compile(r"[A-Za-z][A-Za-z0-9.-]*(?:_[A-Za-z]+)*_[0-9][!-~]*")


@dataclass
class LocalSshClient:
    """The ssh client on this machine (the one AI agents run), read once
    at app start with ``ssh -V``."""

    path: str
    banner: str       # the identification string it sends: "SSH-2.0-" + its version
    crypto: str       # the crypto library it was built with, when it says
    checked_at: int

    def summary(self) -> str:
        return _summary(self.banner)

    def details(self) -> str:
        when = time.strftime("%Y-%m-%d %H:%M", time.localtime(self.checked_at))
        lines = _describe(self.banner)
        if self.crypto:
            lines.insert(len(lines) - 1, f"Crypto library: {self.crypto}")
        lines.append(f"Read from '{self.path} -V' on this machine when Thumbturn started, {when}")
        lines.append("This machine's SSH client: the one ssh connections to the remotes start from.")
        return "\n".join(lines)


def parse_version_line(text: str) -> tuple[str, str] | None:
    """(identification string, crypto library) from ``ssh -V`` output, or
    None when it is not an ssh version line."""
    text = (text or "").strip()
    if not text:
        return None
    software, _sep, crypto = text.splitlines()[0].strip().partition(", ")
    if not _CLIENT_SOFTWARE_RE.fullmatch(software.split(" ", 1)[0]):
        return None
    banner = "SSH-2.0-" + software
    if parse_banner(banner) is None:
        return None
    return banner, crypto.strip()


def local_client(which=shutil.which, runner=subprocess.run) -> tuple[LocalSshClient | None, str]:
    """Read this machine's ssh client version. (client, "") or (None, error)."""
    path = which("ssh")
    if not path:
        return None, "no ssh client found"
    try:
        proc = runner([path, "-V"], capture_output=True, text=True, errors="replace", timeout=5,
                      env={"PATH": "/usr/bin:/bin", "LANG": "C"})
    except (OSError, subprocess.TimeoutExpired) as exc:
        return None, f"cannot run {path} -V: {exc}"
    # OpenSSH prints its version to stderr; be lenient about which.
    found = parse_version_line(proc.stderr) or parse_version_line(proc.stdout)
    if found is None:
        return None, f"{path} -V gave no version"
    return LocalSshClient(path=path, banner=found[0], crypto=found[1], checked_at=int(time.time())), ""
