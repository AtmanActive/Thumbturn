"""QObject bridge between QML and the Python implementation.

All blocking work either happens inline (fast: config reads, validation,
ssh -G) or on a QProcess (pkexec, which may put up a polkit prompt).
QML never touches the filesystem, systemd or pkexec directly.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import re
import shlex
import shutil
import threading
import time
import urllib.parse
import uuid
from pathlib import Path

from PySide6.QtCore import QObject, Property, QProcess, Qt, QTimer, QUrl, Signal, Slot
from PySide6.QtGui import QColor

from . import appearance, audit, desktop, gate, paths, remotes_file, setup_check, sound, sshconfig, sshserver
from .sshserver import SshServerInfo
from .config import (
    KEY_SOURCE_OTHER,
    normalize_source_ip,
    GateState,
    HostEntry,
    ThumbturnConfig,
    HOSTNAME_RE,
    USER_RE,
    load_config,
    save_config,
    ConfigError,
    GATE_OFF,
    GATE_PERMANENT,
    GATE_TIMED,
    KEY_ABSENT,
    KEY_PRESENT,
    KEY_STATUSES,
    KEY_UNKNOWN,
    _pick_volume as config_pick_volume,
)

KEY_RESULT_POLL_MS = 1000
KEY_RESULT_MAX_AGE_S = 6 * 3600  # stop waiting for a terminal after this long

_SETUP_ACTIONS = {
    "account": "create-account",
    "packages": "install-packages",
    "scripts": "install-scripts",
    "systemd": "install-systemd",
    "private_key": "create-key",
    "public_key": "create-key",
}

GATE_POLL_MS = 5000

# Root-owned helper installed by bootstrap.sh; what polkit authorizes.
THUMBTURN_ADMIN = "/usr/local/sbin/thumbturn-admin"

_PAGE_ICONS = {
    "setup": paths.ICON_PAGE_SETUP,
    "remotes": paths.ICON_PAGE_REMOTES,
    "gate": paths.ICON_PAGE_GATE,
    "options": paths.ICON_PAGE_OPTIONS,
    "gate-locked": paths.ICON_GATE_LOCKED,
    "gate-armed": paths.ICON_GATE_ARMED,
    "refresh": paths.ICON_REFRESH,
    "key-link": paths.ICON_KEY_LINK,
}


def tinted_svg(name: str, color: "QColor") -> str:
    """Read a page-header SVG and return it as a data: URI with `currentColor`
    replaced by *color*. Unknown *name* -> empty string."""
    path = _PAGE_ICONS.get(name)
    if path is None:
        return ""
    try:
        svg = path.read_text(encoding="utf-8")
    except OSError:
        return ""
    rgb = color.name(QColor.NameFormat.HexRgb)
    return "data:image/svg+xml;utf8," + urllib.parse.quote(
        svg.replace("currentColor", rgb)
    )


def setup_argv(action: str, keyuser: str, desktop_user: str) -> list[str]:
    """pkexec argv for a privileged setup action (unit-testable, no side effects)."""
    return [
        "pkexec",
        THUMBTURN_ADMIN,
        action,
        "--keyuser",
        keyuser,
        "--desktop-user",
        desktop_user,
    ]


_TERMINAL_EMULATORS = ("konsole", "x-terminal-emulator", "gnome-terminal",
                       "xfce4-terminal", "xterm")


def build_terminal_argv(emulator: str, script_path: str) -> list[str]:
    """argv that opens `emulator` running the bash script at `script_path`
    (login shell, so PATH etc. are the user's usual ones).

    The command is never passed in the terminal's own arguments: emulators
    rewrite those (Konsole expands $VARS in -e arguments, which turned the
    remote "$HOME" into the local home path). A file path is passed as is.
    """
    if emulator in ("konsole", "x-terminal-emulator", "xterm"):
        return [emulator, "-e", "bash", "-l", script_path]
    if emulator == "gnome-terminal":
        return [emulator, "--", "bash", "-l", script_path]
    if emulator == "xfce4-terminal":
        return [emulator, "--command", f"bash -l {shlex.quote(script_path)}"]
    raise ValueError(f"unsupported terminal emulator: {emulator}")


def write_terminal_script(command: str) -> Path | None:
    """Write `command` to a private bash script for a terminal to run; the
    script deletes itself when it starts. None if it can't be written."""
    try:
        directory = paths.terminal_scripts_dir()
        directory.mkdir(parents=True, exist_ok=True)
        os.chmod(directory, 0o700)
        path = directory / f"{uuid.uuid4().hex}.sh"
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write('rm -f -- "$0"\n' + command + "\n")
        return path
    except OSError:
        return None


def find_terminal_emulator(which=shutil.which) -> str | None:
    for emulator in _TERMINAL_EMULATORS:
        if which(emulator):
            return emulator
    return None


# ---------------------------------------------------------------------------
# Public key removal (the local helper for "Remove key")
# ---------------------------------------------------------------------------

_KEY_BASENAME = "thumbturn_ed25519"
_BLOB_RE = re.compile(r"[A-Za-z0-9+/=]+")


_KEYTYPE_RE = re.compile(r"[A-Za-z0-9@._-]+")


def read_public_key_fields(path: str) -> tuple[str, str] | None:
    """Return (key type, base64 blob) from the first non-empty line of the
    public key file, or None if it cannot be read.

    Both fields are validated (key-type characters / base64 alphabet), so the
    result is safe to embed in a double-quoted remote awk argument.
    """
    try:
        with open(path, "r", encoding="utf-8") as fh:
            text = fh.read()
    except OSError:
        return None
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        fields = line.split()
        if (len(fields) >= 2 and _KEYTYPE_RE.fullmatch(fields[0])
                and _BLOB_RE.fullmatch(fields[1])):
            return fields[0], fields[1]
    return None


def key_fingerprint(key_blob: str) -> str | None:
    """OpenSSH SHA256 fingerprint of a base64 key blob, the same string
    ``ssh-keygen -lf`` prints ("SHA256:..."); None if the blob is invalid."""
    try:
        raw = base64.b64decode(key_blob, validate=True)
    except (binascii.Error, ValueError):
        return None
    if not raw:
        return None
    digest = base64.b64encode(hashlib.sha256(raw).digest()).decode("ascii")
    return "SHA256:" + digest.rstrip("=")


def public_key_fingerprint(path: str) -> str | None:
    """Fingerprint of the public key file at ``path``, or None if unreadable."""
    fields = read_public_key_fields(path)
    return key_fingerprint(fields[1]) if fields else None


def read_public_key_comment(path: str) -> str:
    """Comment (third field) of the public key file's first line, or ""."""
    try:
        with open(path, "r", encoding="utf-8") as fh:
            for line in fh:
                fields = line.split()
                if fields:
                    return fields[2] if len(fields) >= 3 else ""
    except OSError:
        pass
    return ""


def read_public_key_blob(path: str) -> str | None:
    """Return the base64 blob (second whitespace-separated field) of the first
    non-empty line of the public key file, or None if it cannot be read.

    The blob is validated against the base64 alphabet — a line that doesn't
    yield a plausible blob is treated as unreadable.
    """
    fields = read_public_key_fields(path)
    return fields[1] if fields else None


def key_match_token(path: str) -> tuple[str, bool]:
    """Return (token, used_basename_fallback) for removing this machine's key.

    ``token`` is the base64 blob from the public key file (second whitespace
   -separated field) when it can be read; otherwise the literal basename
    'thumbturn_ed25519', matching any authorized_keys line carrying that comment.
    """
    blob = read_public_key_blob(path)
    if blob:
        return blob, False
    return _KEY_BASENAME, True


def build_remove_key_command(address: str, user: str, port: int, key_blob: str) -> str:
    """Local shell command that SSHes to ``address`` and removes this machine's
    thumbturn public key line from the remote ``authorized_keys``.

    The remote side is a POSIX sh one-liner passed as ONE shlex-quoted argument.
    The port flag is included only for non-default ports (22 is implicit).
    """
    remote = (
        'ak="$HOME/.ssh/authorized_keys"; '
        'if [ -f "$ak" ]; then '
        'cp -p "$ak" "$ak.thumbturn-bak" && '
        f'awk -v k="{key_blob}" '
        "'index($0,k)==0' \"$ak\" > \"$ak.tmp.$$\" && "
        'chmod 600 "$ak.tmp.$$" && mv "$ak.tmp.$$" "$ak" && '
        "echo 'Thumbturn: key removed (backup at ~/.ssh/authorized_keys.thumbturn-bak)'"
        '; else '
        "echo 'Thumbturn: no authorized_keys on remote'"
        '; fi'
    )
    return f"{_ssh_prefix(address, user, port)} {shlex.quote(remote)}"


CHECK_RC_ABSENT = 10
CHECK_RC_NO_FILE = 11
CHECK_RC_ERROR = 12  # the remote check itself failed: says nothing
CHECK_RC_OTHER_OPTIONS = 13  # present, but not (only) with the wanted options


def key_options(source_ip: str) -> str:
    """The authorized_keys options Send key writes in front of the key: with
    an IP limit, only connections from there are accepted, and forwarding,
    agent, X11 and ~/.ssh/rc are off (restrict) while a terminal stays
    possible (pty). Without one, none. ``source_ip`` must be normalized
    (config.normalize_source_ip): it goes into a remote command."""
    if not source_ip:
        return ""
    if not re.fullmatch(r"[0-9A-Fa-f:.,/]+", source_ip):
        raise ValueError(f"not a normalized IP list: {source_ip!r}")
    return f'from="{source_ip}",restrict,pty'


def key_status_from_exit(action: str, rc: int) -> str | None:
    """Map a key flow's exit code to a definitive key status, or None when
    the outcome doesn't tell (ssh failure, wrong password, cancelled...)."""
    if action == "send":
        return KEY_PRESENT if rc == 0 else None
    if action == "check":
        if rc in (0, CHECK_RC_OTHER_OPTIONS):
            return KEY_PRESENT
        if rc in (CHECK_RC_ABSENT, CHECK_RC_NO_FILE):
            return KEY_ABSENT
        return None
    if action == "remove":
        return KEY_ABSENT if rc == 0 else None
    return None


def key_source_from_exit(action: str, rc: int, source_ip: str) -> str | None:
    """The IP limit the key on the remote carries after a key flow run with
    ``source_ip`` wanted: that value, "" (no key, so none), KEY_SOURCE_OTHER
    (there, with other options), or None when the outcome doesn't tell."""
    if action == "send":
        return source_ip if rc == 0 else None
    if action == "check":
        if rc == 0:
            return source_ip
        if rc == CHECK_RC_OTHER_OPTIONS:
            return KEY_SOURCE_OTHER
        if rc in (CHECK_RC_ABSENT, CHECK_RC_NO_FILE):
            return ""
        return None
    if action == "remove":
        return "" if rc == 0 else None
    return None


def wrap_with_result_file(command: str, result_path: str) -> str:
    """Append to ``command`` a step that atomically writes its exit code to
    ``result_path`` (for the app to pick up while the terminal stays open)."""
    tmp = shlex.quote(result_path + ".tmp")
    final = shlex.quote(result_path)
    return (
        f"{command}; tt_rc=$?; "
        f"printf '%s\\n' \"$tt_rc\" > {tmp} && mv -f {tmp} {final}"
    )


def wrap_with_audit(command: str, component: str, what: str, log_path: str,
                    log_sock: str | None = None) -> str:
    """Log the start and the exit status of a terminal command to the audit
    log: through the log service's socket (the desktop user cannot write
    the file itself), or straight to the file where it is writable. Skipped
    silently when neither works. The command's exit status is preserved."""
    log_file = shlex.quote(log_path)
    sock = shlex.quote("UNIX-CONNECT:" + (log_sock or audit.log_sock()))
    tag = shlex.quote(component)
    helper = (
        "tt_audit() { { if [ -w " + log_file + " ]; then "
        "printf '%s: [%s] %s\\n' \"$(date '+%Y-%m-%d %H:%M:%S')\" " + tag + " \"$1\" >> " + log_file + "; "
        "else printf '%s\\t%s\\n' " + tag + " \"$1\" | socat -u - " + sock + "; fi; } "
        ">/dev/null 2>&1; return 0; }"
    )
    return (
        f"{helper}; tt_audit {shlex.quote('started: ' + what)}; "
        f"{command}; tt_ac=$?; tt_audit \"finished (exit $tt_ac)\"; (exit $tt_ac)"
    )


ENV_FILE_MAX_BYTES = 64 * 1024


def read_env_file(path: str) -> dict:
    """Read a (small) text file for display: {path, exists, text, error,
    truncated}. Never raises."""
    result = {"path": str(path), "exists": False, "text": "", "error": "", "truncated": False}
    try:
        with open(path, "rb") as fh:
            data = fh.read(ENV_FILE_MAX_BYTES + 1)
    except FileNotFoundError:
        return result
    except OSError as exc:
        result.update(exists=True, error=exc.strerror or str(exc))
        return result
    result["exists"] = True
    if len(data) > ENV_FILE_MAX_BYTES:
        data = data[:ENV_FILE_MAX_BYTES]
        result["truncated"] = True
    result["text"] = data.decode("utf-8", errors="replace")
    return result


def _ssh_prefix(address: str, user: str, port: int) -> str:
    """Quoted ``ssh [-p PORT] user@address`` (port flag only when not 22)."""
    parts = ["ssh"]
    port = int(port)
    if port != 22:
        parts += ["-p", str(port)]
    parts += [f"{user}@{address}"]
    return " ".join(shlex.quote(p) for p in parts)


# awk condition: the line (fields of $0) holds the key, i.e. the key type
# immediately followed by the blob as whole fields (so an options prefix
# like ``from=...`` or ``restrict`` still counts, while a different key or
# a mere comment mention doesn't). Sets i to the key type's field.
_AWK_HOLDS_KEY = "(($i \"\") == t && ($(i+1) \"\") == k)"


def _remote_count_key(key_type: str, key_blob: str, options: str = "") -> str:
    """Remote sh snippet: n = number of lines of "$ak" holding the key, ok =
    how many of them carry exactly ``options`` in front of it (none: no
    options). Exits CHECK_RC_ERROR if awk fails, so a broken check is never
    read as "absent"."""
    return (
        f"r=$(awk -v t=\"{key_type}\" -v k=\"{key_blob}\" -v e='{options}' "
        "'{ sub(/\\r$/, \"\"); for (i = 1; i < NF; i++) if " + _AWK_HOLDS_KEY + " { c++; "
        "o = \"\"; for (j = 1; j < i; j++) o = o (j > 1 ? \" \" : \"\") $j; "
        "if (o == e) m++; break } } "
        f"END {{ print c + 0, m + 0 }}' \"$ak\") || exit {CHECK_RC_ERROR}; "
        'set -- $r; n=$1; ok=$2; '
    )


def build_test_ssh_command(alias: str, user: str) -> str:
    """Interactive ``ssh user@alias`` for the Test button.

    By alias on purpose, with no -p: the alias's Host block in ~/.ssh/config
    (IdentityAgent = the gate, IdentityFile, port) decides how ssh connects,
    exactly as for an AI agent. The exit status is shown and kept.
    """
    return (f"ssh {shlex.quote(f'{user}@{alias}')}; tt_rc=$?; echo; "
            'echo "Thumbturn: ssh exited with status $tt_rc"; (exit $tt_rc)')


def _options_text(source_ip: str) -> str:
    """For the remote's messages (inside double quotes: no quotes here)."""
    return (f"the IP limit {source_ip} (from=...,restrict,pty)" if source_ip
            else "no options (no IP limit)")


def build_check_key_command(address: str, user: str, port: int,
                            key_type: str, key_blob: str, source_ip: str = "") -> str:
    """Local shell command that SSHes to ``address`` and reports whether this
    machine's exact thumbturn public key (key type + base64 blob) is listed in
    the remote ``authorized_keys``. Read-only: nothing on the remote changes.

    The remote exit status is 0 when present, CHECK_RC_ABSENT when absent and
    CHECK_RC_NO_FILE when there is no authorized_keys file (distinctive
    codes, so ssh/shell failures aren't mistaken for "absent"), and
    CHECK_RC_OTHER_OPTIONS when the key is there but not (only) with the
    options Send key would write for ``source_ip``.
    """
    options = key_options(source_ip)
    wanted = _options_text(source_ip)
    remote = (
        'ak="$HOME/.ssh/authorized_keys"; '
        'if [ ! -f "$ak" ]; then '
        'echo "Thumbturn: key NOT present (there is no $ak on the remote)"; '
        f'exit {CHECK_RC_NO_FILE}; fi; '
        + _remote_count_key(key_type, key_blob, options) +
        'if [ "$n" -eq 0 ]; then '
        'echo "Thumbturn: key NOT present in $ak"; '
        f"exit {CHECK_RC_ABSENT}; fi; "
        'if [ "$ok" -eq "$n" ]; then '
        f"echo \"Thumbturn: key IS present in $ak ($n matching line(s)), with {wanted}\"; "
        'exit 0; fi; '
        f"echo \"Thumbturn: key IS present in $ak ($n line(s)), but not with {wanted}: "
        "Send key again to update it\"; "
        f"exit {CHECK_RC_OTHER_OPTIONS}"
    )
    return f"{_ssh_prefix(address, user, port)} {shlex.quote(remote)}"


_KEY_COMMENT_RE = re.compile(r"[A-Za-z0-9@._+-]{1,128}")


def build_send_key_command(address: str, user: str, port: int, key_type: str,
                           key_blob: str, comment: str = "", source_ip: str = "") -> str:
    """Local shell command that SSHes to ``address`` and puts this machine's
    public key in the remote ``authorized_keys`` as exactly one line, with
    the options for ``source_ip`` (key_options) in front. Nothing changes
    when that line is already there; a line holding the key (type + blob,
    as Check key matches it) with other options, or a duplicate, is
    replaced, with a backup in authorized_keys.thumbturn-bak.

    Creates ~/.ssh (0700) and authorized_keys (0600) when missing, makes sure
    the file ends with a newline before appending, and restores the SELinux
    context when restorecon exists (as ssh-copy-id does). Exit status 0 means
    the key is in the file afterwards (added, or already there).
    """
    options = key_options(source_ip)
    wanted = _options_text(source_ip)
    line = f"{key_type} {key_blob}"
    if comment and _KEY_COMMENT_RE.fullmatch(comment):
        line += f" {comment}"
    if options:
        line = f"{options} {line}"
    remote = (
        'umask 077; d="$HOME/.ssh"; ak="$d/authorized_keys"; '
        'mkdir -p "$d" || exit 1; '
        'if [ -f "$ak" ]; then '
        + _remote_count_key(key_type, key_blob, options) +
        'else n=0; ok=0; fi; '
        'if [ "$n" -eq 1 ] && [ "$ok" -eq 1 ]; then '
        f"echo \"Thumbturn: key is already in $ak with {wanted}; not changed.\"; "
        'exit 0; fi; '
        'if [ "$n" -gt 0 ]; then '
        'cp -p "$ak" "$ak.thumbturn-bak" || exit 1; '
        f"awk -v t=\"{key_type}\" -v k=\"{key_blob}\" "
        "'{ line = $0; sub(/\\r$/, \"\"); keep = 1; "
        "for (i = 1; i < NF; i++) if " + _AWK_HOLDS_KEY + " { keep = 0; break } "
        "if (keep) print line }' \"$ak\" > \"$ak.tmp.$$\" || exit 1; "
        'chmod 600 "$ak.tmp.$$" && mv "$ak.tmp.$$" "$ak" || exit 1; '
        'echo "Thumbturn: replacing the key line(s) already in $ak ($n; backup at $ak.thumbturn-bak)"; '
        'fi; '
        'if [ -s "$ak" ] && [ -n "$(tail -c 1 "$ak")" ]; then echo >> "$ak" || exit 1; fi; '
        f"echo '{line}' >> \"$ak\" || exit 1; "
        'if command -v restorecon >/dev/null 2>&1; then '
        'restorecon -F "$d" "$ak" >/dev/null 2>&1; fi; '
        f"echo \"Thumbturn: key added to $ak with {wanted}\""
    )
    return f"{_ssh_prefix(address, user, port)} {shlex.quote(remote)}"


class Backend(QObject):
    setupReadyChanged = Signal()
    checksChanged = Signal()
    keyuserChanged = Signal()
    busyChanged = Signal()
    gateChanged = Signal()
    configErrorChanged = Signal()
    bootstrapInstalledChanged = Signal()

    setupActionFinished = Signal(bool, str)   # ok, output
    gateActionFinished = Signal(bool, str)    # ok, output
    tamperChanged = Signal()
    # A tamper report with something to look at: title, details.
    tamperAlert = Signal(str, str)
    tamperDetailsRequested = Signal(str, str)
    toast = Signal(str)
    optionsChanged = Signal()
    # user, port, address (HostName or Host, lower-case), "present"/"absent"
    keyStatusUpdated = Signal(str, int, str, str)
    # user, port, address, the IP limit the key there is known to carry
    # ("" none, an address list, or "?" other options): after a key flow.
    keySourceIpUpdated = Signal(str, int, str, str)
    # A new SSH server reading for address, port: JSON of ssh_row_fields.
    sshServerUpdated = Signal(str, int, str)
    # From the probe thread to the GUI thread: address, port, banner, error.
    _sshProbeDone = Signal(str, int, str, str)
    # The public key's fingerprint changed (key re-created, key account
    # switched...): statuses determined with the old key no longer apply.
    keyFingerprintChanged = Signal()

    def __init__(self, parent: QObject | None = None):
        super().__init__(parent)
        self._config = ThumbturnConfig()
        self._config_error = ""
        self._reload_config()
        self._checks: list[dict] = []
        self._setup_ready = False
        self._busy = False
        self._gate_seen: str | None = None  # last gate mode written to the audit log
        self._proc_argv = ""
        self._gate = gate.GateStatus(
            mode=GATE_OFF,
            agent_active=False,
            gate_active=False,
            timer_active=False,
            seconds_left=None,
            expires_at=None,
            detail="not queried yet",
        )
        self._proc: QProcess | None = None
        self._proc_kind: str | None = None  # "setup" | "gate"
        self._tamper: gate.TamperReport | None = None
        # Reports are first looked at once the event loop runs: a report
        # raised from here would reach no window or tray icon yet.
        self._tamper_ready = False
        self._poller = QTimer(self)
        self._poller.setInterval(GATE_POLL_MS)
        self._poller.timeout.connect(self.refreshGateState)
        self._poller.start()
        # Key flows (Send/Check/Remove) waiting for their terminal's exit code.
        self._key_pending: dict[str, dict] = {}
        self._key_timer = QTimer(self)
        self._key_timer.setInterval(KEY_RESULT_POLL_MS)
        self._key_timer.timeout.connect(self._poll_key_results)
        self._clear_stale_key_results()
        self._key_fp = self._current_key_fingerprint()
        self._ready_logged: bool | None = None  # last readiness written to the audit log
        self._sound_error_logged = ""  # last "gate sound not played" reason logged
        # Whether this ssh accepts PasswordAuthentication / KbdInteractive-
        # Authentication (lines Apply writes only then); asked once.
        self._ssh_keywords: tuple[bool, bool] | None = None
        self._ssh_probing: set[tuple[str, int]] = set()
        self._ssh_file_stamp = None  # (mtime_ns, size) of paths.SSH_SERVERS last read
        self._sshProbeDone.connect(self._on_ssh_probe_done, Qt.QueuedConnection)
        # This machine's ssh client: read once, here (ssh -V is instant).
        self._local_ssh, local_ssh_error = sshserver.local_client()
        audit.log(f"this machine's SSH client: {self._local_ssh.banner} "
                  f"({self._local_ssh.path}{', ' + self._local_ssh.crypto if self._local_ssh.crypto else ''})"
                  if self._local_ssh else f"this machine's SSH client: not identified ({local_ssh_error})")
        self._local_ssh_error = local_ssh_error
        audit.log(f"key account {self.keyuser}; public key fingerprint "
                  f"{self._key_fp or 'unreadable (no key yet?)'}")
        self.refreshChecks()
        self.refreshGateState()
        QTimer.singleShot(0, self._start_tamper_reports)

    def _start_tamper_reports(self) -> None:
        self._tamper_ready = True
        self._refresh_tamper_report()

    # ------------------------------------------------------------------
    # Config helpers
    # ------------------------------------------------------------------

    def _reload_config(self) -> None:
        try:
            self._config = load_config()
            self._config_error = ""
        except ConfigError as exc:
            self._config = ThumbturnConfig()
            self._config_error = str(exc)

    def _persist(self) -> bool:
        try:
            save_config(self._config)
            self._config_error = ""
            self.configErrorChanged.emit()
            return True
        except OSError as exc:
            self._config_error = f"cannot write config: {exc}"
            self.configErrorChanged.emit()
            audit.log(f"error: {self._config_error}")
            return False

    # ------------------------------------------------------------------
    # QML-facing properties
    # ------------------------------------------------------------------

    def _get_setup_ready(self) -> bool:
        return self._setup_ready

    setupReady = Property(bool, _get_setup_ready, notify=setupReadyChanged)

    def _get_busy(self) -> bool:
        return self._busy

    busy = Property(bool, _get_busy, notify=busyChanged)

    def _get_bootstrap_installed(self) -> bool:
        return os.path.exists(THUMBTURN_ADMIN)

    bootstrapInstalled = Property(
        bool, _get_bootstrap_installed, notify=bootstrapInstalledChanged
    )

    def _get_keyuser(self) -> str:
        return self._config.linux_account_for_ssh_key

    keyuser = Property(str, _get_keyuser, notify=keyuserChanged)

    def _get_config_error(self) -> str:
        return self._config_error

    configError = Property(str, _get_config_error, notify=configErrorChanged)

    def _get_checks(self) -> list:
        return self._checks

    checks = Property(list, _get_checks, notify=checksChanged)

    def _get_gate_mode(self) -> str:
        return self._gate.mode

    gateMode = Property(str, _get_gate_mode, notify=gateChanged)

    def _get_tamper_summary(self) -> str:
        return self._tamper.summary() if self._tamper else ""

    tamperSummary = Property(str, _get_tamper_summary, notify=tamperChanged)

    def _get_tamper_problem(self) -> bool:
        return bool(self._tamper and self._tamper.alert)

    tamperProblem = Property(bool, _get_tamper_problem, notify=tamperChanged)

    def _get_tamper_details(self) -> str:
        return self._tamper.details() if self._tamper else ""

    tamperDetails = Property(str, _get_tamper_details, notify=tamperChanged)

    def _get_gate_seconds_left(self) -> int:
        return int(self._gate.seconds_left) if self._gate.seconds_left is not None else -1

    gateSecondsLeft = Property(int, _get_gate_seconds_left, notify=gateChanged)

    def _get_gate_expires_at(self) -> float:
        return float(self._gate.expires_at) if self._gate.expires_at else 0.0

    gateExpiresAt = Property(float, _get_gate_expires_at, notify=gateChanged)

    def _get_gate_detail(self) -> str:
        return self._gate.detail

    gateDetail = Property(str, _get_gate_detail, notify=gateChanged)

    def _get_gate_agent_active(self) -> bool:
        return self._gate.agent_active

    gateAgentActive = Property(bool, _get_gate_agent_active, notify=gateChanged)

    def _get_gate_icon_url(self) -> str:
        return QUrl.fromLocalFile(str(paths.gate_icon(self._gate.mode))).toString()

    # The tray icon for the current gate state (the About tab's logo).
    gateIconUrl = Property(str, _get_gate_icon_url, notify=gateChanged)

    # ------------------------------------------------------------------
    # About tab
    # ------------------------------------------------------------------

    def _get_local_ssh_summary(self) -> str:
        return self._local_ssh.summary() if self._local_ssh else "not found"

    localSshSummary = Property(str, _get_local_ssh_summary, constant=True)

    def _get_local_ssh_details(self) -> str:
        if self._local_ssh:
            return self._local_ssh.details()
        return f"This machine's SSH client could not be identified: {self._local_ssh_error}"

    localSshDetails = Property(str, _get_local_ssh_details, constant=True)

    def _get_app_version(self) -> str:
        from . import __version__

        return __version__

    appVersion = Property(str, _get_app_version, constant=True)

    def _get_about_rays_url(self) -> str:
        return QUrl.fromLocalFile(str(paths.ABOUT_RAYS)).toString()

    aboutRaysUrl = Property(str, _get_about_rays_url, constant=True)

    def _get_about_rays_crossing(self) -> list:
        return list(paths.RAYS_CROSSING)

    aboutRaysCrossing = Property(list, _get_about_rays_crossing, constant=True)

    @Slot(str, result=bool)
    def openUrl(self, url: str) -> bool:
        """Open a web link in the desktop's browser (https only)."""
        from PySide6.QtGui import QDesktopServices

        qurl = QUrl(url or "")
        if qurl.scheme() != "https":
            return False
        ok = QDesktopServices.openUrl(qurl)
        if not ok:
            self.toast.emit(f"Could not open {url}")
        return ok

    # ------------------------------------------------------------------
    # Options tab (each setter persists immediately)
    # ------------------------------------------------------------------

    def _get_options_autostart(self) -> bool:
        # The desktop file is the source of truth for the checkbox.
        return desktop.autostart_is_enabled()

    def _get_options_window_state(self) -> str:
        return self._config.options.window_state

    def _get_options_default_tab(self) -> str:
        return self._config.options.default_tab

    def _get_options_color_scheme(self) -> str:
        return self._config.options.color_scheme

    def _get_options_zoom(self) -> float:
        return float(self._config.options.zoom)

    optionsAutostart = Property(bool, _get_options_autostart, notify=optionsChanged)
    optionsWindowState = Property(str, _get_options_window_state, notify=optionsChanged)
    optionsDefaultTab = Property(str, _get_options_default_tab, notify=optionsChanged)
    optionsColorScheme = Property(str, _get_options_color_scheme, notify=optionsChanged)
    optionsZoom = Property(float, _get_options_zoom, notify=optionsChanged)

    def _get_options_sound_enabled(self) -> bool:
        return bool(self._config.options.sound_enabled)

    def _get_options_sound_volume(self) -> int:
        return int(self._config.options.sound_volume)

    optionsSoundEnabled = Property(bool, _get_options_sound_enabled, notify=optionsChanged)
    optionsSoundVolume = Property(int, _get_options_sound_volume, notify=optionsChanged)

    @Slot(bool)
    def setOptionsSoundEnabled(self, value: bool) -> None:
        self._config.options.sound_enabled = bool(value)
        audit.log(f"option sound_enabled set to {bool(value)}")
        if not self._persist():
            self.toast.emit(self._config_error or "cannot save options")
        self.optionsChanged.emit()
        self.toast.emit("Gate sounds on." if value else "Gate sounds off.")

    @Slot(int)
    def setOptionsSoundVolume(self, value: int) -> None:
        volume = config_pick_volume(value)
        if volume == self._config.options.sound_volume:
            return
        self._config.options.sound_volume = volume
        audit.log(f"option sound_volume set to {volume}%")
        if not self._persist():
            self.toast.emit(self._config_error or "cannot save options")
        self.optionsChanged.emit()

    @Slot(bool)
    def previewGateSound(self, armed: bool) -> None:
        """Play a gate sound at the saved volume (Options preview)."""
        why = sound.play(paths.SOUND_GATE_ON if armed else paths.SOUND_GATE_OFF,
                         self._config.options.sound_volume)
        if why:
            self.toast.emit(f"No sound: {why}.")

    def _play_gate_sound(self, armed: bool) -> None:
        options = self._config.options
        if not options.sound_enabled:
            return
        why = sound.play(paths.SOUND_GATE_ON if armed else paths.SOUND_GATE_OFF,
                         options.sound_volume)
        if why and why != "volume is 0" and why != self._sound_error_logged:
            audit.log(f"gate sound not played: {why}")
            self._sound_error_logged = why

    @Slot(bool)
    def setOptionsAutostart(self, value: bool) -> None:
        try:
            if value:
                desktop.autostart_enable()
            else:
                desktop.autostart_disable()
        except OSError as exc:
            audit.log(f"error: autostart could not be {'enabled' if value else 'disabled'}: {exc}")
            self.toast.emit(f"Autostart could not be updated: {exc}")
            # Re-read so the checkbox snaps back to the true file state.
            self.optionsChanged.emit()
            return
        audit.log(f"autostart {'enabled' if value else 'disabled'} "
                  f"({desktop.autostart_desktop_path()})")
        self._config.options.autostart = bool(value)
        if not self._persist():
            self.toast.emit(self._config_error or "cannot save options")
        self.optionsChanged.emit()
        self.toast.emit(
            "Thumbturn will start on login."
            if value
            else "Thumbturn will no longer start on login."
        )

    def _set_option(self, key: str, value, allowed, toast: str) -> None:
        if value not in allowed:
            audit.log(f"refused: unsupported value for option {key}: {value!r}")
            self.toast.emit(f"unsupported value for {key}: {value}")
            self.optionsChanged.emit()
            return
        setattr(self._config.options, key, value)
        audit.log(f"option {key} set to {value}")
        if not self._persist():
            self.toast.emit(self._config_error or "cannot save options")
        self.optionsChanged.emit()
        self.toast.emit(toast)

    @Slot(str)
    def setOptionsWindowState(self, value: str) -> None:
        self._set_option(
            "window_state", value, ("tray", "minimized", "shown"),
            "Window state saved (applies on next start).",
        )

    @Slot(str)
    def setOptionsDefaultTab(self, value: str) -> None:
        self._set_option(
            "default_tab", value, ("remotes", "gate"),
            "Default tab saved (applies on next start).",
        )

    @Slot(str)
    def setOptionsColorScheme(self, value: str) -> None:
        if value not in ("system", "light", "dark"):
            audit.log(f"refused: unsupported color scheme {value!r}")
            self.toast.emit(f"unsupported color scheme: {value}")
            self.optionsChanged.emit()
            return
        self._config.options.color_scheme = value
        if not self._persist():
            self.toast.emit(self._config_error or "cannot save options")
        applied = False
        from PySide6.QtWidgets import QApplication

        app = QApplication.instance()
        if app is not None:
            applied = appearance.apply_color_scheme(app, value)
        audit.log(f"option color_scheme set to {value}"
                  + ("" if applied else " (saved, but not applied to the running app)"))
        self.optionsChanged.emit()
        if applied:
            self.toast.emit(f"Color scheme set to {value}.")
        else:
            self.toast.emit(
                f"Color scheme saved as {value}, but it could not be applied "
                "to the running app."
            )

    @Slot(float)
    def setOptionsZoom(self, value) -> None:
        zoom = float(value)
        if zoom not in (0.25, 0.5, 1.0, 2.0, 4.0):
            audit.log(f"refused: unsupported zoom level {value!r}")
            self.toast.emit(f"unsupported zoom level: {value}")
            self.optionsChanged.emit()
            return
        self._config.options.zoom = zoom
        audit.log(f"option zoom set to {zoom:g}")
        if not self._persist():
            self.toast.emit(self._config_error or "cannot save options")
        self.optionsChanged.emit()
        self.toast.emit(f"Interface zoom set to {zoom:g}× (applies after restart).")

    # ------------------------------------------------------------------
    # Environment file (/etc/thumbturn.env, written by Setup; read-only here)
    # ------------------------------------------------------------------

    @Slot(result="QVariant")
    def readEnvFile(self) -> dict:
        """Contents of the env file the helper scripts source.

        Returns {path, exists, text, error, truncated}. The file is 0644
        root:root, so no privileges are needed; it is never written here.
        """
        return read_env_file(paths.ENV_FILE)

    def _get_fixed_font_family(self) -> str:
        try:
            from PySide6.QtGui import QFontDatabase

            family = QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont).family()
            return family or "monospace"
        except Exception:
            return "monospace"

    fixedFontFamily = Property(str, _get_fixed_font_family, constant=True)

    @Slot(str, result=bool)
    def copyText(self, text: str) -> bool:
        copied = self._copy_to_clipboard(text)
        audit.log(f"copied {len(text or '')} characters to the clipboard" if copied
                  else "error: could not copy to the clipboard")
        self.toast.emit("Copied to clipboard." if copied else "Could not copy to clipboard.")
        return copied

    # ------------------------------------------------------------------
    # Setup checks
    # ------------------------------------------------------------------

    @Slot()
    def refreshChecks(self) -> None:
        results = setup_check.run_all_checks(self.keyuser)
        self._checks = [
            {
                "key": r.key,
                "title": r.title,
                "ok": r.ok,
                "detail": r.detail,
                "action": _SETUP_ACTIONS.get(r.key, ""),
                "actionLabel": r.action_label,
            }
            for r in results
        ]
        self.checksChanged.emit()
        self.bootstrapInstalledChanged.emit()
        ready = setup_check.all_ok(results)
        if ready != self._ready_logged:
            failing = [r.key for r in results if not r.ok]
            audit.log("setup checks: all passed (operation unlocked)" if ready
                      else f"setup checks: not ready (failing: {', '.join(failing)})")
            self._ready_logged = ready
        if ready != self._setup_ready:
            self._setup_ready = ready
            self.setupReadyChanged.emit()
        fingerprint = self._current_key_fingerprint()
        if fingerprint != self._key_fp:
            if self._key_fp is not None or fingerprint is not None:
                audit.log(f"public key fingerprint is now {fingerprint or 'unreadable'}")
            self._key_fp = fingerprint
            self.keyFingerprintChanged.emit()

    @Slot(str, result="QVariant")
    def saveKeyuser(self, name: str) -> dict:
        name = (name or "").strip()
        if not name or not _valid_account_name(name):
            audit.log(f"refused: invalid key account name {name!r}")
            return {"ok": False, "message": "Account name must match [a-z_][a-z0-9_-]* (lowercase)."}
        if name == self._config.linux_account_for_ssh_key:
            return {"ok": True, "message": "Unchanged."}
        old = self._config.linux_account_for_ssh_key
        self._config.linux_account_for_ssh_key = name
        if not self._persist():
            return {"ok": False, "message": self._config_error or "cannot save config"}
        audit.log(f"key account changed from {old} to {name} (saved to {paths.config_path()})")
        self.keyuserChanged.emit()
        self.refreshChecks()
        return {
            "ok": True,
            "message": "Saved. The old account (if any) was left in place; checks re-run.",
        }

    # ------------------------------------------------------------------
    # Hosts
    # ------------------------------------------------------------------

    @Slot(result=str)
    def loadHostsJson(self) -> str:
        fingerprint = self._current_key_fingerprint()
        rows = []
        for h in self._config.hosts:
            row = h.to_dict()
            row["key_status"] = h.key_status_for(fingerprint)
            if row["key_status"] != KEY_PRESENT:
                row["key_source_ip"] = ""
            del row["key_fingerprint"]  # internal; QML works with the current key
            row.update(ssh_row_fields(h.ssh_server))
            rows.append(row)
        return json.dumps(rows)

    @Slot(str, int, str, result=str)
    def keyStatusFor(self, user: str, port: int, address: str) -> str:
        """Saved key status of user@address:port for the current key."""
        fingerprint = self._current_key_fingerprint()
        target = ((user or "").strip(), int(port), (address or "").strip().lower())
        for h in self._config.hosts:
            if h.key_target() == target:
                status = h.key_status_for(fingerprint)
                if status != KEY_UNKNOWN:
                    return status
        return KEY_UNKNOWN

    @Slot(str, int, str, result=str)
    def keySourceIpFor(self, user: str, port: int, address: str) -> str:
        """Saved IP limit of the key on user@address:port (with key status
        "present" for the current key), else ""."""
        fingerprint = self._current_key_fingerprint()
        target = ((user or "").strip(), int(port), (address or "").strip().lower())
        for h in self._config.hosts:
            if h.key_target() == target and h.key_status_for(fingerprint) == KEY_PRESENT:
                return h.key_source_ip
        return ""

    @Slot(str, result="QVariantMap")
    def sourceIpCheck(self, text: str) -> dict:
        """{value: normalized IP limit, error: ""} for the Remotes tab."""
        value, error = normalize_source_ip(text)
        return {"value": value, "error": error}

    def _current_key_fingerprint(self) -> str | None:
        return public_key_fingerprint(str(paths.public_key(self.keyuser)))

    def _stamp_key_fingerprints(self, hosts: list[HostEntry]) -> None:
        """Rows from QML carry statuses for the current key: record its
        fingerprint with them (or drop them when the key can't be read)."""
        fingerprint = self._current_key_fingerprint()
        for h in hosts:
            if h.key_status != KEY_UNKNOWN and fingerprint:
                h.key_fingerprint = fingerprint
            else:
                h.key_status = KEY_UNKNOWN
                h.key_fingerprint = ""
            if h.key_status != KEY_PRESENT:
                h.key_source_ip = ""

    # ------------------------------------------------------------------
    # SSH server of each remote (read-only information)
    # ------------------------------------------------------------------

    def _known_ssh_server(self, target: tuple[str, int]) -> SshServerInfo | None:
        """Newest saved reading of the SSH server at (address, port)."""
        return sshserver.newest(*(h.ssh_server for h in self._config.hosts
                                  if h.ssh_server is not None and h.ssh_target() == target))

    def _merge_ssh_servers(self, hosts: list[HostEntry]) -> None:
        """Every row gets the newest reading of its server, from the table's
        rows or the saved config (a reading may have arrived meanwhile)."""
        for h in hosts:
            target = h.ssh_target()
            h.ssh_server = sshserver.newest(
                self._known_ssh_server(target),
                *(o.ssh_server for o in hosts if o.ssh_server is not None and o.ssh_target() == target))

    def _record_ssh_server(self, info: SshServerInfo) -> None:
        """Keep a new reading on every saved remote at its address:port (when
        newer than what they have) and tell the table, whose unsaved rows
        may point there too."""
        changed = False
        for h in self._config.hosts:
            if h.ssh_target() == info.target() and (
                    h.ssh_server is None or h.ssh_server.checked_at <= info.checked_at):
                if h.ssh_server != info:
                    if h.ssh_server is None or h.ssh_server.banner != info.banner:
                        audit.log(f"SSH server of {info.address}:{info.port} "
                                  f"({sshserver.CHECKED_BY.get(info.checked_by, '?')}): {info.banner}"
                                  + (f" (was: {h.ssh_server.banner})" if h.ssh_server else ""))
                    h.ssh_server = info
                    changed = True
        if changed and not self._persist():
            self.toast.emit(self._config_error or "cannot save config")
        self.sshServerUpdated.emit(info.address, int(info.port), json.dumps(ssh_row_fields(info)))

    def _start_ssh_probe(self, address: str, port: int) -> None:
        """Read the server's identification string in the background (a
        slow or silent host must not freeze the window)."""
        key = (address.lower(), int(port))
        if key in self._ssh_probing:
            return
        self._ssh_probing.add(key)

        def work():
            banner, error = sshserver.probe(*key)
            self._sshProbeDone.emit(key[0], key[1], banner or "", error)

        threading.Thread(target=work, name="thumbturn-ssh-probe", daemon=True).start()

    def _on_ssh_probe_done(self, address: str, port: int, banner: str, error: str) -> None:
        self._ssh_probing.discard((address, int(port)))
        info = SshServerInfo.from_dict({
            "address": address, "port": int(port), "banner": banner,
            "checked_at": int(time.time()), "checked_by": sshserver.CHECKED_BY_CHECK_KEY})
        if info is None:
            why = error or "no usable identification string"
            audit.log(f"could not read the SSH server of {address}:{port}: {why}")
            self.toast.emit(f"Could not read the SSH server version of {address}:{port}: {why}")
            return
        self._record_ssh_server(info)

    def _refresh_ssh_servers(self) -> None:
        """Pick up what thumbturn-tamper-check read when the gate opened or
        closed (only when the file changed)."""
        try:
            st = os.stat(paths.SSH_SERVERS)
            stamp = (st.st_mtime_ns, st.st_size)
        except OSError:
            stamp = None
        if stamp == self._ssh_file_stamp:
            return
        self._ssh_file_stamp = stamp
        if stamp is None:
            return
        for info in sshserver.read_gate_readings(paths.SSH_SERVERS):
            known = self._known_ssh_server(info.target())
            if known is None or known.checked_at < info.checked_at:
                self._record_ssh_server(info)

    @Slot(str, "QColor", result=str)
    def tintedSvg(self, name: str, color: "QColor") -> str:
        """SVG of a page-header icon tinted with the palette's text color."""
        return tinted_svg(name, color)

    @Slot(str, result="QVariant")
    def saveHosts(self, hosts_json: str) -> dict:
        hosts, error = self._parse_hosts(hosts_json)
        if error:
            audit.log(f"refused to save remotes: {error}")
            return {"ok": False, "message": error}
        self._stamp_key_fingerprints(hosts)
        self._merge_ssh_servers(hosts)
        self._config.hosts = hosts
        if not self._persist():
            return {"ok": False, "message": self._config_error or "cannot save config"}
        audit.log(f"saved {len(hosts)} remote(s) to the config: {_hosts_summary(hosts)}")
        message = f"Saved {len(hosts)} host(s)."
        self.toast.emit(message)
        return {"ok": True, "saved": True, "message": message, "toasted": True}

    @Slot(str, result="QVariant")
    def applyHosts(self, hosts_json: str) -> dict:
        hosts, error = self._parse_hosts(hosts_json)
        if error:
            audit.log(f"refused to apply remotes: {error}")
            return {"ok": False, "message": error}
        self._stamp_key_fingerprints(hosts)
        self._merge_ssh_servers(hosts)
        self._config.hosts = hosts
        if not self._persist():
            return {"ok": False, "message": self._config_error or "cannot save config"}
        audit.log(f"saved {len(hosts)} remote(s) to the config: {_hosts_summary(hosts)}")
        result = sshconfig.apply_config(hosts, self.keyuser)
        enabled = sum(1 for h in hosts if h.enabled)
        audit.log(
            f"applied {enabled} enabled remote(s) to ~/.ssh/config: {result.message}"
            + (" (backup kept as ~/.ssh/config.thumbturn-bak)" if result.backup_created else "")
            if result.ok else f"error: applying remotes to ~/.ssh/config failed: {result.message}"
        )
        message = result.message
        if not result.ok:
            # A failure stays on the page (in red) until the next action.
            # The table was saved all the same.
            return {"ok": False, "saved": True, "message": message}
        if result.backup_created:
            message += " (backup of previous config kept as ~/.ssh/config.thumbturn-bak)"
        # Success is transient news: show it as a toast, not on the page.
        self.toast.emit(message)
        return {"ok": True, "saved": True, "message": message, "toasted": True}

    def _ssh_keyword_support(self) -> tuple[bool, bool]:
        if self._ssh_keywords is None:
            self._ssh_keywords = (sshconfig.probe_ssh_keyword("PasswordAuthentication"),
                                  sshconfig.probe_ssh_keyword("KbdInteractiveAuthentication"))
        return self._ssh_keywords

    @Slot(str, result=bool)
    def hostsInSyncWithSshConfig(self, hosts_json: str) -> bool:
        """Whether ~/.ssh/config already holds what Apply would write for the
        table's rows (saved or not): false means Apply is still due."""
        hosts, error = self._parse_hosts(hosts_json)
        if error:
            return False  # Apply would refuse these rows: not applied
        password_auth, kbd = self._ssh_keyword_support()
        return sshconfig.in_sync(hosts, self.keyuser, password_auth=password_auth, kbd_interactive=kbd)

    # ------------------------------------------------------------------
    # Export / import of the Remotes list
    # ------------------------------------------------------------------

    @Slot(result=str)
    def exportDefaultUrl(self) -> str:
        """file:// URL the Export dialog starts with."""
        return QUrl.fromLocalFile(str(remotes_file.default_export_path())).toString()

    @staticmethod
    def _local_path(url: str) -> str:
        url = (url or "").strip()
        if url.startswith("file:"):
            return QUrl(url).toLocalFile()
        return url

    @Slot(str, result="QVariant")
    def exportHosts(self, url: str) -> dict:
        """Write the saved Remotes list (Export is offered only when the
        table has no unsaved changes) to the chosen file."""
        path = self._local_path(url)
        if not path:
            return {"ok": False, "message": "Export: no file chosen."}
        hosts = list(self._config.hosts)
        try:
            remotes_file.write_export(Path(path), hosts)
        except remotes_file.RemotesFileError as exc:
            audit.log(f"error: exporting remotes failed: {exc}")
            return {"ok": False, "message": f"Export failed: {exc}"}
        audit.log(f"exported {len(hosts)} remote(s) to {path}")
        message = f"Exported {len(hosts)} host(s) to {path}"
        self.toast.emit(message)
        return {"ok": True, "message": message, "toasted": True}

    @Slot(str, result="QVariant")
    def importHosts(self, url: str) -> dict:
        """Read a remotes file into the table (not saved): ``rows`` is in the
        loadHostsJson shape, key statuses taken from the saved config."""
        path = self._local_path(url)
        if not path:
            return {"ok": False, "message": "Import: no file chosen."}
        try:
            hosts = remotes_file.read_import(Path(path))
        except remotes_file.RemotesFileError as exc:
            audit.log(f"error: importing remotes failed: {exc}")
            return {"ok": False, "message": f"Import failed: {exc}"}
        rows = []
        for h in hosts:
            # A newer reading of the same server in the saved config wins.
            h.ssh_server = sshserver.newest(h.ssh_server, self._known_ssh_server(h.ssh_target()))
            row = h.to_dict()
            del row["key_fingerprint"]
            address = h.hostname or h.host
            row["key_status"] = self.keyStatusFor(h.user, h.port, address)
            row["key_source_ip"] = self.keySourceIpFor(h.user, h.port, address)
            row.update(ssh_row_fields(h.ssh_server))
            rows.append(row)
        audit.log(f"imported {len(hosts)} remote(s) from {path} into the table (not saved yet): "
                  f"{_hosts_summary(hosts)}")
        message = (f"Imported {len(hosts)} host(s). Review them, then Save or Apply "
                   "(Cancel brings back the saved list).")
        self.toast.emit(message)
        return {"ok": True, "message": message, "toasted": True, "rows": json.dumps(rows)}

    def _parse_hosts(self, hosts_json: str):
        try:
            raw = json.loads(hosts_json or "[]")
        except json.JSONDecodeError as exc:
            return None, f"invalid host list JSON: {exc}"
        if not isinstance(raw, list):
            return None, "host list must be a JSON array"
        hosts: list[HostEntry] = []
        errors: list[str] = []
        for i, item in enumerate(raw):
            try:
                entry = HostEntry.from_dict(item, i)
            except ConfigError as exc:
                errors.append(str(exc))
                continue
            # QML rows carry a status for the current key but no fingerprint,
            # so HostEntry validation drops it; restore it for
            # _stamp_key_fingerprints, which records the current fingerprint.
            status = item.get("key_status") if isinstance(item, dict) else None
            if status in KEY_STATUSES:
                entry.key_status = status
                if status == KEY_PRESENT:
                    entry.key_source_ip = HostEntry._clean_key_source(item.get("key_source_ip"))
            hosts.append(entry)
        if errors:
            return None, "; ".join(errors)
        return hosts, None

    # ------------------------------------------------------------------
    # Gate state
    # ------------------------------------------------------------------

    @staticmethod
    def _persist_gate_state(config: ThumbturnConfig, status: gate.GateStatus) -> bool:
        """Update config.gate from an observed status. Returns True if changed."""
        current = config.gate
        now = time.time()
        if status.mode == GATE_OFF:
            new = GateState(mode=GATE_OFF)
        elif status.mode == GATE_PERMANENT:
            armed_at = current.armed_at if current.mode == GATE_PERMANENT else now
            new = GateState(mode=GATE_PERMANENT, armed_at=armed_at, expires_at=None, minutes=None)
        else:  # timed
            armed_at = current.armed_at if current.mode == GATE_TIMED else now
            minutes = current.minutes
            if minutes is None and status.seconds_left:
                minutes = max(1, round(status.seconds_left / 60))
            new = GateState(
                mode=GATE_TIMED,
                armed_at=armed_at,
                expires_at=status.expires_at,
                minutes=minutes,
            )
        changed = (
            new.mode != current.mode
            or new.armed_at != current.armed_at
            or (
                new.expires_at is not None
                and (current.expires_at is None or abs(new.expires_at - current.expires_at) > 5.0)
            )
            or (new.expires_at is None) != (current.expires_at is None)
            or new.minutes != current.minutes
        )
        if changed:
            config.gate = new
        return changed

    @Slot()
    def refreshGateState(self) -> None:
        status = gate.query_gate_state()
        # The first query reports the state found at start; later ones only
        # changes (for example a timer that expired).
        previous = self._gate_seen
        if status.mode != previous:
            audit.log(f"gate state observed: {_gate_text(status)}"
                      + (f" (was {previous})" if previous else " (at start)"))
            self._gate_seen = status.mode
            # Sound on an observed arm/disarm (however it happened: this
            # app, the tray, a terminal or the timer), never at start.
            if previous and (previous == GATE_OFF) != (status.mode == GATE_OFF):
                self._play_gate_sound(armed=status.mode != GATE_OFF)
        self._gate = status
        if self._persist_gate_state(self._config, status):
            self._persist()
        self.gateChanged.emit()
        self._refresh_tamper_report()
        self._refresh_ssh_servers()

    @Slot()
    def showTamperDetails(self) -> None:
        """Open the details dialog for the last report (the Gate tab's
        Details button); no tray notification, as the user asked for it."""
        if self._tamper is not None:
            title = "Remote check: needs a look" if self._tamper.alert else "Remote check"
            self.tamperDetailsRequested.emit(title, self._tamper.details())

    def _refresh_tamper_report(self) -> None:
        """Pick up the report thumbturn-tamper-check writes when the gate
        closes (STOP, the timer or a terminal), and raise it once."""
        if not self._tamper_ready:
            return
        report = gate.read_tamper_report()
        old = self._tamper
        if report is None:
            if old is not None:
                self._tamper = None
                self.tamperChanged.emit()
            return
        if old is None or old.finished != report.finished:
            self._tamper = report
            self.tamperChanged.emit()
        if report.finished <= self._config.tamper_report_seen:
            return
        self._config.tamper_report_seen = report.finished
        self._persist()
        audit.log(f"tamper report: {report.summary()}")
        if report.tampered:
            self.tamperAlert.emit("Remote tampering found", report.details())
        elif report.alert:
            self.tamperAlert.emit("Remote check: needs a look", report.details())
        else:
            self.toast.emit("Gate closed: remotes unchanged"
                            + (f"; {len(report.severed)} connection(s) severed" if report.severed else ""))

    # ------------------------------------------------------------------
    # Privilege-gated actions (async via QProcess + pkexec)
    # ------------------------------------------------------------------

    def _set_busy(self, busy: bool) -> None:
        if self._busy != busy:
            self._busy = busy
            self.busyChanged.emit()

    def _start_process(self, argv: list[str], kind: str) -> bool:
        if self._proc is not None:
            audit.log(f"refused: {shlex.join(argv)} (another operation is still running)")
            self.toast.emit("Another operation is still running")
            return False
        audit.log(f"running {kind} command: {shlex.join(argv)}")
        self._proc_argv = shlex.join(argv)
        proc = QProcess(self)
        proc.setProcessChannelMode(QProcess.MergedChannels)
        proc.finished.connect(lambda code, status: self._on_process_done(kind, code))
        proc.errorOccurred.connect(lambda err: self._on_process_error(kind, err))
        self._proc = proc
        self._proc_kind = kind
        self._set_busy(True)
        proc.start(argv[0], argv[1:])
        return True

    def _collect_output(self) -> str:
        if self._proc is None:
            return ""
        data = self._proc.readAllStandardOutput()
        try:
            return bytes(data).decode("utf-8", errors="replace").strip()
        except Exception:
            return ""

    def _on_process_done(self, kind: str, exit_code: int) -> None:
        if self._proc is None:
            return  # errorOccurred already handled this run
        output = self._collect_output()
        proc = self._proc
        self._proc = None
        self._proc_kind = None
        if proc is not None:
            proc.deleteLater()
        self._set_busy(False)
        ok = exit_code == 0
        audit.log(f"{kind} command finished (exit {exit_code}): {self._proc_argv}")
        if kind == "setup":
            self.refreshChecks()
            self.refreshGateState()
            self.setupActionFinished.emit(ok, output or ("done" if ok else f"exit code {exit_code}"))
        elif kind == "gate":
            self.refreshGateState()
            self.gateActionFinished.emit(ok, output or ("done" if ok else f"exit code {exit_code}"))

    def _on_process_error(self, kind: str, error) -> None:
        if self._proc is None:
            return  # finished already handled this run
        proc = self._proc
        self._proc = None
        self._proc_kind = None
        proc.deleteLater()
        self._set_busy(False)
        message = f"failed to start pkexec: {error}"
        audit.log(f"error: {kind} command could not run ({error}): {self._proc_argv}")
        if kind == "setup":
            self.setupActionFinished.emit(False, message)
        else:
            self.gateActionFinished.emit(False, message)

    @Slot(str)
    def runSetupAction(self, action: str) -> None:
        valid = set(_SETUP_ACTIONS.values())
        if action not in valid:
            audit.log(f"refused: unknown setup action {action!r}")
            self.toast.emit(f"unknown setup action: {action}")
            return
        audit.log(f"setup action requested: {action}")
        if not os.path.exists(THUMBTURN_ADMIN):
            audit.log(f"error: setup action {action} needs {THUMBTURN_ADMIN} (run bootstrap.sh)")
            self.setupActionFinished.emit(
                False,
                f"The privileged helper is not installed ({THUMBTURN_ADMIN} is missing).\n"
                "Run this once from the repository root, then press Re-check:\n\n"
                "    sudo ./bootstrap.sh",
            )
            return
        self._start_process(
            setup_argv(action, self.keyuser, desktop.current_username()), "setup"
        )

    @Slot(int)
    def armGate(self, minutes: int) -> None:
        try:
            command = gate.arm_command(int(minutes), gate.tamper_targets(self._config.hosts))
        except ValueError as exc:
            audit.log(f"refused: arm for {minutes!r} minutes: {exc}")
            self.toast.emit(str(exc))
            return
        audit.log(f"arm requested for {int(minutes)} minutes")
        self._start_process(command, "gate")

    @Slot()
    def armGatePermanent(self) -> None:
        audit.log("arm requested: permanent")
        self._start_process(gate.arm_command("permanent", gate.tamper_targets(self._config.hosts)),
                            "gate")

    @Slot()
    def disarmGate(self) -> None:
        audit.log("disarm requested")
        self._start_process(gate.disarm_command(), "gate")

    # ------------------------------------------------------------------
    # Send the public key to a host (ssh in a real terminal; no duplicates)
    # ------------------------------------------------------------------

    def _copy_to_clipboard(self, text: str) -> bool:
        try:
            from PySide6.QtGui import QGuiApplication

            clipboard = QGuiApplication.clipboard()
            if clipboard is None:
                return False
            clipboard.setText(text)
            return True
        except Exception:
            return False

    def _send_key_fallback(self, command: str, note: str = "") -> None:
        copied = self._copy_to_clipboard(command)
        audit.log("no terminal could be opened; "
                  + ("copied the command to the clipboard for the user to run"
                     if copied else "showed the command for the user to run"))
        if copied:
            message = (
                "Could not open a terminal. The command was copied to your "
                f"clipboard — paste and run it in a terminal:\n{command}"
            )
        else:
            message = f"Could not open a terminal. Run this in a terminal:\n{command}"
        if note:
            message = f"{note}\n{message}"
        self.toast.emit(message)

    def _validate_key_action(self, host: str, user: str, port: int, address: str,
                            action: str):
        """Shared validation + address resolution for Send/Remove key.

        ``action`` is the human-readable action name used in the toasts
        ("Send key" / "Remove key"). Returns (target, user, port, error):
        the first three are set on success, or ``error`` holds the toast
        message to emit instead.
        """
        target = (address or "").strip() or (host or "").strip()
        user = (user or "").strip()
        if not target or not HOSTNAME_RE.match(target):
            return None, None, None, (
                f"{action}: enter a valid Host (or HostName) first "
                "(letters, digits, '.', '-', ':', '*', '?')."
            )
        if not user or not USER_RE.match(user):
            return None, None, None, f"{action}: enter a valid user (e.g. alice)."
        try:
            port = int(port)
            if port < 1 or port > 65535:
                raise ValueError
        except (TypeError, ValueError):
            return None, None, None, f"{action}: port must be 1..65535."
        return target, user, port, None

    def _launch_key_terminal(self, command: str, success_message: str,
                            note: str = "", track: dict | None = None,
                            action: str = "", what: str = "",
                            component: str = "") -> bool:
        """Shared terminal launch + clipboard fallback (same semantics for
        Send/Check/Remove key). Returns True on a successful launch.

        With ``track`` ({action, user, port, address}), the terminal also
        writes the command's exit code to a private result file, which
        _poll_key_results turns into a key status. The clipboard fallback
        is not tracked.
        """
        emulator = find_terminal_emulator()
        if emulator is None:
            self._send_key_fallback(command, note)
            return False
        tracked = command
        if audit.is_enabled() and action:
            tracked = wrap_with_audit(command, component or f"thumbturn-key-{action}", what,
                                      audit.log_path())
        token = None
        if track is not None:
            result_path = self._new_key_result_path()
            if result_path is not None:
                token = result_path.name
                tracked = wrap_with_result_file(command, str(result_path))
        inner = f"{tracked}; echo; read -r -p 'Press Enter to close this terminal… ' _"
        script = write_terminal_script(inner)
        if script is None:
            self._send_key_fallback(command, note)
            return False
        argv = build_terminal_argv(emulator, str(script))
        if QProcess.startDetached(argv[0], argv[1:]):
            audit.log(f"opened a terminal ({os.path.basename(argv[0])}) to {what or 'run a key command'}"
                      + ("" if track is not None else "; the result will not be tracked"))
            if token is not None:
                self._key_pending[token] = dict(track, started=time.monotonic())
                self._key_timer.start()
            self.toast.emit(
                f"{success_message}\n{note}" if note else success_message
            )
            return True
        audit.log(f"error: could not start the terminal {argv[0]}")
        self._send_key_fallback(command, note)
        return False

    # ------------------------------------------------------------------
    # Key status tracking (results of Send/Check/Remove key)
    # ------------------------------------------------------------------

    @staticmethod
    def _new_key_result_path() -> Path | None:
        try:
            directory = paths.key_results_dir()
            directory.mkdir(parents=True, exist_ok=True)
            os.chmod(directory, 0o700)
            return directory / uuid.uuid4().hex
        except OSError:
            return None

    @staticmethod
    def _clear_stale_key_results() -> None:
        """Remove results and unused terminal scripts left by a previous run
        (no one waits for them any more)."""
        for directory in (paths.key_results_dir(), paths.terminal_scripts_dir()):
            try:
                for entry in directory.iterdir():
                    if entry.is_file():
                        entry.unlink()
            except OSError:
                pass

    def _poll_key_results(self) -> None:
        directory = paths.key_results_dir()
        now = time.monotonic()
        for token, track in list(self._key_pending.items()):
            result_file = directory / token
            try:
                text = result_file.read_text(encoding="utf-8").strip()
            except FileNotFoundError:
                if now - track["started"] > KEY_RESULT_MAX_AGE_S:
                    del self._key_pending[token]
                    audit.log(f"gave up waiting for the {track['action']} key result for "
                              f"{track['user']}@{track['address']}:{track['port']}")
                continue
            except OSError:
                continue
            del self._key_pending[token]
            try:
                result_file.unlink()
            except OSError:
                pass
            try:
                rc = int(text)
            except ValueError:
                continue
            self._apply_key_result(track, rc)
        if not self._key_pending:
            self._key_timer.stop()

    def _apply_key_result(self, track: dict, rc: int) -> None:
        user, port, address = track["user"], int(track["port"]), track["address"].lower()
        target = f"{user}@{track['address']}"
        status = key_status_from_exit(track["action"], rc)
        fingerprint = track.get("fingerprint")
        audit.log(f"{track['action']} key result for {target}:{port}: exit {rc} -> "
                  f"{status or 'no definitive answer'}")
        if status is not None and (not fingerprint or fingerprint != self._current_key_fingerprint()):
            audit.log(f"key status for {target}:{port} left unchanged: the public key changed meanwhile")
            self.toast.emit(
                f"Key status for {target} unchanged: this machine's public key "
                "changed while the remote command was running."
            )
            return
        if status is None:
            self.toast.emit(
                f"Key status for {target} unchanged: the remote command did "
                f"not finish successfully (exit code {rc})."
            )
            return
        wanted = track.get("source_ip", "")
        source = key_source_from_exit(track["action"], rc, wanted)
        if source is None or status != KEY_PRESENT:
            source = ""
        changed = False
        for entry in self._config.hosts:
            if entry.key_target() == (user, port, address) and (
                entry.key_status != status or entry.key_fingerprint != fingerprint
                or entry.key_source_ip != source
            ):
                entry.key_status = status
                entry.key_fingerprint = fingerprint
                entry.key_source_ip = source
                changed = True
        if changed and not self._persist():
            self.toast.emit(self._config_error or "cannot save config")
        limit = ("other options than expected" if source == KEY_SOURCE_OTHER
                 else f"IP limit {source}" if source else "no IP limit")
        if changed:
            audit.log(f"key status for {target}:{port} saved as {status}"
                      + (f" ({limit})" if status == KEY_PRESENT else ""))
        self.keyStatusUpdated.emit(user, port, address, status)
        self.keySourceIpUpdated.emit(user, port, address, source)
        if status != KEY_PRESENT:
            self.toast.emit(f"Thumbturn key is not present on {target}.")
        elif source == KEY_SOURCE_OTHER:
            self.toast.emit(
                f"Thumbturn key is present on {target}, but not with "
                + (f"the IP limit {wanted}" if wanted else "no IP limit")
                + ": Send key again to update it.")
        else:
            self.toast.emit(f"Thumbturn key is present on {target} ({limit}).")

    @Slot(str, str, bool)
    def testConnection(self, alias: str, user: str, enabled: bool) -> None:
        """Open a terminal with an interactive ``ssh user@alias``."""
        alias = (alias or "").strip()
        user = (user or "").strip()
        if not alias or not HOSTNAME_RE.match(alias) or alias.startswith("-") \
                or any(c in alias for c in "*?"):
            error = "Test: enter a valid Host alias first (no wildcards)."
        elif not user or not USER_RE.match(user):
            error = "Test: enter a valid user (e.g. alice)."
        else:
            error = ""
        if error:
            audit.log(f"refused: {error}")
            self.toast.emit(error)
            return
        audit.log(f"connection test requested for {user}@{alias}")
        command = build_test_ssh_command(alias, user)
        if shutil.which("ssh") is None:
            self._send_key_fallback(command)
            return
        note = ("" if enabled else
                f"{alias} is not ticked \"On\", so it is not in ~/.ssh/config: "
                "ssh treats it as a plain host name.")
        self._launch_key_terminal(
            command,
            f"Opened a terminal with ssh {user}@{alias}…",
            note=note,
            action="test",
            what=f"test ssh {user}@{alias}",
            component="thumbturn-ssh-test",
        )

    @Slot(str, str, int, str, str)
    def sendPublicKey(self, host: str, user: str, port: int, address: str,
                      source_ip: str = "") -> None:
        target, user, port, error = self._validate_key_action(
            host, user, port, address, "Send key"
        )
        source_ip, ip_error = normalize_source_ip(source_ip)
        if ip_error and not error:
            error = f"Send key: IP limit: {ip_error}"
        if error:
            audit.log(f"refused: {error}")
            self.toast.emit(error)
            return
        limit = f"IP limit {source_ip}" if source_ip else "no IP limit"
        audit.log(f"send key requested for {user}@{target}:{port} ({limit})")
        key = str(paths.public_key(self.keyuser))
        fields = read_public_key_fields(key)
        if fields is None:
            audit.log(f"error: send key: cannot read the public key at {key}")
            self.toast.emit(
                f"Send key: cannot read the public key at {key} — "
                "create it first (Setup tab)."
            )
            return
        command = build_send_key_command(
            target, user, port, *fields, comment=read_public_key_comment(key),
            source_ip=source_ip,
        )
        if shutil.which("ssh") is None:
            self._send_key_fallback(command)
            return
        self._launch_key_terminal(
            command,
            f"Opened a terminal to send your public key to {user}@{target}…",
            track={"action": "send", "user": user, "port": port, "address": target,
                   "fingerprint": key_fingerprint(fields[1]), "source_ip": source_ip},
            action="send",
            what=f"send the public key ({key_fingerprint(fields[1])}) to {user}@{target}:{port} ({limit})",
        )

    # ------------------------------------------------------------------
    # Check whether the public key is on a remote host (read-only)
    # ------------------------------------------------------------------

    @Slot(str, str, int, str, str)
    def checkPublicKey(self, host: str, user: str, port: int, address: str,
                       source_ip: str = "") -> None:
        target, user, port, error = self._validate_key_action(
            host, user, port, address, "Check key"
        )
        source_ip, ip_error = normalize_source_ip(source_ip)
        if ip_error and not error:
            error = f"Check key: IP limit: {ip_error}"
        if error:
            audit.log(f"refused: {error}")
            self.toast.emit(error)
            return
        audit.log(f"check key requested for {user}@{target}:{port}")
        # The SSH server's identification string, read alongside (no login).
        if "*" not in target and "?" not in target:
            self._start_ssh_probe(target, port)
        key = str(paths.public_key(self.keyuser))
        fields = read_public_key_fields(key)
        if fields is None:
            # Unlike Remove key, there is no basename fallback: the point is
            # to confirm the actual key contents.
            audit.log(f"error: check key: cannot read the public key at {key}")
            self.toast.emit(
                f"Check key: cannot read the public key at {key} — "
                "create it first (Setup tab)."
            )
            return
        command = build_check_key_command(target, user, port, *fields, source_ip=source_ip)
        if shutil.which("ssh") is None:
            self._send_key_fallback(command)
            return
        self._launch_key_terminal(
            command,
            f"Opened a terminal to check for your public key on {user}@{target}…",
            track={"action": "check", "user": user, "port": port, "address": target,
                   "fingerprint": key_fingerprint(fields[1]), "source_ip": source_ip},
            action="check",
            what=f"check for the public key ({key_fingerprint(fields[1])}) on {user}@{target}:{port}",
        )

    # ------------------------------------------------------------------
    # Remove the public key from a remote host (ssh + awk in a terminal)
    # ------------------------------------------------------------------

    @Slot(str, str, int, str)
    def removePublicKey(self, host: str, user: str, port: int, address: str) -> None:
        target, user, port, error = self._validate_key_action(
            host, user, port, address, "Remove key"
        )
        if error:
            audit.log(f"refused: {error}")
            self.toast.emit(error)
            return
        audit.log(f"remove key requested for {user}@{target}:{port}")
        key = str(paths.public_key(self.keyuser))
        token, basename_fallback = key_match_token(key)
        command = build_remove_key_command(target, user, port, token)
        note = (
            "Key file unreadable — matching by basename 'thumbturn_ed25519'"
            if basename_fallback else ""
        )
        if shutil.which("ssh") is None:
            self._send_key_fallback(command, note)
            return
        self._launch_key_terminal(
            command,
            "Opened a terminal to remove your public key…",
            note,
            # Matching by basename can miss the key line, so that outcome
            # is not definitive and doesn't set a key status.
            track=None if basename_fallback else
            {"action": "remove", "user": user, "port": port, "address": target,
             "fingerprint": key_fingerprint(token)},
            action="remove",
            what=(f"remove the public key from {user}@{target}:{port}"
                  + (" (matching by basename)" if basename_fallback
                     else f" ({key_fingerprint(token)})")),
        )


def ssh_row_fields(info: SshServerInfo | None) -> dict:
    """What the Remotes table shows of a remote's SSH server."""
    if info is None:
        return {"ssh_server": None, "ssh_summary": "", "ssh_details": ""}
    return {"ssh_server": info.to_dict(), "ssh_summary": info.summary(),
            "ssh_details": info.details()}


def _hosts_summary(hosts: list[HostEntry]) -> str:
    if not hosts:
        return "none"
    return ", ".join(
        f"{h.host} ({h.user}@{h.hostname or h.host}:{h.port}, "
        f"{'enabled' if h.enabled else 'disabled'})"
        for h in hosts
    )


def _gate_text(status) -> str:
    mode = getattr(status, "mode", "unknown")
    left = getattr(status, "seconds_left", None)
    if mode == "timed" and left:
        return f"armed (timed, {max(1, round(left / 60))} min left)"
    return {"off": "off (disarmed)", "permanent": "armed (permanent)"}.get(mode, str(mode))


def _valid_account_name(name: str) -> bool:
    import re

    return bool(re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", name))
