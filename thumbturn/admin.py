#!/usr/bin/env python3
"""Thumbturn privileged helper.

Invoked by the desktop app through pkexec, as root:

    pkexec /usr/bin/python3 /abs/path/thumbturn/admin.py <command> [--keyuser NAME] [--desktop-user NAME]

Commands: create-account | install-packages | install-scripts | install-systemd | create-key
          | ensure-log (create/repair the audit log only; bootstrap.sh runs it)

Every command and every system change it makes is appended to the audit
log (LOG_FILE in /etc/thumbturn.env, default /var/log/thumbturn.log) as
"YYYY-MM-DD HH:MM:SS: [thumbturn-admin] message".

This file is intentionally stdlib-only and self-contained (it is run with
the system interpreter, not the app's environment). It never runs unless
a human answered the polkit prompt. Nothing in the test-suite executes
any of these code paths against the real system.

The logic mirrors the reference bash installer in HISTORY.md: create the
locked-down service account, install packages, install the env file,
helper scripts, polkit policy and rules, the systemd units, and the
key pair. Privileged operations only; the app never edits /etc itself.
"""

from __future__ import annotations

import argparse
import grp
import os
import pwd
import shlex
import shutil
import socket
import stat
import subprocess
import sys
import time
from pathlib import Path

SBIN = "/usr/local/sbin"
ENV_FILE = "/etc/thumbturn.env"
SYSTEMD_DIR = "/etc/systemd/system"
POLKIT_ACTIONS_DIR = "/usr/share/polkit-1/actions"
POLKIT_RULES_DIR = "/etc/polkit-1/rules.d"
# Thumbturn's own runtime and state directories, both root-only to write.
# The lock lives in /run/thumbturn, not the world-writable /run/lock: there
# any user could create the lock file first and so block every arm.
THUMBTURN_RUN = "/run/thumbturn"
THUMBTURN_LIB = "/var/lib/thumbturn"
LOCK_FILE = f"{THUMBTURN_RUN}/thumbturn.lock"
LOG_SOCK = f"{THUMBTURN_RUN}/log.sock"
# Debian 13 default. Written to the env file as LOG_FILE; every component
# reads it from there.
LOG_FILE = "/var/log/thumbturn.log"
LOG_GROUP = "adm"  # Debian's group for reading /var/log
KEY_BASENAME = "thumbturn_ed25519"

AGENT_UNIT = "thumbturn-agent.service"
GATE_UNIT = "thumbturn-gate.service"
TIMER_UNIT = "thumbturn-off"
LOG_SOCKET_UNIT = "thumbturn-log.socket"
LOG_SERVICE_UNIT = "thumbturn-log@.service"

ASSETS = Path(__file__).resolve().parent / "assets"
HELPER_SCRIPTS = (
    "thumbturn-agent-run",
    "thumbturn-arm",
    "thumbturn-disarm",
    "thumbturn-grant-socket",
    "thumbturn-log",
    "thumbturn-logd",
    "thumbturn-gate-conn",
    "thumbturn-gate-track",
    "thumbturn-tamper-check",
)

NAME_RE = __import__("re").compile(r"^[a-z_][a-z0-9_-]*$")


AUDIT_COMPONENT = "thumbturn-admin"
# Set once the log file is known to exist; until then audit() is a no-op.
_audit_path: str | None = None


def format_audit_line(component: str, message: str, when: float | None = None) -> str:
    stamp = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(when))
    text = str(message).replace("\r", " ").replace("\n", " | ")
    return f"{stamp}: [{component}] {text}\n"


def audit(msg: str) -> None:
    """Append one entry to the audit log. Never raises."""
    if not _audit_path:
        return
    try:
        fd = os.open(_audit_path, os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW)
    except OSError:
        return
    try:
        os.write(fd, format_audit_line(AUDIT_COMPONENT, msg).encode("utf-8", errors="replace"))
    except OSError:
        pass
    finally:
        os.close(fd)


def log(msg: str, audit_it: bool = True) -> None:
    print(msg, flush=True)
    if audit_it:
        audit(msg)


def die(msg: str) -> "NoReturn":  # noqa: F821 - typing aid only
    print(f"error: {msg}", file=sys.stderr, flush=True)
    audit(f"error: {msg}")
    sys.exit(1)


def require_root() -> None:
    if os.geteuid() != 0:
        die("this helper must run as root (via pkexec)")


def need_name(label: str, value: str) -> None:
    if not value or not NAME_RE.match(value) or "$" in value:
        die(f"{label} must be a plain lowercase Linux account name: {value!r}")


def resolve_desktop_user(explicit: str | None) -> str:
    if explicit:
        return explicit
    for var in ("PKEXEC_UID", "SUDO_UID"):
        raw = os.environ.get(var)
        if raw and raw.isdigit():
            try:
                return pwd.getpwuid(int(raw)).pw_name
            except KeyError:
                pass
    if os.geteuid() != 0:
        return pwd.getpwuid(os.getuid()).pw_name
    die("cannot determine the desktop user; pass --desktop-user explicitly")


def account_exists(name: str) -> bool:
    try:
        pwd.getpwnam(name)
        return True
    except KeyError:
        return False


def group_exists(name: str) -> bool:
    try:
        grp.getgrnam(name)
        return True
    except KeyError:
        return False


def key_home(key_user: str) -> str:
    return f"/var/lib/{key_user}"


def priv_dir(key_user: str) -> str:
    return f"{key_home(key_user)}/private"


def priv_key(key_user: str) -> str:
    return f"{priv_dir(key_user)}/{KEY_BASENAME}"


def pub_key(key_user: str) -> str:
    return f"{key_home(key_user)}/{KEY_BASENAME}.pub"


def run_dir(key_user: str) -> str:
    return f"/run/{key_user}"


def agent_sock(key_user: str) -> str:
    return f"{run_dir(key_user)}/agent.sock"


def gate_sock(key_user: str) -> str:
    return f"{run_dir(key_user)}/gate.sock"


def run(argv: list[str], audit_it: bool = True, **kwargs) -> subprocess.CompletedProcess:
    """Run a command; audit it with its exit status (probes pass audit_it=False)."""
    try:
        result = subprocess.run(argv, check=False, **kwargs)
    except OSError as exc:
        if audit_it:
            audit(f"ran: {shlex.join(argv)} (could not start: {exc})")
        raise
    if audit_it:
        audit(f"ran: {shlex.join(argv)} (exit {result.returncode})")
    return result


def nologin_shell() -> str:
    for candidate in ("/usr/sbin/nologin", "/sbin/nologin", "/bin/false"):
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    die("nologin shell not found")


def _install_dir(path: str, mode: int, uid: int, gid: int) -> None:
    os.makedirs(path, mode=mode, exist_ok=True)
    os.chmod(path, mode)
    os.chown(path, uid, gid)
    audit(f"ensured directory {path} ({mode:04o} uid {uid} gid {gid})")


def _write_file(path: Path, content: str, mode: int, uid: int = 0, gid: int = 0) -> bool:
    """Write *content* to *path*. Returns True when the file changed."""
    tmp = path.with_name(path.name + ".thumbturn-tmp")
    tmp.write_text(content, encoding="utf-8")
    os.chmod(tmp, mode)
    if path.exists() and path.read_text(encoding="utf-8", errors="replace") == content:
        tmp.unlink()
        os.chmod(path, mode)
        os.chown(path, uid, gid)
        audit(f"unchanged {path} ({mode:04o} uid {uid} gid {gid})")
        return False
    os.replace(tmp, path)
    os.chown(path, uid, gid)
    audit(f"wrote {path} ({mode:04o} uid {uid} gid {gid})")
    return True


# ---------------------------------------------------------------------------
# Rendering (also used by the test-suite; keep free of side effects)
# ---------------------------------------------------------------------------

def render_env(desktop_user: str, key_user: str, socat: str, ssh_agent: str,
               ssh_add: str, setfacl: str) -> str:
    values = {
        "DESKTOP_USER": desktop_user,
        "KEY_USER": key_user,
        "KEY_HOME": key_home(key_user),
        "PRIV_DIR": priv_dir(key_user),
        "PRIV_KEY": priv_key(key_user),
        "PUB_KEY": pub_key(key_user),
        "RUN_DIR": run_dir(key_user),
        "AGENT_SOCK": agent_sock(key_user),
        "GATE_SOCK": gate_sock(key_user),
        "DEFAULT_ARM_MINUTES": "30",
        "MAX_ARM_MINUTES": "1800",
        "TIMER_UNIT": TIMER_UNIT,
        "AGENT_UNIT": AGENT_UNIT,
        "GATE_UNIT": GATE_UNIT,
        "SSH_AGENT": ssh_agent,
        "SSH_ADD": ssh_add,
        "SOCAT": socat,
        "SETFACL": setfacl,
        "LOCK_FILE": LOCK_FILE,
        "SBIN": SBIN,
        "LOG_FILE": LOG_FILE,
        "LOG_SOCK": LOG_SOCK,
        "THUMBTURN_RUN": THUMBTURN_RUN,
        "THUMBTURN_LIB": THUMBTURN_LIB,
    }
    return "".join(f"{key}={shlex.quote(value)}\n" for key, value in values.items())


def render_agent_unit(key_user: str) -> str:
    template = (ASSETS / "systemd" / "thumbturn-agent.service").read_text(encoding="utf-8")
    return template.replace("@KEY_USER@", key_user).replace("@SBIN@", SBIN)


def render_gate_unit(key_user: str, socat: str) -> str:
    template = (ASSETS / "systemd" / "thumbturn-gate.service").read_text(encoding="utf-8")
    return (
        template.replace("@KEY_USER@", key_user)
        .replace("@SBIN@", SBIN)
        .replace("@SOCAT@", socat)
    )


def render_log_unit(template_name: str, desktop_user: str) -> str:
    template = (ASSETS / "systemd" / template_name).read_text(encoding="utf-8")
    return (
        template.replace("@DESKTOP_USER@", desktop_user)
        .replace("@SBIN@", SBIN)
        .replace("@LOG_FILE@", log_file_path())
    )


def render_polkit_rules(desktop_user: str) -> str:
    template = (ASSETS / "polkit" / "thumbturn.rules").read_text(encoding="utf-8")
    return template.replace("@DESKTOP_USER@", desktop_user)


def render_polkit_policy() -> str:
    return (ASSETS / "polkit" / "thumbturn.policy").read_text(encoding="utf-8")


def agent_ready(key_user: str) -> bool:
    sock = agent_sock(key_user)
    if not os.path.exists(sock):
        return False
    env = dict(os.environ, SSH_AUTH_SOCK=sock)
    proc = run(["ssh-add", "-l"], audit_it=False,
               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env)
    return proc.returncode == 0


def wait_for_agent(key_user: str, attempts: int = 50) -> bool:
    for _ in range(attempts):
        if agent_ready(key_user):
            audit(f"agent for {key_user} answers and has the key loaded")
            return True
        time.sleep(0.2)
    audit(f"agent for {key_user} did not answer with the key loaded")
    return False


def _journal_tail(unit: str, lines: int = 20) -> str:
    try:
        proc = run(
            ["journalctl", "-u", unit, "-n", str(lines), "--no-pager"],
            audit_it=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        return (proc.stdout or "").strip()
    except OSError as exc:
        return f"(journalctl failed: {exc})"


def _restore_gate_after_agent_restart(
    key_user: str, desktop_user: str, restart_gate: bool
) -> None:
    """Re-open the gate after the agent was restarted (socket was recreated).

    The RUN_DIR ACL is re-applied because the agent's RuntimeDirectory is
    recreated empty. Dies if the gate cannot be made active again.
    """
    setfacl = shutil.which("setfacl")
    if setfacl and os.path.isdir(run_dir(key_user)):
        run([setfacl, "-m", f"u:{desktop_user}:x", run_dir(key_user)])
    if restart_gate:
        _systemctl("restart", GATE_UNIT)
    if not _is_active(GATE_UNIT):
        die("failed to restore the open gate")
    log("gate was open and is open again")


def _read_env_var(env_file: Path, key: str) -> str | None:
    try:
        for line in env_file.read_text(encoding="utf-8").splitlines():
            if line.startswith(key + "="):
                return line.split("=", 1)[1].strip().strip("'\"")
    except OSError:
        pass
    return None


# ---------------------------------------------------------------------------
# Audit log file
# ---------------------------------------------------------------------------

def log_file_path() -> str:
    """LOG_FILE from the env file once it exists, else the default."""
    value = _read_env_var(Path(ENV_FILE), "LOG_FILE")
    if value and os.path.isabs(value) and "\n" not in value:
        return value
    return LOG_FILE


def log_acl_entries(desktop_user: str, key_user: str | None) -> list[str]:
    """ACL for the log file: the desktop user reads it (their entries go
    through thumbturn-log.socket, so nothing they run can forge another
    component's lines); the gate relay (key user) appends. The append-only
    flag set by ensure_log_file means no one can rewrite or truncate it."""
    entries = [f"u:{desktop_user}:r"]
    if key_user and key_user != desktop_user and account_exists(key_user):
        entries.append(f"u:{key_user}:w")
    return entries


def ensure_log_file(desktop_user: str, key_user: str | None) -> str | None:
    """Create or repair the audit log: 0640 root:adm plus ACL entries,
    then chattr +a (append-only; root has to clear it to edit or delete).
    Returns the path, or None when it cannot be used. Never dies."""
    global _audit_path
    path = log_file_path()
    parent = os.path.dirname(path)
    try:
        os.makedirs(parent, mode=0o755, exist_ok=True)
    except OSError as exc:
        log(f"warning: cannot create {parent} for the audit log: {exc}", audit_it=False)
        return None
    chattr = shutil.which("chattr")
    existed = os.path.lexists(path)
    if existed and chattr:
        # Attributes and ACLs of an append-only file cannot be changed.
        run([chattr, "-a", path], audit_it=False,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o640)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                log(f"warning: {path} is not a regular file; audit log disabled", audit_it=False)
                return None
            try:
                gid = grp.getgrnam(LOG_GROUP).gr_gid
            except KeyError:
                gid = 0
            os.fchown(fd, 0, gid)
            os.fchmod(fd, 0o640)
        finally:
            os.close(fd)
    except OSError as exc:
        log(f"warning: cannot open the audit log {path}: {exc}", audit_it=False)
        return None
    _audit_path = path

    notes = []
    setfacl = shutil.which("setfacl")
    if setfacl:
        entries = log_acl_entries(desktop_user, key_user)
        run([setfacl, "-b", path], audit_it=False, stderr=subprocess.DEVNULL)
        acl = run([setfacl, "-m", ",".join(entries), path], audit_it=False,
                  stderr=subprocess.DEVNULL)
        if acl.returncode == 0:
            notes.append("ACL " + ",".join(entries))
        else:
            notes.append("ACL could not be set; only root can write to it")
    else:
        notes.append("setfacl not installed yet; only root can write to it")
    if chattr:
        flag = run([chattr, "+a", path], audit_it=False,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        notes.append("append-only" if flag.returncode == 0
                     else "append-only flag not supported here")
    else:
        notes.append("chattr not found; not append-only")
    audit(f"{'repaired' if existed else 'created'} audit log {path} "
          f"(0640 root:{LOG_GROUP}; {'; '.join(notes)})")
    return path


def _caller() -> str:
    for var, how in (("PKEXEC_UID", "pkexec"), ("SUDO_UID", "sudo")):
        raw = os.environ.get(var)
        if raw and raw.isdigit():
            try:
                name = pwd.getpwuid(int(raw)).pw_name
            except KeyError:
                name = "?"
            return f"uid {raw} ({name}) via {how}"
    return f"uid {os.getuid()}"


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------

def cmd_create_account(key_user: str, desktop_user: str) -> int:
    need_name("KEY_USER", key_user)
    need_name("DESKTOP_USER", desktop_user)
    if key_user == desktop_user:
        die("KEY_USER and DESKTOP_USER must differ")

    if Path(ENV_FILE).is_file():
        old_key = _read_env_var(Path(ENV_FILE), "KEY_USER")
        if old_key and old_key != key_user:
            log(f"warning: KEY_USER changed from {old_key} to {key_user}.")
            log(f"warning: the old account, key and {old_key}-agent service were left in place.")

    nologin = nologin_shell()
    if not group_exists(key_user):
        result = run(["groupadd", "--system", key_user])
        if result.returncode != 0:
            die(f"groupadd --system {key_user} failed")
        log(f"created system group {key_user}")

    if not account_exists(key_user):
        result = run([
            "useradd", "--system",
            "--gid", key_user,
            "--home-dir", key_home(key_user),
            "--create-home",
            "--shell", nologin,
            key_user,
        ])
        if result.returncode != 0:
            die(f"useradd for {key_user} failed")
        log(f"created system account {key_user}")
    else:
        result = run(["usermod", "--shell", nologin, key_user])
        if result.returncode != 0:
            die(f"usermod --shell for {key_user} failed")
        log(f"account {key_user} already exists; shell set to {nologin}")

    run(["passwd", "-l", key_user], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    uid = pwd.getpwnam(key_user).pw_uid
    gid = grp.getgrnam(key_user).gr_gid
    _install_dir(key_home(key_user), 0o755, uid, gid)
    _install_dir(priv_dir(key_user), 0o700, uid, gid)
    log(f"home {key_home(key_user)} 0755, private dir {priv_dir(key_user)} 0700")
    return 0


def cmd_install_packages(_key_user: str, _desktop_user: str) -> int:
    missing = [cmd for cmd in ("socat", "setfacl", "ssh-keygen", "ssh-agent", "ssh-add", "systemctl", "pkexec")
               if shutil.which(cmd) is None]
    if not missing:
        log("all required packages are already installed")
        return 0
    env = dict(os.environ, DEBIAN_FRONTEND="noninteractive")
    if shutil.which("apt-get"):
        # pkexec is a separate binary package on Debian 13/Ubuntu; verified with
        # apt-cache policy pkexec (policykit-1 source).
        argv = ["apt-get", "install", "-y", "socat", "acl", "openssh-client", "pkexec"]
    elif shutil.which("dnf"):
        # Fedora/RHEL: pkexec ships inside the polkit package.
        argv = ["dnf", "install", "-y", "socat", "acl", "openssh-clients", "polkit"]
    elif shutil.which("pacman"):
        # Arch: pkexec ships inside the polkit package.
        argv = ["pacman", "-Sy", "--noconfirm", "socat", "acl", "openssh", "polkit"]
    elif shutil.which("zypper"):
        # openSUSE: pkexec ships inside the polkit package.
        argv = ["zypper", "--non-interactive", "install", "socat", "acl", "openssh", "polkit"]
    else:
        # No supported package manager: name the needed pieces verbatim.
        die("install these packages, then retry: socat acl openssh-client pkexec "
            "(or your distro's polkit package, which ships pkexec on Fedora/Arch/openSUSE)")
    log("+ " + " ".join(argv))
    result = run(argv, env=env)
    if result.returncode != 0:
        die(f"package installation failed (exit {result.returncode})")
    return 0


def cmd_install_scripts(key_user: str, desktop_user: str) -> int:
    need_name("KEY_USER", key_user)
    need_name("DESKTOP_USER", desktop_user)
    socat = shutil.which("socat")
    ssh_agent = shutil.which("ssh-agent")
    ssh_add = shutil.which("ssh-add")
    setfacl = shutil.which("setfacl")
    ssh_keygen = shutil.which("ssh-keygen")
    missing = [name for name, path in
               (("socat", socat), ("ssh-agent", ssh_agent), ("ssh-add", ssh_add), ("setfacl", setfacl))
               if not path]
    if missing:
        die(f"missing commands: {', '.join(missing)}; run the Install packages step first")
    _ = ssh_keygen  # used by create-key; just sanity-checked above if present

    env_content = render_env(desktop_user, key_user, socat, ssh_agent, ssh_add, setfacl)
    _write_file(Path(ENV_FILE), env_content, 0o644, 0, 0)
    log(f"wrote {ENV_FILE} (0644 root:root)")

    os.makedirs(SBIN, exist_ok=True)
    for script in HELPER_SCRIPTS:
        source = ASSETS / "scripts" / script
        if not source.is_file():
            die(f"bundled script missing: {source}")
        dest = Path(SBIN) / script
        content = source.read_text(encoding="utf-8")
        changed = _write_file(dest, content, 0o755, 0, 0)
        log(f"{'installed' if changed else 'unchanged'} {dest} (0755 root:root)")

    if Path(POLKIT_ACTIONS_DIR).is_dir():
        _write_file(
            Path(POLKIT_ACTIONS_DIR) / "thumbturn.policy",
            render_polkit_policy(),
            0o644, 0, 0,
        )
        log(f"installed {POLKIT_ACTIONS_DIR}/thumbturn.policy")
    else:
        log(f"warning: {POLKIT_ACTIONS_DIR} does not exist; polkit policy not installed")

    if Path(POLKIT_RULES_DIR).is_dir():
        _write_file(
            Path(POLKIT_RULES_DIR) / "thumbturn.rules",
            render_polkit_rules(desktop_user),
            0o644, 0, 0,
        )
        log(f"installed {POLKIT_RULES_DIR}/thumbturn.rules (desktop user: {desktop_user})")
    else:
        log(f"warning: {POLKIT_RULES_DIR} does not exist; polkit rules not installed")
    return 0


_SYSTEMCTL_QUERIES = {"is-active", "is-enabled", "is-failed", "status", "show"}


def _systemctl(*args: str) -> subprocess.CompletedProcess:
    # Queries are not actions; everything else is audited.
    audit_it = not (args and args[0] in _SYSTEMCTL_QUERIES)
    return run(["systemctl", *args], audit_it=audit_it, capture_output=True, text=True)


def _is_active(unit: str) -> bool:
    proc = _systemctl("is-active", unit)
    return (proc.stdout or "").strip() == "active"


def _is_enabled_state(unit: str) -> str:
    proc = _systemctl("is-enabled", unit)
    return (proc.stdout or "").strip()


def cmd_install_systemd(key_user: str, desktop_user: str) -> int:
    need_name("KEY_USER", key_user)
    need_name("DESKTOP_USER", desktop_user)
    socat = shutil.which("socat")
    if not socat:
        die("socat is not installed; run the Install packages step first")

    agent_content = render_agent_unit(key_user)
    gate_content = render_gate_unit(key_user, socat)

    agent_path = Path(SYSTEMD_DIR) / AGENT_UNIT
    gate_path = Path(SYSTEMD_DIR) / GATE_UNIT
    agent_changed = _write_file(agent_path, agent_content, 0o644, 0, 0)
    gate_changed = _write_file(gate_path, gate_content, 0o644, 0, 0)
    log(f"{'wrote' if agent_changed else 'unchanged'} {agent_path}")
    log(f"{'wrote' if gate_changed else 'unchanged'} {gate_path}")
    log_changed = False
    for unit in (LOG_SOCKET_UNIT, LOG_SERVICE_UNIT):
        path = Path(SYSTEMD_DIR) / unit
        changed = _write_file(path, render_log_unit(unit, desktop_user), 0o644, 0, 0)
        log_changed = log_changed or changed
        log(f"{'wrote' if changed else 'unchanged'} {path}")

    if _systemctl("daemon-reload").returncode != 0:
        die("systemctl daemon-reload failed")
    if _systemctl("enable", AGENT_UNIT).returncode != 0:
        die(f"systemctl enable {AGENT_UNIT} failed")
    _systemctl("disable", GATE_UNIT)  # must stay disabled; failure is fine
    log(f"{AGENT_UNIT} enabled, {GATE_UNIT} disabled")
    # The desktop user's audit entries go through this socket.
    if log_changed:
        _systemctl("stop", LOG_SOCKET_UNIT)
    if _systemctl("enable", "--now", LOG_SOCKET_UNIT).returncode != 0:
        die(f"systemctl enable --now {LOG_SOCKET_UNIT} failed")
    log(f"{LOG_SOCKET_UNIT} enabled and listening on {LOG_SOCK}")

    gate_was_active = _is_active(GATE_UNIT)

    key_exists = os.path.isfile(priv_key(key_user))
    restarted = False
    if not key_exists:
        # The agent cannot load a key that does not exist yet; starting it
        # now would only produce a restart loop and a spurious failure.
        log(f"private key {priv_key(key_user)} does not exist yet; "
            "skipping the agent start check")
        log("the create-key step will create the key, then start and verify the agent")
    else:
        if agent_changed or not _is_active(AGENT_UNIT) or not agent_ready(key_user):
            # Restarting the agent destroys /run/<key_user>; stop the gate first
            # so it is not left holding a deleted socket.
            _systemctl("stop", GATE_UNIT)
            result = _systemctl("restart", AGENT_UNIT)
            if result.returncode != 0:
                tail = _journal_tail(AGENT_UNIT)
                log(tail, audit_it=False)
                die(f"systemctl restart {AGENT_UNIT} failed")
            restarted = True
            log(f"restarted {AGENT_UNIT}")
        else:
            log(f"{AGENT_UNIT} is active and healthy; not restarting")

        if not wait_for_agent(key_user):
            tail = _journal_tail(AGENT_UNIT)
            log(tail, audit_it=False)
            die("agent did not load the key")

    # Fail closed: the desktop user must not be able to talk to the real
    # agent socket, whether the gate is open or not.
    sock = agent_sock(key_user)
    try:
        probe = run(
            ["runuser", "-u", desktop_user, "--", "env", f"SSH_AUTH_SOCK={sock}", "ssh-add", "-l"],
            audit_it=False,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    except OSError as exc:
        die(f"cannot verify desktop-user isolation (runuser failed: {exc})")
    if probe.returncode == 0:
        die(f"{desktop_user} can talk to the real agent socket; refusing to continue")
    log(f"isolation check passed: {desktop_user} cannot use the real agent socket "
        f"(ssh-add -l as {desktop_user} exited {probe.returncode}, as required)")

    if gate_was_active:
        _restore_gate_after_agent_restart(key_user, desktop_user, restarted or gate_changed)
    else:
        _systemctl("stop", GATE_UNIT)
        sock_path = Path(gate_sock(key_user))
        try:
            sock_path.unlink(missing_ok=True)
            audit(f"removed {sock_path} (if it existed)")
        except OSError:
            pass
        rundir = Path(run_dir(key_user))
        if rundir.is_dir():
            setfacl = shutil.which("setfacl")
            if setfacl:
                run([setfacl, "-b", str(rundir)])
            os.chmod(rundir, 0o700)
            uid = pwd.getpwnam(key_user).pw_uid
            gid = grp.getgrnam(key_user).gr_gid
            os.chown(rundir, uid, gid)
            audit(f"reset {rundir} to 0700 {key_user}:{key_user}, no ACL")
        log("gate is closed (default)")
    return 0


def cmd_create_key(key_user: str, desktop_user: str) -> int:
    need_name("KEY_USER", key_user)
    need_name("DESKTOP_USER", desktop_user)
    if not account_exists(key_user):
        die(f"account {key_user} does not exist yet; run the Create account step first")

    uid = pwd.getpwnam(key_user).pw_uid
    gid = grp.getgrnam(key_user).gr_gid
    _install_dir(key_home(key_user), 0o755, uid, gid)
    _install_dir(priv_dir(key_user), 0o700, uid, gid)

    priv = Path(priv_key(key_user))
    priv_pub_in_dir = Path(str(priv) + ".pub")  # <priv>.pub, next to the private key
    ssh_keygen = shutil.which("ssh-keygen")
    if not ssh_keygen:
        die("ssh-keygen is not installed; run the Install packages step first")

    created = False
    if not priv.is_file() or priv.stat().st_size == 0:
        comment = f"{key_user}-gate@{socket.gethostname()}"
        result = run(
            ["runuser", "-u", key_user, "--", ssh_keygen,
             "-q", "-t", "ed25519", "-N", "", "-C", comment, "-f", str(priv)],
        )
        if result.returncode != 0:
            die("ssh-keygen failed")
        created = True
        log(f"created a new private key: {priv}")
        log("destinations do not trust it until you install the public key")
    else:
        log(f"private key already exists, keeping it: {priv}")

    if not priv_pub_in_dir.is_file():
        log("public half missing; deriving it from the private key")
        result = run(
            ["runuser", "-u", key_user, "--", "ssh-keygen", "-y", "-f", str(priv)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        if result.returncode != 0 or not result.stdout:
            die("could not derive the public key from the private key")
        priv_pub_in_dir.write_bytes(result.stdout)
        os.chmod(priv_pub_in_dir, 0o644)
        os.chown(priv_pub_in_dir, uid, gid)
        audit(f"wrote {priv_pub_in_dir} (derived public key)")

    os.chown(priv, uid, gid)
    os.chmod(priv, 0o600)
    os.chmod(priv_pub_in_dir, 0o644)
    os.chown(priv_pub_in_dir, uid, gid)
    log(f"set {priv} to 0600 and {priv_pub_in_dir} to 0644, owner {key_user}")

    # Public half outside the locked directory, so ssh can read it.
    pub_dest = Path(pub_key(key_user))
    shutil.copyfile(priv_pub_in_dir, pub_dest)
    os.chmod(pub_dest, 0o644)
    os.chown(pub_dest, uid, gid)
    os.chmod(key_home(key_user), 0o755)
    os.chmod(priv_dir(key_user), 0o700)
    log(f"installed public key at {pub_dest} (0644)")

    # Fail closed if the permission model is not actually true.
    # Probes: a non-zero exit is the wanted answer for the first two, so
    # they are logged by outcome below, not as bare "ran: ... (exit 1)".
    deny = run(["runuser", "-u", desktop_user, "--", "test", "-r", str(priv)], audit_it=False)
    if deny.returncode == 0:
        die(f"{desktop_user} can read the private key; refusing to continue")
    deny_dir = run(["runuser", "-u", desktop_user, "--", "test", "-x", priv_dir(key_user)],
                   audit_it=False)
    if deny_dir.returncode == 0:
        die(f"{desktop_user} can enter the private key directory; refusing to continue")
    allow = run(["runuser", "-u", desktop_user, "--", "test", "-r", str(pub_dest)], audit_it=False)
    if allow.returncode != 0:
        die(f"{desktop_user} cannot read {pub_dest}")
    log(f"permission checks passed: {desktop_user} cannot read the private key or enter "
        f"{priv_dir(key_user)}, and can read {pub_dest}")

    # Start (or restart) the agent now that the key is in place. If the
    # units were installed before the key existed, the agent either never
    # started or is sitting in a failed state; a restart fixes both.
    unit_path = Path(SYSTEMD_DIR) / AGENT_UNIT
    if not unit_path.exists():
        log(f"{unit_path} is not installed yet; "
            "the agent will start when the Install systemd units step is run")
        return 0
    gate_was_active = _is_active(GATE_UNIT)
    if gate_was_active:
        # The agent restart recreates /run/<key_user>; stop the gate first.
        _systemctl("stop", GATE_UNIT)
    _systemctl("reset-failed", AGENT_UNIT)
    result = _systemctl("restart", AGENT_UNIT)
    if result.returncode != 0:
        tail = _journal_tail(AGENT_UNIT)
        log(tail, audit_it=False)
        die(f"systemctl restart {AGENT_UNIT} failed")
    if not wait_for_agent(key_user):
        tail = _journal_tail(AGENT_UNIT)
        log(tail, audit_it=False)
        die(f"{AGENT_UNIT} did not become active; see the journal above")
    log(f"{AGENT_UNIT} is active and the key is loaded")
    if gate_was_active:
        _restore_gate_after_agent_restart(key_user, desktop_user, restart_gate=True)
    return 0


def cmd_ensure_log(key_user: str, desktop_user: str) -> int:
    # main() has already created or repaired it; this only reports.
    if _audit_path is None:
        die("the audit log could not be created")
    log(f"audit log ready: {_audit_path}")
    return 0


COMMANDS = {
    "create-account": cmd_create_account,
    "install-packages": cmd_install_packages,
    "install-scripts": cmd_install_scripts,
    "install-systemd": cmd_install_systemd,
    "create-key": cmd_create_key,
    "ensure-log": cmd_ensure_log,
}


def main(argv: list[str] | None = None) -> int:
    global _audit_path
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=list(COMMANDS))
    parser.add_argument("--keyuser", default="ssh-for-ai")
    parser.add_argument("--desktop-user", default=None)
    args = parser.parse_args(argv)

    require_root()
    # Log into an existing file right away, so a refused invocation is
    # recorded too; ensure_log_file() below creates or repairs it.
    # Only as root: the real helper always is (require_root), so a non-root
    # run (the unit tests) never writes to the system's audit log.
    existing = log_file_path()
    if os.geteuid() == 0 and os.path.isfile(existing) and not os.path.islink(existing):
        _audit_path = existing
    caller = _caller()
    key_user = args.keyuser
    need_name("KEY_USER", key_user)
    desktop_user = resolve_desktop_user(args.desktop_user)
    need_name("DESKTOP_USER", desktop_user)
    if key_user == desktop_user:
        die("KEY_USER and DESKTOP_USER must differ")

    if args.command == "ensure-log":
        # bootstrap.sh does not know the key account; use the installed one.
        installed = _read_env_var(Path(ENV_FILE), "KEY_USER")
        if installed and NAME_RE.match(installed):
            key_user = installed
    ensure_log_file(desktop_user, key_user)
    audit(f"started: {args.command} (key user {key_user}, desktop user {desktop_user}, "
          f"requested by {caller})")
    try:
        rc = COMMANDS[args.command](key_user, desktop_user)
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 1
        audit(f"exited: {args.command} failed (status {code})")
        raise
    except BaseException as exc:
        audit(f"exited: {args.command} crashed: {exc!r}")
        raise
    if rc == 0 and args.command in ("create-account", "install-packages"):
        # The key account or setfacl may exist now: give the log its ACL.
        ensure_log_file(desktop_user, key_user)
    audit(f"finished: {args.command} (status {rc})")
    return rc


if __name__ == "__main__":
    sys.exit(main())
