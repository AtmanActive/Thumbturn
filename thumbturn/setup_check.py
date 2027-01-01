"""Unprivileged checks for the six setup steps.

Each check returns a :class:`CheckResult`. Nothing here needs root; all
privileged fixes live in admin.py behind pkexec. Checks are pure with
respect to the system except for read-only probes (stat, os.access,
``systemctl is-enabled``). Path and command dependencies are
injectable so tests can run against temporary directories.
"""

from __future__ import annotations

import hashlib
import os
import pwd
import shutil
import stat
import subprocess
from dataclasses import dataclass
from pathlib import Path

from . import desktop, paths


@dataclass
class CheckResult:
    key: str
    title: str
    ok: bool
    detail: str
    action_label: str = ""


def _sha256(path: Path) -> str | None:
    try:
        digest = hashlib.sha256()
        with path.open("rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                digest.update(chunk)
        return digest.hexdigest()
    except OSError:
        return None


def _helper_copy_differs(helper_dir: Path, rel: str, source: Path) -> bool:
    """True when the Setup helper's own copy of an asset (assets/<rel> in
    helper_dir) is not the app's copy: the helper would install the old
    file again. False when there is no helper to ask."""
    try:
        if not helper_dir.is_dir():
            return False
    except OSError:
        return False
    src_hash = _sha256(source)
    return src_hash is not None and _sha256(helper_dir / "assets" / rel) != src_hash


def _helper_stale_problem(helper_dir: Path, names: list[str], button: str) -> str:
    return (f"{', '.join(names)}: the Setup helper's own copy in {helper_dir} is older than "
            f"this app, so {button} would install the old version again. Run "
            "'sudo ./bootstrap.sh' from this app's folder (or upgrade the thumbturn package), "
            f"then click {button}")


def check_account(key_user: str) -> CheckResult:
    title = f"Linux account '{key_user}' exists"
    try:
        entry = pwd.getpwnam(key_user)
    except KeyError:
        return CheckResult(
            "account",
            title,
            False,
            f"account '{key_user}' does not exist yet",
            "Create account",
        )
    shell = entry.pw_shell or ""
    problems = []
    if entry.pw_uid == 0:
        problems.append("uid is 0 (must not be root)")
    if os.path.basename(shell) != "nologin":
        problems.append(f"shell is {shell!r}, expected nologin")
    if problems:
        return CheckResult("account", title, False, "; ".join(problems), "Repair account")
    return CheckResult(
        "account",
        title,
        True,
        f"uid {entry.pw_uid}, shell {shell}, home {entry.pw_dir}",
    )


REQUIRED_COMMANDS = {
    "socat": "socat",
    "setfacl": "acl",
    "ssh-keygen": "openssh-client",
    "ssh-agent": "openssh-client",
    "ssh-add": "openssh-client",
    "systemctl": "systemd",
    # On Debian 13 (trixie) pkexec is its own binary package (source:
    # policykit-1), separate from polkitd — verified with `apt-cache policy pkexec`.
    "pkexec": "pkexec",
}


def check_packages(which=shutil.which) -> CheckResult:
    title = "Required packages installed"
    missing = [cmd for cmd in REQUIRED_COMMANDS if which(cmd) is None]
    if missing:
        pkgs = sorted({REQUIRED_COMMANDS[c] for c in missing})
        detail = f"missing commands: {', '.join(missing)} (packages: {', '.join(pkgs)})"
        if "pkexec" in missing:
            detail += "; pkexec (package: pkexec) is required for privileged actions (arm/disarm)"
        return CheckResult(
            "packages",
            title,
            False,
            detail,
            "Install packages",
        )
    return CheckResult("packages", title, True, "all commands found")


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
LOG_UNITS = ("thumbturn-log.socket", "thumbturn-log@.service")

DEFAULT_LOG_FILE = "/var/log/thumbturn.log"


def env_value(env_path: Path, key: str) -> str | None:
    """Value of KEY=... in the env file (shell-quoted), or None."""
    import shlex

    try:
        text = env_path.read_text(encoding="utf-8")
    except OSError:
        return None
    value = None
    for line in text.splitlines():
        if line.startswith(key + "="):
            try:
                parts = shlex.split(line.split("=", 1)[1])
            except ValueError:
                continue
            value = parts[0] if parts else ""
    return value


def check_scripts(
    sbin_dir: str | os.PathLike | None = None,
    env_file: str | os.PathLike | None = None,
    polkit_actions_dir: str | os.PathLike | None = None,
    polkit_rules_dir: str | os.PathLike | None = None,
    assets_dir: Path | None = None,
    key_user: str | None = None,
    desktop_user: str | None = None,
    helper_dir: str | os.PathLike | None = None,
) -> CheckResult:
    title = "Helper scripts, env file and polkit rules installed"
    sbin = Path(sbin_dir) if sbin_dir else Path(paths.SBIN)
    env_path = Path(env_file) if env_file else Path(paths.ENV_FILE)
    actions_dir = Path(polkit_actions_dir) if polkit_actions_dir else Path(paths.POLKIT_ACTIONS_DIR)
    rules_dir = Path(polkit_rules_dir) if polkit_rules_dir else Path(paths.POLKIT_RULES_DIR)
    assets = Path(assets_dir) if assets_dir else paths.ASSETS_DIR
    helper = Path(helper_dir) if helper_dir else Path(paths.HELPER_LIB)
    problems: list[str] = []
    notes: list[str] = []
    helper_stale: list[str] = []

    for script in HELPER_SCRIPTS:
        installed = sbin / script
        source = assets / "scripts" / script
        try:
            installed_is_file = installed.is_file()
        except OSError as exc:
            problems.append(f"{installed}: {exc}")
            continue
        if not installed_is_file:
            problems.append(f"{installed} missing")
            continue
        if not os.access(installed, os.X_OK):
            problems.append(f"{installed} is not executable")
        src_hash = _sha256(source)
        dst_hash = _sha256(installed)
        if src_hash is None or dst_hash is None:
            problems.append(f"{installed}: cannot hash (missing source?)")
        elif src_hash != dst_hash:
            problems.append(f"{installed} differs from the bundled copy (stale)")
            if _helper_copy_differs(helper, f"scripts/{script}", source):
                helper_stale.append(script)
    if helper_stale:
        # First: it is the one thing the Install scripts button cannot fix.
        problems.insert(0, _helper_stale_problem(helper, helper_stale, "Install scripts"))

    try:
        env_ok = env_path.is_file()
    except OSError:
        env_ok = False
    if not env_ok:
        problems.append(f"{env_path} missing")
    else:
        log_file = env_value(env_path, "LOG_FILE")
        if not log_file:
            problems.append(f"{env_path} has no LOG_FILE (written by an older version)")
        else:
            # The root helper creates it with an ACL that lets this user read
            # it, not write to it: their entries go through thumbturn-log.socket.
            log_path = Path(log_file)
            if not log_path.is_file():
                problems.append(f"audit log {log_path} missing")
            elif not os.access(log_path, os.R_OK):
                problems.append(f"audit log {log_path} is not readable by this user")
            elif os.access(log_path, os.W_OK) and os.geteuid() != 0:
                problems.append(f"audit log {log_path} is writable by this user "
                                "(set up by an older version)")

    policy_path = actions_dir / "thumbturn.policy"
    try:
        policy_ok = policy_path.is_file()
    except OSError:
        policy_ok = False
    if not policy_ok:
        problems.append(f"{policy_path} missing")

    # Debian ships /etc/polkit-1/rules.d mode 0750 root:polkitd, so the
    # desktop user usually cannot even stat the rules file. That is
    # expected, not a failure — the helper (run as root) writes it.
    rules_path = rules_dir / "thumbturn.rules"
    try:
        os.stat(rules_path)
    except PermissionError:
        notes.append(f"{rules_path}: not readable by this user (expected on Debian)")
    except FileNotFoundError:
        problems.append(f"{rules_path} missing")
    except OSError as exc:
        problems.append(f"{rules_path}: {exc}")
    else:
        try:
            text = rules_path.read_text(encoding="utf-8")
            wanted = desktop_user or desktop.current_username()
            if wanted and wanted not in text:
                problems.append(f"{rules_path} does not mention desktop user {wanted}")
        except OSError:
            notes.append(f"{rules_path}: not readable by this user; cannot verify contents")

    if problems:
        return CheckResult("scripts", title, False, "; ".join(problems), "Install scripts")
    detail = "scripts, env file, audit log and polkit files are current"
    if notes:
        detail += "; " + "; ".join(notes)
    return CheckResult("scripts", title, True, detail)


def _read_unit(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8")
    except OSError:
        return None


def render_unit(template_name: str, key_user: str, assets_dir: Path | None = None,
                desktop_user: str | None = None, log_file: str | None = None) -> str:
    assets = Path(assets_dir) if assets_dir else paths.ASSETS_DIR
    template = (assets / "systemd" / template_name).read_text(encoding="utf-8")
    rendered = template.replace("@KEY_USER@", key_user).replace("@SBIN@", paths.SBIN)
    rendered = rendered.replace("@DESKTOP_USER@", desktop_user or desktop.current_username() or "")
    rendered = rendered.replace(
        "@LOG_FILE@",
        log_file or env_value(Path(paths.ENV_FILE), "LOG_FILE") or DEFAULT_LOG_FILE)
    # The gate unit needs the socat location; resolve it lazily so checks
    # can run on machines without socat by falling back to the template value.
    socat = shutil.which("socat") or "/usr/bin/socat"
    rendered = rendered.replace("@SOCAT@", socat)
    return rendered


def check_systemd(
    key_user: str,
    systemd_dir: str | os.PathLike | None = None,
    runner=subprocess.run,
    assets_dir: Path | None = None,
    desktop_user: str | None = None,
    log_file: str | None = None,
    helper_dir: str | os.PathLike | None = None,
) -> CheckResult:
    title = "systemd units installed and agent enabled"
    sd = Path(systemd_dir) if systemd_dir else Path(paths.SYSTEMD_DIR)
    helper = Path(helper_dir) if helper_dir else Path(paths.HELPER_LIB)
    assets = Path(assets_dir) if assets_dir else paths.ASSETS_DIR
    problems: list[str] = []
    helper_stale: list[str] = []

    for unit in ("thumbturn-agent.service", "thumbturn-gate.service", *LOG_UNITS):
        installed = sd / unit
        content = _read_unit(installed)
        if content is None:
            problems.append(f"{installed} missing")
            continue
        expected = render_unit(unit, key_user, assets_dir, desktop_user, log_file)
        if content != expected:
            problems.append(f"{installed} differs from the bundled template")
            if _helper_copy_differs(helper, f"systemd/{unit}", assets / "systemd" / unit):
                helper_stale.append(unit)
    if helper_stale:
        problems.insert(0, _helper_stale_problem(helper, helper_stale, "Install systemd units"))

    def _systemctl(*args: str) -> str:
        try:
            proc = runner(
                ["systemctl", *args],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                timeout=15,
            )
            return (proc.stdout or "").strip()
        except Exception:
            return "unknown"

    agent_state = _systemctl("is-enabled", f"{paths.AGENT_UNIT}.service")
    if agent_state not in ("enabled", "enabled-runtime", "linked", "linked-runtime"):
        problems.append(f"thumbturn-agent.service is not enabled (is-enabled: {agent_state or 'unknown'})")
    gate_state = _systemctl("is-enabled", f"{paths.GATE_UNIT}.service")
    # "static" is what systemd reports for the gate unit: it deliberately has
    # no [Install] section, so it can never be enabled at boot.
    if gate_state not in ("disabled", "masked", "masked-runtime", "static"):
        problems.append(f"thumbturn-gate.service must not be boot-enabled (is-enabled: {gate_state or 'unknown'})")
    log_state = _systemctl("is-enabled", LOG_UNITS[0])
    if log_state not in ("enabled", "enabled-runtime"):
        problems.append(f"{LOG_UNITS[0]} is not enabled (is-enabled: {log_state or 'unknown'})")

    if problems:
        return CheckResult("systemd", title, False, "; ".join(problems), "Install systemd units")
    return CheckResult("systemd", title, True,
                       "units current, agent and log socket enabled, gate not boot-enabled")


def check_private_key(
    key_user: str,
    key_home: str | None = None,
    access=os.access,
    stat_func=os.stat,
) -> CheckResult:
    title = "Private key present, locked away from your account"
    home = Path(key_home) if key_home else Path(paths.key_home(key_user))
    priv_dir = home / "private"
    key = priv_dir / paths.KEY_BASENAME
    problems: list[str] = []
    notes: list[str] = []

    # The private directory itself can be stat'ed through a 0755 parent even
    # for the desktop user. Its 0700 mode is the real lock.
    try:
        dir_st = stat_func(priv_dir)
    except FileNotFoundError:
        return CheckResult("private_key", title, False, f"{priv_dir} does not exist", "Create key")
    except PermissionError:
        # Cannot even see the directory: parent must be locked down too.
        notes.append(f"{priv_dir} not visible to this user (parent denies access)")
    except OSError as exc:
        problems.append(f"{priv_dir}: {exc}")
    else:
        dmode = stat.S_IMODE(dir_st.st_mode)
        if dmode != 0o700:
            problems.append(f"{priv_dir} mode {dmode:04o}, expected 0700")
        expected_uid = _uid_of_name(key_user)
        if expected_uid is not None and dir_st.st_uid != expected_uid:
            problems.append(f"{priv_dir} owned by uid {dir_st.st_uid}, expected {expected_uid} ({key_user})")

    # The key file sits inside a 0700 directory, so the desktop user will
    # normally get EACCES here — which is exactly what we want.
    try:
        key_st = stat_func(key)
    except PermissionError:
        notes.append("private key not accessible to this user (as expected)")
    except FileNotFoundError:
        problems.append(f"{key} does not exist")
    except OSError as exc:
        problems.append(f"{key}: {exc}")
    else:
        expected_uid = _uid_of_name(key_user)
        if expected_uid is not None and key_st.st_uid != expected_uid:
            problems.append(f"owner uid {key_st.st_uid}, expected {expected_uid} ({key_user})")
        mode = stat.S_IMODE(key_st.st_mode)
        if mode != 0o600:
            problems.append(f"mode {mode:04o}, expected 0600")
        try:
            if access(str(key), os.R_OK):
                problems.append("the private key is readable by this (desktop) user")
        except Exception as exc:  # pragma: no cover - exotic filesystems
            problems.append(f"readability probe failed: {exc}")

    if problems:
        return CheckResult("private_key", title, False, "; ".join(problems), "Create key")
    detail = "; ".join(notes) if notes else f"{key} is 0600, owned by {key_user}, unreadable to you"
    return CheckResult("private_key", title, True, detail)


def check_public_key(key_user: str, key_home: str | None = None, access=os.access) -> CheckResult:
    title = "Public key present and readable"
    home = Path(key_home) if key_home else Path(paths.key_home(key_user))
    pub = home / f"{paths.KEY_BASENAME}.pub"
    try:
        pub_st = os.stat(pub)
    except FileNotFoundError:
        return CheckResult("public_key", title, False, f"{pub} does not exist", "Create key")
    except OSError as exc:
        return CheckResult("public_key", title, False, f"{pub}: {exc}", "Create key")
    problems: list[str] = []
    mode = stat.S_IMODE(pub_st.st_mode)
    if mode != 0o644:
        problems.append(f"mode {mode:04o}, expected 0644")
    try:
        if not access(str(pub), os.R_OK):
            problems.append("not readable by this (desktop) user")
    except Exception as exc:  # pragma: no cover
        problems.append(f"readability probe failed: {exc}")
    try:
        content = pub.read_text(encoding="utf-8", errors="replace").strip()
        if not content.startswith("ssh-") and not content.startswith("ecdsa-"):
            problems.append("does not look like an OpenSSH public key")
    except OSError as exc:
        problems.append(str(exc))
    if problems:
        return CheckResult("public_key", title, False, "; ".join(problems), "Create key")
    return CheckResult("public_key", title, True, f"{pub} is 0644 and readable")


def _uid_of_name(name: str) -> int | None:
    try:
        return pwd.getpwnam(name).pw_uid
    except KeyError:
        return None


def run_all_checks(key_user: str, **kwargs) -> list[CheckResult]:
    """Run all six checks. kwargs may inject paths for tests."""
    return [
        check_account(key_user),
        check_packages(kwargs.get("which", shutil.which)),
        check_scripts(
            sbin_dir=kwargs.get("sbin_dir"),
            env_file=kwargs.get("env_file"),
            polkit_actions_dir=kwargs.get("polkit_actions_dir"),
            polkit_rules_dir=kwargs.get("polkit_rules_dir"),
            assets_dir=kwargs.get("assets_dir"),
            key_user=key_user,
            desktop_user=kwargs.get("desktop_user"),
            helper_dir=kwargs.get("helper_dir"),
        ),
        check_systemd(
            key_user,
            systemd_dir=kwargs.get("systemd_dir"),
            runner=kwargs.get("runner", subprocess.run),
            assets_dir=kwargs.get("assets_dir"),
            desktop_user=kwargs.get("desktop_user"),
            helper_dir=kwargs.get("helper_dir"),
        ),
        check_private_key(
            key_user,
            key_home=kwargs.get("key_home"),
            access=kwargs.get("access", os.access),
        ),
        check_public_key(
            key_user,
            key_home=kwargs.get("key_home"),
            access=kwargs.get("access", os.access),
        ),
    ]


def all_ok(results: list[CheckResult]) -> bool:
    return all(r.ok for r in results)
