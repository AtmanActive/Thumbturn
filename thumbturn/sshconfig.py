"""Managed block in ~/.ssh/config.

The block is delimited by two marker lines. Everything between the
markers is rewritten on every apply; everything outside is preserved
verbatim. A one-time backup is kept at ~/.ssh/config.thumbturn-bak and
is written before the first modification. The result is validated with
``ssh -G -F <file> localhost``; on failure the previous file is
restored.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path

from . import paths
from .config import HostEntry, sanitize_remark

CONFIG_BEGIN = "# BEGIN thumbturn (managed; do not edit)"
CONFIG_END = "# END thumbturn (managed; do not edit)"

_BLOCK_HEADER = (
    "# Rewritten by Thumbturn. Edits inside this block are overwritten.\n"
    "# While /run/{key_user}/gate.sock is absent, public-key auth fails and "
    "ssh asks for the destination account password.\n"
)


@dataclass
class ApplyResult:
    ok: bool
    message: str
    backup_created: bool = False
    restored: bool = False


def render_block(
    hosts: list[HostEntry],
    key_user: str,
    password_auth: bool = True,
    kbd_interactive: bool = True,
) -> str:
    """Render the managed block (without a trailing extra blank line)."""
    lines = [CONFIG_BEGIN, _BLOCK_HEADER.format(key_user=key_user).rstrip("\n")]
    for entry in hosts:
        remark = sanitize_remark(entry.remark)
        if remark:
            lines.append(f"# Remark: {remark}")
        lines.append(f"Host {entry.host}")
        if entry.hostname:
            lines.append(f"    HostName {entry.hostname}")
        lines.append(f"    User {entry.user}")
        lines.append(f"    Port {int(entry.port)}")
        lines.append("    IdentitiesOnly yes")
        lines.append(f"    IdentityFile /var/lib/{key_user}/thumbturn_ed25519.pub")
        lines.append(f"    IdentityAgent /run/{key_user}/gate.sock")
        lines.append("    ForwardAgent no")
        lines.append("    ControlMaster no")
        lines.append("    ControlPath none")
        if password_auth:
            lines.append("    PasswordAuthentication yes")
        if kbd_interactive:
            lines.append("    KbdInteractiveAuthentication yes")
    lines.append(CONFIG_END)
    return "\n".join(lines) + "\n"


def strip_managed_block(text: str) -> str:
    """Return *text* with any thumbturn-managed block removed."""
    out: list[str] = []
    in_block = False
    for line in text.splitlines(keepends=True):
        stripped = line.rstrip("\n").rstrip("\r")
        if stripped == CONFIG_BEGIN:
            in_block = True
            continue
        if stripped == CONFIG_END:
            in_block = False
            continue
        if in_block:
            continue
        out.append(line)
    return "".join(out)


def managed_blocks(text: str) -> list[str]:
    """The thumbturn-managed blocks in *text*, markers included, each ending
    with a newline (as render_block writes them)."""
    blocks: list[str] = []
    current: list[str] | None = None
    for line in text.splitlines():
        stripped = line.rstrip("\r")
        if stripped == CONFIG_BEGIN:
            current = [stripped]
        elif current is not None:
            current.append(stripped)
            if stripped == CONFIG_END:
                blocks.append("\n".join(current) + "\n")
                current = None
    if current is not None:  # no END marker: not a block Thumbturn wrote
        blocks.append("\n".join(current) + "\n")
    return blocks


def in_sync(
    hosts: list[HostEntry],
    key_user: str,
    config_path: os.PathLike | str | None = None,
    password_auth: bool = True,
    kbd_interactive: bool = True,
) -> bool:
    """True when the ssh config already holds exactly the block Apply would
    write for *hosts* (only enabled ones count). No block at all matches a
    list with nothing enabled. Unreadable, several blocks: not in sync."""
    cfg = Path(config_path) if config_path else paths.ssh_config_path()
    enabled = [h for h in hosts if h.enabled]
    try:
        text = cfg.read_text(encoding="utf-8", errors="surrogateescape")
    except FileNotFoundError:
        text = ""
    except OSError:
        return False
    blocks = managed_blocks(text)
    if not blocks:
        return not enabled
    if len(blocks) > 1:
        return False
    return blocks[0] == render_block(enabled, key_user, password_auth, kbd_interactive)


def merge_config(
    existing: str,
    hosts: list[HostEntry],
    key_user: str,
    password_auth: bool = True,
    kbd_interactive: bool = True,
) -> str:
    """Return full config text: managed block, then the user's content."""
    block = render_block(hosts, key_user, password_auth, kbd_interactive)
    user = strip_managed_block(existing).lstrip("\n") if existing else ""
    if user.strip():
        merged = block + "\n" + user
    else:
        merged = block
    if not merged.endswith("\n"):
        merged += "\n"
    return merged


def probe_ssh_keyword(keyword: str, runner=subprocess.run) -> bool:
    """True when this ssh accepts ``keyword yes`` (as bash's ssh_keyword_ok)."""
    tmp = None
    try:
        with tempfile.NamedTemporaryFile(
            "w", prefix="thumbturn-sshprobe-", suffix=".conf", delete=False
        ) as fh:
            fh.write(f"{keyword} yes\n")
            tmp = fh.name
        proc = runner(
            ["ssh", "-G", "-F", tmp, "localhost"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=15,
        )
        return proc.returncode == 0
    except Exception:
        return False
    finally:
        if tmp:
            try:
                os.unlink(tmp)
            except OSError:
                pass


def _default_validator(path: str) -> tuple[bool, str]:
    try:
        proc = subprocess.run(
            ["ssh", "-G", "-F", path, "localhost"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            timeout=15,
            text=True,
        )
    except FileNotFoundError:
        return False, "ssh is not installed"
    except subprocess.TimeoutExpired:
        return False, "ssh -G timed out"
    if proc.returncode == 0:
        return True, ""
    detail = (proc.stderr or "").strip() or f"ssh -G exited with {proc.returncode}"
    return False, detail


def apply_config(
    hosts: list[HostEntry],
    key_user: str,
    config_path: os.PathLike | str | None = None,
    backup_path: os.PathLike | str | None = None,
    validator=None,
    probe=probe_ssh_keyword,
) -> ApplyResult:
    """Write the managed block into the user's ssh config, safely.

    Backs up once (only if the backup does not exist yet), writes a temp
    file and atomically replaces the target, then validates with
    ``ssh -G``. On validation failure the previous state is restored.
    """
    cfg = Path(config_path) if config_path else paths.ssh_config_path()
    backup = Path(backup_path) if backup_path else paths.ssh_backup_path()
    validator = validator or _default_validator

    enabled = [h for h in hosts if h.enabled]

    original: bytes | None = None
    if cfg.exists():
        try:
            original = cfg.read_bytes()
        except OSError as exc:
            return ApplyResult(False, f"cannot read {cfg}: {exc}")
        if not backup.exists():
            try:
                shutil.copy2(cfg, backup)
            except OSError as exc:
                return ApplyResult(False, f"cannot create backup {backup}: {exc}")
            backup_created = True
        else:
            backup_created = False
    else:
        backup_created = False

    try:
        cfg.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            os.chmod(cfg.parent, 0o700)
        except OSError:
            pass
    except OSError as exc:
        return ApplyResult(False, f"cannot create {cfg.parent}: {exc}")

    password_auth = probe("PasswordAuthentication") if probe else True
    kbd = probe("KbdInteractiveAuthentication") if probe else True

    existing_text = original.decode("utf-8", errors="surrogateescape") if original else ""
    new_text = merge_config(existing_text, enabled, key_user, password_auth, kbd)

    tmp = cfg.parent / f".{cfg.name}.thumbturn-{os.getpid()}.tmp"
    try:
        tmp.write_text(new_text, encoding="utf-8")
        os.chmod(tmp, 0o600)
        os.replace(tmp, cfg)
    except OSError as exc:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        return ApplyResult(False, f"cannot write {cfg}: {exc}", backup_created=backup_created)

    ok, detail = validator(str(cfg))
    if ok:
        return ApplyResult(True, "ssh config updated and validated", backup_created=backup_created)

    # Validation failed: restore the previous state.
    restored = False
    try:
        if original is not None:
            restore = cfg.parent / f".{cfg.name}.thumbturn-restore-{os.getpid()}.tmp"
            restore.write_bytes(original)
            os.chmod(restore, 0o600)
            os.replace(restore, cfg)
        else:
            cfg.unlink(missing_ok=True)
        restored = True
    except OSError:
        restored = False

    if restored:
        msg = f"ssh config validation failed; previous config restored ({detail})"
    else:
        msg = (
            f"ssh config validation failed AND restore failed ({detail}); "
            f"backup at {backup}"
        )
    return ApplyResult(False, msg, backup_created=backup_created, restored=restored)
