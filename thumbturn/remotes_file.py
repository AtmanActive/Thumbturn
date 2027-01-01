"""Export / import of the Remotes list as a standalone JSON file.

The file carries what describes a remote (alias, address, user, port,
on/off, remark, the key's IP limit) and the SSH server last read from it
(read-only information; a reading for another address or port than the
row's is dropped). Key statuses, and the IP limit the key on the remote is
known to carry, are left out: they belong to this machine's key, and on
import they are looked up again in the saved config.
"""

from __future__ import annotations

import json
import os
import tempfile
import time
from pathlib import Path

from .config import ConfigError, HostEntry

DEFAULT_EXPORT_NAME = "thumbturn.remotes.export.json"
EXPORT_FORMAT = "thumbturn-remotes"
EXPORT_VERSION = 1
IMPORT_MAX_BYTES = 1024 * 1024
EXPORT_FIELDS = ("host", "hostname", "user", "port", "enabled", "remark", "ssh_server",
                 "use_my_source_ip")


class RemotesFileError(Exception):
    """A remotes file could not be written or read; the message is for the user."""


def default_export_path(home: Path | None = None) -> Path:
    """~/Documents/thumbturn.remotes.export.json, or ~/… without Documents."""
    home = home or Path.home()
    documents = home / "Documents"
    return (documents if documents.is_dir() else home) / DEFAULT_EXPORT_NAME


def export_payload(hosts: list[HostEntry]) -> dict:
    return {
        "format": EXPORT_FORMAT,
        "version": EXPORT_VERSION,
        "exported_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "hosts": [{k: h.to_dict()[k] for k in EXPORT_FIELDS} for h in hosts],
    }


def write_export(path: Path, hosts: list[HostEntry]) -> None:
    """Write atomically: a temp file in the same folder, then rename."""
    text = json.dumps(export_payload(hosts), indent=2, ensure_ascii=False) + "\n"
    path = Path(path)
    try:
        fd, tmp = tempfile.mkstemp(prefix=".thumbturn-export-", dir=path.parent)
    except OSError as exc:
        raise RemotesFileError(f"cannot write to {path.parent}: {exc.strerror or exc}") from exc
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.replace(tmp, path)
    except OSError as exc:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise RemotesFileError(f"cannot write {path}: {exc.strerror or exc}") from exc


def read_import(path: Path) -> list[HostEntry]:
    """Parse a remotes file. Accepts an export file, a Thumbturn config file
    (both have a "hosts" list) or a bare list of host objects. Every entry
    must pass the same checks as Save; otherwise nothing is imported."""
    path = Path(path)
    try:
        if path.stat().st_size > IMPORT_MAX_BYTES:
            raise RemotesFileError(f"{path.name} is larger than 1 MiB; not a remotes file")
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise RemotesFileError(f"cannot read {path}: {exc.strerror or exc}") from exc
    except UnicodeDecodeError as exc:
        raise RemotesFileError(f"{path.name} is not a text file") from exc
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise RemotesFileError(f"{path.name} is not valid JSON: {exc}") from exc
    if isinstance(data, dict):
        fmt = data.get("format", EXPORT_FORMAT)
        if fmt != EXPORT_FORMAT:
            raise RemotesFileError(f"{path.name} is not a Thumbturn remotes file (format {fmt!r})")
        data = data.get("hosts")
    if not isinstance(data, list):
        raise RemotesFileError(f"{path.name} has no list of hosts")
    hosts: list[HostEntry] = []
    errors: list[str] = []
    for i, item in enumerate(data):
        if isinstance(item, dict):
            # Key statuses never come from a file.
            item = {k: v for k, v in item.items() if k in EXPORT_FIELDS}
        try:
            hosts.append(HostEntry.from_dict(item, i))
        except ConfigError as exc:
            errors.append(str(exc))
    if errors:
        raise RemotesFileError(f"{path.name}: " + "; ".join(errors[:5])
                               + (f" (and {len(errors) - 5} more)" if len(errors) > 5 else ""))
    return hosts
