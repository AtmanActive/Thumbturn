"""Audit log for the desktop app.

Every component appends lines of the form

    YYYY-MM-DD HH:MM:SS: [component] message

to the log file named by LOG_FILE in /etc/thumbturn.env (default
/var/log/thumbturn.log). The root helper creates that file (root-owned,
append-only, with an ACL that lets the desktop user read it); the app never
creates it. The desktop user cannot write to it: the app sends its entries
("component<TAB>message") to LOG_SOCK (/run/thumbturn/log.sock), and
thumbturn-logd, run by systemd as root, appends them with its own time
stamp, under the desktop app's component names only. That way nothing
running as the desktop user can forge another component's lines. Until
Setup has installed the socket, app entries are silently dropped.

Logging is off until enable() is called (the app does that on a normal
start; the smoke test and the unit tests never do), so nothing but the
real app writes to the real log. Never raises.
"""

from __future__ import annotations

import os
import shlex
import socket
import time

from . import paths

COMPONENT = "thumbturn-app"
DEFAULT_LOG_FILE = "/var/log/thumbturn.log"

_enabled = False


def enable(on: bool = True) -> None:
    global _enabled
    _enabled = bool(on)


def is_enabled() -> bool:
    return _enabled


def _env_value(key: str, env_file: str | None = None) -> str | None:
    try:
        with open(env_file or paths.ENV_FILE, "r", encoding="utf-8") as fh:
            value = None
            for line in fh:
                if line.startswith(key + "="):
                    raw = line.split("=", 1)[1].strip()
                    try:
                        parts = shlex.split(raw)
                        value = parts[0] if parts else None
                    except ValueError:
                        value = None
            return value or None
    except OSError:
        return None


def log_path(env_file: str | None = None) -> str:
    """LOG_FILE from the env file (shell-quoted value), else the default."""
    return _env_value("LOG_FILE", env_file) or DEFAULT_LOG_FILE


def log_sock(env_file: str | None = None) -> str:
    """LOG_SOCK from the env file, else the default."""
    return _env_value("LOG_SOCK", env_file) or paths.LOG_SOCK


def one_line(message: str) -> str:
    return str(message).replace("\r", " ").replace("\n", " | ")


def format_line(component: str, message: str, when: float | None = None) -> str:
    stamp = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(when))
    # One entry per line, whatever the message contains.
    return f"{stamp}: [{component}] {one_line(message)}\n"


SEND_TIMEOUT = 2.0


def send(message: str, component: str = COMPONENT, sock_path: str | None = None) -> bool:
    """Hand one entry to thumbturn-logd. Returns True when sent."""
    data = f"{component}\t{one_line(message)}\n".encode("utf-8", errors="replace")
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(SEND_TIMEOUT)
            sock.connect(sock_path or log_sock())
            sock.sendall(data)
            sock.shutdown(socket.SHUT_WR)
        return True
    except OSError:
        return False


def _append(target: str, component: str, message: str) -> bool | None:
    """Append directly. None when the file cannot be opened for writing
    (the normal case for the desktop user)."""
    try:
        # No O_CREAT: the file is created (with its permissions) by Setup.
        fd = os.open(target, os.O_WRONLY | os.O_APPEND)
    except OSError:
        return None
    try:
        os.write(fd, format_line(component, message).encode("utf-8", errors="replace"))
        return True
    except OSError:
        return False
    finally:
        os.close(fd)


def log(message: str, component: str = COMPONENT, path: str | None = None) -> bool:
    """Write one entry. Returns True when written (or handed to the log
    service). With `path`, only that file is tried."""
    if not _enabled and path is None:
        return False
    written = _append(path or log_path(), component, message)
    if written is not None or path is not None:
        return bool(written)
    return send(message, component)
