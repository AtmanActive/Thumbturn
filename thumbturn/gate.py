"""Gate state: query systemd, parse timer output, build arm/disarm commands.

The systemd state is the source of truth. The config file only caches
the last observed state so the UI can show something sensible before the
first query completes; it is reconciled on startup and on every poll.
"""

from __future__ import annotations

import json
import re
import subprocess
import time
from dataclasses import dataclass, field

from . import paths

GATE_UNIT = f"{paths.GATE_UNIT}.service"
AGENT_UNIT = f"{paths.AGENT_UNIT}.service"
TIMER_UNIT = f"{paths.TIMER_UNIT}.timer"

MODE_OFF = "off"
MODE_PERMANENT = "permanent"
MODE_TIMED = "timed"

# Matches "<number><unit>" pieces, units optionally fractional ("46.873815s").
_DURATION_PIECE = re.compile(r"(\d+(?:\.\d+)?)\s*([a-zA-Z]+)")

_UNIT_WORDS = {
    "year": 365 * 24 * 3600,
    "years": 365 * 24 * 3600,
    "month": 30 * 24 * 3600,
    "months": 30 * 24 * 3600,
    "week": 7 * 24 * 3600,
    "weeks": 7 * 24 * 3600,
    "day": 24 * 3600,
    "days": 24 * 3600,
    "h": 3600,
    "hr": 3600,
    "hrs": 3600,
    "hour": 3600,
    "hours": 3600,
    "min": 60,
    "mins": 60,
    "minute": 60,
    "minutes": 60,
    "s": 1,
    "sec": 1,
    "secs": 1,
    "second": 1,
    "seconds": 1,
}

# systemd prints absolute monotonic elapse timestamps (e.g. "40min 46.873815s")
# and ISO wall timestamps depending on the property asked for.
_MONO_UNITS = {
    "us": 1e-6, "usec": 1e-6, "usecs": 1e-6, "useconds": 1e-6, "microsec": 1e-6,
    "ms": 1e-3, "msec": 1e-3, "msecs": 1e-3,
    "s": 1.0, "sec": 1.0, "secs": 1.0, "second": 1.0, "seconds": 1.0,
    "min": 60.0, "mins": 60.0, "minute": 60.0, "minutes": 60.0,
    "h": 3600.0, "hr": 3600.0, "hrs": 3600.0, "hour": 3600.0, "hours": 3600.0,
    "d": 86400.0, "day": 86400.0, "days": 86400.0,
    "w": 604800.0, "week": 604800.0, "weeks": 604800.0,
    "month": 2592000.0, "months": 2592000.0,  # 30 days, like systemd
    "y": 31536000.0, "year": 31536000.0, "years": 31536000.0,  # 365 days
}


@dataclass
class GateStatus:
    mode: str  # "off" | "permanent" | "timed"
    agent_active: bool
    gate_active: bool
    timer_active: bool
    seconds_left: int | None
    expires_at: float | None
    detail: str = ""

    @property
    def armed(self) -> bool:
        return self.mode in (MODE_PERMANENT, MODE_TIMED)


def _parse_duration_pieces(text: str):
    """Sum every "<seconds><unit>" piece in *text*. None when none match."""
    total = 0.0
    found = False
    for amount, unit in _DURATION_PIECE.findall(text):
        unit_seconds = _UNIT_WORDS.get(unit.lower())
        if unit_seconds is None:
            continue
        total += float(amount) * unit_seconds
        found = True
    return total if found else None


def parse_duration_left(text: str) -> int | None:
    """Parse the LEFT column of `systemctl list-timers` into seconds.

    Handles values like "29min left", "1h 2min left", "2 days left".
    Returns None when nothing parseable is found.
    """
    if not text:
        return None
    total = _parse_duration_pieces(text)
    return int(total) if total is not None else None


_MONO_NO_VALUE = ("", "infinity", "n/a", "-", "none")


def parse_monotonic(text: str) -> float | None:
    """Parse `systemctl show -p NextElapseUSecMonotonic --value` output.

    The value is an absolute CLOCK_MONOTONIC timestamp of the next elapse,
    printed as a duration such as "40min 46.873815s". Compare with
    time.clock_gettime(time.CLOCK_MONOTONIC) to get seconds remaining.
    Returns None for empty/Infinity (never elapses) or unparseable values.
    """
    if not text:
        return None
    value = text.strip()
    if not value or value.lower() in _MONO_NO_VALUE:
        return None
    total = 0.0
    found = False
    for amount, unit in _DURATION_PIECE.findall(value):
        mult = _MONO_UNITS.get(unit.lower())
        if mult is None:
            return None  # something unexpected; refuse rather than guess
        total += float(amount) * mult
        found = True
    return total if found else None


def parse_list_timers(output: str, timer_unit: str = TIMER_UNIT) -> int | None:
    """Return seconds until the timer fires, or None if unknown/inactive.

    Tolerates both the classic output ("… 2min 59s left …") and the
    --no-legend form without the "left" marker ("Sat 2026-12-26 23:36:28 UTC
    2min 59s - - thumbturn-off.timer …"). Defensive: empty output, unexpected
    columns or a missing timer line all yield None.
    """
    if not output:
        return None
    for line in output.splitlines():
        if timer_unit not in line:
            continue
        left_idx = line.lower().find("left")
        if left_idx != -1:
            segment = line[:left_idx]
        else:
            parts = re.split(r"\s+-\s+", line, maxsplit=1)
            segment = parts[0] if len(parts) > 1 else line
        return parse_duration_left(segment)
    return None


def _systemctl(args: list[str], runner=subprocess.run) -> subprocess.CompletedProcess:
    return runner(
        ["systemctl", *args],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=15,
    )


def query_gate_state(
    runner=subprocess.run,
    now: float | None = None,
    monotonic: float | None = None,
) -> GateStatus:
    """Query systemd for the real gate state. Never raises.

    ``now`` (wall clock) and ``monotonic`` (CLOCK_MONOTONIC) are injectable
    for tests; both default to the real clocks.
    """
    import time

    now = time.time() if now is None else now
    if monotonic is None:
        monotonic = time.clock_gettime(time.CLOCK_MONOTONIC)

    def _is_active(unit: str) -> bool:
        try:
            proc = _systemctl(["is-active", unit], runner=runner)
            return (proc.stdout or "").strip() == "active"
        except Exception:
            return False

    def _timer_remaining() -> float | None:
        # Primary: absolute CLOCK_MONOTONIC elapse time minus now.
        try:
            proc = _systemctl(
                ["show", TIMER_UNIT, "-p", "NextElapseUSecMonotonic", "--value"],
                runner=runner,
            )
            elapse = parse_monotonic(proc.stdout or "")
            if elapse is not None:
                return max(0.0, elapse - monotonic)
        except Exception:
            pass
        # Fallback: the LEFT column of list-timers.
        try:
            proc = _systemctl(
                ["list-timers", TIMER_UNIT, "--no-pager", "--no-legend"],
                runner=runner,
            )
            seconds = parse_list_timers(proc.stdout or "", TIMER_UNIT)
            return float(seconds) if seconds is not None else None
        except Exception:
            return None

    agent_active = _is_active(AGENT_UNIT)
    gate_active = _is_active(GATE_UNIT)
    timer_active = _is_active(TIMER_UNIT)
    remaining = _timer_remaining() if timer_active else None
    seconds_left = int(remaining) if remaining is not None else None

    if not gate_active:
        return GateStatus(
            mode=MODE_OFF,
            agent_active=agent_active,
            gate_active=False,
            timer_active=timer_active,
            seconds_left=None,
            expires_at=None,
            detail="gate is stopped",
        )
    if seconds_left is not None or timer_active:
        return GateStatus(
            mode=MODE_TIMED,
            agent_active=agent_active,
            gate_active=True,
            timer_active=timer_active,
            seconds_left=seconds_left,
            expires_at=(now + remaining) if remaining is not None else None,
            detail="gate is armed with a timer",
        )
    return GateStatus(
        mode=MODE_PERMANENT,
        agent_active=agent_active,
        gate_active=True,
        timer_active=False,
        seconds_left=None,
        expires_at=None,
        detail="gate is armed permanently",
    )


# What thumbturn-tamper-check accepts as a target (USER@HOST:PORT).
_TARGET_USER_RE = re.compile(r"^[A-Za-z0-9._][A-Za-z0-9._-]{0,63}$")
_TARGET_HOST_RE = re.compile(r"^[A-Za-z0-9.:_-]{1,253}$")


def tamper_targets(hosts) -> list[str]:
    """USER@HOST:PORT of every enabled remote the tamper check can reach
    directly: the HostName (else the alias), never a wildcard pattern."""
    targets: list[str] = []
    for h in hosts:
        if not getattr(h, "enabled", False):
            continue
        user, port, address = h.key_target()
        if (not _TARGET_USER_RE.match(user) or not _TARGET_HOST_RE.match(address)
                or address.startswith(("-", ".")) or user.startswith("-")):
            continue
        target = f"{user}@{address}:{int(port)}"
        if target not in targets:
            targets.append(target)
    return targets


def arm_command(minutes: int | str, targets=()) -> list[str]:
    """pkexec command to arm the gate (polkit prompts the desktop user).
    `targets` (see tamper_targets) are the remotes whose authorized_keys
    the tamper check reads when the gate opens and compares when it closes."""
    if isinstance(minutes, str):
        if minutes != "permanent":
            value = int(minutes)
            _check_minutes(value)
            minutes = str(value)
    else:
        _check_minutes(minutes)
        minutes = str(int(minutes))
    return ["pkexec", f"{paths.SBIN}/thumbturn-arm", str(minutes), *targets]


def disarm_command() -> list[str]:
    return ["pkexec", f"{paths.SBIN}/thumbturn-disarm"]


def _check_minutes(minutes: int) -> None:
    if not isinstance(minutes, int) or minutes < 1 or minutes > paths.MAX_ARM_MINUTES:
        raise ValueError(f"minutes must be an integer in 1..{paths.MAX_ARM_MINUTES}")


# ----------------------------------------------------------------------
# Tamper report (written by thumbturn-tamper-check when the gate closes)
# ----------------------------------------------------------------------

REPORT_MAX_BYTES = 1024 * 1024

STATUS_TEXT = {
    "unchanged": "unchanged",
    "changed": "keys removed",
    "tampered-removed": "TAMPERED: added keys removed",
    "tampered-not-removed": "TAMPERED: added keys NOT removed",
    "tampered": "TAMPERED",
    "unreachable": "could not be checked",
    "no-baseline": "not checked (the key could not sign in when the gate opened)",
}


@dataclass
class TamperReport:
    finished: int
    hosts: list = field(default_factory=list)
    severed: list = field(default_factory=list)
    note: str = ""

    @property
    def alert(self) -> bool:
        # "no-baseline": the key could not reach it when the gate opened
        # (for example, Thumbturn's key is not on it), so neither could
        # anything through the gate.
        return any(h.get("status") not in ("unchanged", "no-baseline") for h in self.hosts)

    @property
    def tampered(self) -> bool:
        return any(str(h.get("status", "")).startswith("tampered") for h in self.hosts)

    def summary(self) -> str:
        """One line for the Gate tab."""
        when = time.strftime("%Y-%m-%d %H:%M", time.localtime(self.finished))
        parts = []
        counts: dict[str, int] = {}
        for h in self.hosts:
            counts[h.get("status", "?")] = counts.get(h.get("status", "?"), 0) + 1
        if self.hosts:
            parts.append(", ".join(f"{n} {STATUS_TEXT.get(s, s)}" for s, n in sorted(counts.items())))
            parts[-1] = f"{len(self.hosts)} remote(s) checked: " + parts[-1]
        else:
            parts.append(self.note or "no remotes were checked")
        parts.append(f"{len(self.severed)} connection(s) severed")
        return f"Last close ({when}): " + "; ".join(parts)

    def details(self) -> str:
        """Several lines, for the alert dialog."""
        lines = []
        for h in self.hosts:
            status = h.get("status", "?")
            lines.append(f"{h.get('target', '?')}: {STATUS_TEXT.get(status, status)}")
            if h.get("detail"):
                lines.append(f"    {h['detail']}")
            if h.get("ssh_server_before") and h.get("ssh_server"):
                lines.append(f"    SSH server changed while the gate was open: "
                             f"{h['ssh_server_before']} → {h['ssh_server']}")
            for a in h.get("added", []):
                lines.append(f"    added to {a.get('file', '?')}: {a.get('key', '?')}"
                             + (" (Thumbturn's key)" if a.get("thumbturn") else ""))
            for r in h.get("removed", []):
                lines.append(f"    removed from {r.get('file', '?')}: {r.get('key', '?')}"
                             + (" (Thumbturn's key)" if r.get("thumbturn") else ""))
        for c in self.severed:
            lines.append(f"severed: pid {c.get('pid', '?')} ({c.get('how', '?')}): {c.get('cmd', '?')}")
        return "\n".join(lines)


def read_tamper_report(path: str | None = None) -> TamperReport | None:
    """The last report, or None when there is none (or it is unreadable)."""
    try:
        with open(path or paths.TAMPER_REPORT, "rb") as fh:
            raw = fh.read(REPORT_MAX_BYTES + 1)
    except OSError:
        return None
    if len(raw) > REPORT_MAX_BYTES:
        return None
    try:
        data = json.loads(raw.decode("utf-8", errors="replace"))
    except ValueError:
        return None
    if not isinstance(data, dict) or not isinstance(data.get("finished"), int):
        return None
    hosts = [h for h in data.get("hosts", []) if isinstance(h, dict)] \
        if isinstance(data.get("hosts"), list) else []
    severed = [c for c in data.get("severed", []) if isinstance(c, dict)] \
        if isinstance(data.get("severed"), list) else []
    return TamperReport(finished=data["finished"], hosts=hosts, severed=severed,
                        note=str(data.get("note", "")))
