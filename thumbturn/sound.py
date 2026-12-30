"""Gate sounds: played through the desktop's sound server.

PySide6's QtMultimedia is not a dependency, so a short WAV is handed to
pw-play (PipeWire, the Debian 13 default) or, failing that, paplay
(PulseAudio). Playback is fire-and-forget: it never blocks or fails the app.
"""

from __future__ import annotations

import shutil
from pathlib import Path

PLAYERS = ("pw-play", "paplay")


def player_argv(sound: Path, volume: int, which=shutil.which) -> list[str] | None:
    """Command that plays ``sound`` at ``volume`` percent (0-100), or None
    when there is nothing to play (volume 0, no player, no file)."""
    volume = min(100, max(0, int(volume)))
    if volume == 0 or not Path(sound).is_file():
        return None
    for name in PLAYERS:
        path = which(name)
        if not path:
            continue
        if name == "pw-play":
            # Linear stream gain: cube the percentage so the slider feels
            # even, like the desktop's own volume sliders.
            return [path, f"--volume={(volume / 100) ** 3:.4f}", str(sound)]
        # paplay's volume (0-65536) is already on a perceptual scale.
        return [path, f"--volume={round(65536 * volume / 100)}", str(sound)]
    return None


def play(sound: Path, volume: int, start_detached=None, which=shutil.which) -> str:
    """Start playback. Returns "" on success, else why nothing played."""
    argv = player_argv(sound, volume, which=which)
    if argv is None:
        if int(volume) <= 0:
            return "volume is 0"
        if not Path(sound).is_file():
            return f"sound file missing: {sound}"
        return "no sound player found (pw-play or paplay)"
    if start_detached is None:
        from PySide6.QtCore import QProcess

        start_detached = QProcess.startDetached
    result = start_detached(argv[0], argv[1:])
    ok = result[0] if isinstance(result, tuple) else bool(result)
    return "" if ok else f"could not start {Path(argv[0]).name}"
