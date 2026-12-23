"""The scratchpad folder: pry's own working files, there to be looked at and
used again, and deleted once nobody has used them for a while.

It holds the scripts run_script was given as text, and the logs of the IDA and
Ghidra helpers (their ``scratch_dir``). A script is named after its content, so
running the same text again uses the same file. The modification time of a file
is when it was last used."""
from __future__ import annotations

import hashlib
import os
import re
import time
from pathlib import Path

_SCRIPT = re.compile(r"(?:[0-9a-f]{12}|[0-9a-f]{64})\.(?:ps1|cmd|py)")
_LOG = re.compile(r"pry_(?:idalib|ghidra|pyghidra)_.+\.(?:log|log\.1|txt)")


def keep(folder: Path, data: bytes, ext: str, *, keep_hours: float,
         max_mb: float) -> Path:
    """The file holding *data*, marked as used now."""
    folder.mkdir(parents=True, exist_ok=True)
    digest = hashlib.sha256(data).hexdigest()
    path = folder / (digest[:12] + ext)
    if path.exists() and path.read_bytes() != data:     # edited since
        path = folder / (digest + ext)
    path.write_bytes(data)
    prune(folder, keep_hours=keep_hours, max_mb=max_mb, spare=path)
    return path


def prune(folder: Path, *, keep_hours: float, max_mb: float,
          spare: Path | None = None) -> None:
    """Delete files unused for *keep_hours*, then the longest unused ones until
    the rest is at most *max_mb*. 0 switches a limit off. Only files with pry's
    own names count: anything else in the folder is not ours to delete."""
    found = []
    try:
        with os.scandir(folder) as entries:
            for entry in entries:
                if _SCRIPT.fullmatch(entry.name) or _LOG.fullmatch(entry.name):
                    info = entry.stat()
                    found.append((info.st_mtime, info.st_size, Path(entry.path)))
    except FileNotFoundError:
        return
    total = sum(size for _used, size, _path in found)
    oldest = time.time() - keep_hours * 3600
    for used, size, path in sorted(found):
        expired = keep_hours and used < oldest
        if path == spare or not (expired or max_mb and total > max_mb * (1 << 20)):
            continue
        try:
            path.unlink(missing_ok=True)
            total -= size
        except OSError:         # open somewhere: next time
            pass


def reuse(name: str, folder: Path) -> str:
    """The path of the kept script *name* (a bare name will do), marked as used
    now; anything else is returned as it is."""
    kept = folder / name            # a full path stays what it is
    if kept.parent != folder or not _SCRIPT.fullmatch(kept.name) \
            or not kept.is_file():
        return name
    os.utime(kept)
    return str(kept)
