"""Files that the helper has made or downloaded, for pry to save.

The helper can write nowhere but in a folder of its own, and pry opens nothing
that lies there: a program of low integrity could have put a link or a pipe in
its place. So a file comes in pieces, as part of the answers.

Damaged data of a target can make the helper do anything (docs/CLR.md). What it
says about a file is checked here, and where the file goes is decided here."""
from __future__ import annotations

import asyncio
import base64
import contextlib
import hashlib
import os
import re
import time
import uuid
from pathlib import Path
from typing import Any

from .errors import ClrError
from .host import REPORT_HINT, ClrHost

MAX_BYTES = 256 << 20       # the helper makes no larger ones

_HASH = re.compile(r"[0-9a-f]{64}")
_SUFFIXES = (".dll", ".exe")


def name_of(told: dict[str, Any]) -> str:
    """What the assembly that the helper describes is to be called: its hash."""
    sha256, name = told.get("sha256"), str(told.get("file"))
    for suffix in _SUFFIXES:
        if is_hash(sha256) and name == f"{sha256}{suffix}":
            return name
    raise _nonsense("named a file in a way that it never does")


def is_hash(text: Any) -> bool:
    return isinstance(text, str) and _HASH.fullmatch(text) is not None


async def save(host: ClrHost, sha256: str, path: Path, *, draft: Path, timeout_s: float,
               first: Any = None, size: int = 0) -> None:
    """Get the file with this hash from the helper and put it at ``path``, whole
    or not at all. ``first``: the piece that came with an answer, and ``size``
    what it said of the whole. ``draft`` is a name that nobody else uses, on the
    same drive. ClrError when the helper does not give it, OSError when it cannot
    be written."""
    end = time.monotonic() + timeout_s
    pieces, got = [], 0
    while True:
        if first is None:
            result = await host.call("file_piece", {"sha256": sha256, "from": got}, memory=None,
                                     timeout_s=max(0.1, end - time.monotonic()))
            first, size = result["data"].get("bytes"), result["data"].get("size", 0)
        piece = _decoded(first)
        got, first = got + len(piece), None
        if not piece or not isinstance(size, int) or not got <= size <= MAX_BYTES:
            raise _nonsense("did not hand over the whole of a file")
        pieces.append(piece)
        if got == size:
            break
    # a thread cannot be cancelled: it cleans up by itself, whoever waits
    if not await asyncio.to_thread(_write, pieces, sha256, path, draft):
        raise _nonsense("handed over another file than it had named")


def draft_of(path: Path) -> Path:
    return path.with_name(f"{path.name}.{os.getpid()}-{uuid.uuid4().hex}.tmp")


def _decoded(piece: Any) -> bytes:
    try:
        return base64.b64decode(piece, validate=True)
    except (TypeError, ValueError):
        return b""


def _write(pieces: list[bytes], sha256: str, path: Path, draft: Path) -> bool:
    digest = hashlib.sha256()
    for piece in pieces:
        digest.update(piece)
    if digest.hexdigest() != sha256:
        return False
    with contextlib.suppress(OSError):
        with path.open("rb") as there:
            if hashlib.file_digest(there, "sha256").hexdigest() == sha256:
                return True             # and it may be in use, so leave it alone
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        with draft.open("xb") as file:
            file.writelines(pieces)
            file.flush()
            os.fsync(file.fileno())
        os.replace(draft, path)
    finally:
        with contextlib.suppress(OSError):
            draft.unlink(missing_ok=True)
    return True


def _nonsense(what: str) -> ClrError:
    return ClrError("clr_helper_failed", f"the .NET helper {what}", REPORT_HINT)
