"""Writing trace data from the target to ``artifacts/trace/<session>/``.

Exports and payloads arrive from the target as streamed chunks, and the chunk
names (for example the export bundle file name) are target-controlled. Every
name is reduced to a plain file name before it touches the disk, and the final
path is checked to stay inside the destination directory. A stream whose chunks
do not line up (wrong offset, a chunk after eof, more bytes than the cap) is
an error; nothing is kept under the final name.
"""

from __future__ import annotations

import hashlib
import os
import re
from pathlib import Path
from typing import Any

__all__ = ["ExportError", "StreamSink", "confine", "safe_name", "validate_sha256"]

_UNSAFE_RE = re.compile(r"[^A-Za-z0-9._-]+")
_SEPARATORS_RE = re.compile(r"[\\/]+")
_RESERVED = frozenset({"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)),
                       *(f"LPT{i}" for i in range(1, 10))})
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


class ExportError(Exception):
    """A stream could not be written faithfully. ``kind`` is machine-readable."""

    def __init__(self, kind: str, message: str) -> None:
        super().__init__(message)
        self.kind = kind
        self.message = message


def safe_name(raw: Any, *, fallback: str, max_len: int = 120) -> tuple[str, bool]:
    """A plain, relative-safe file name for a target-supplied *raw* name.

    Only the last path component survives (both separators are honoured, so
    ``..\\..\\x`` becomes ``x``). Characters outside ``[A-Za-z0-9._-]`` become
    ``_``, leading dots are dropped (no hidden files), Windows device names get a
    prefix. Returns (name, changed); ``changed`` tells the caller to say so."""
    text = str(raw or "")
    base = _SEPARATORS_RE.split(text)[-1]
    cleaned = _UNSAFE_RE.sub("_", base).strip(" .")
    cleaned = cleaned.lstrip(".")
    if not cleaned:
        return fallback, True
    if cleaned.split(".")[0].upper() in _RESERVED:
        cleaned = "_" + cleaned
    cleaned = cleaned[:max_len]
    return cleaned, cleaned != text


def confine(directory: Path, name: str) -> Path:
    """``directory / name``, refusing anything that resolves outside *directory*."""
    base = directory.resolve()
    target = (base / name).resolve()
    if target.parent != base:
        raise ExportError("bad_arg", f"refusing to write outside {base}")
    return target


def validate_sha256(value: Any) -> str:
    """Lower-case hex sha256 or ValueError (used before any sha becomes a file name)."""
    text = str(value or "").strip().lower()
    if not _SHA256_RE.match(text):
        raise ValueError("expected a 64-character hex sha256")
    return text


class StreamSink:
    """One output file fed by a stream of chunks.

    Writes go to ``<name>.partial``; :meth:`finish` renames it into place once
    the stream ended cleanly, :meth:`abort` removes it. ``cap`` bounds the total
    bytes so a hostile or runaway stream cannot fill the disk."""

    def __init__(self, path: Path, *, cap: int) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self.path = path
        self._tmp = path.with_name(path.name + ".partial")
        self._fh = open(self._tmp, "wb")
        self._sha = hashlib.sha256()
        self.written = 0
        self.cap = int(cap)

    def write(self, data: bytes, offset: int | None = None) -> None:
        if offset is not None and int(offset) != self.written:
            raise ExportError("integrity", f"{self.path.name}: chunk at offset {offset} "
                                           f"but {self.written} bytes are written")
        if self.written + len(data) > self.cap:
            raise ExportError("too_large", f"{self.path.name}: exceeds the {self.cap}-byte cap")
        self._fh.write(data)
        self._sha.update(data)
        self.written += len(data)

    def finish(self) -> dict[str, Any]:
        self._fh.close()
        os.replace(self._tmp, self.path)
        return {"path": str(self.path), "bytes": self.written,
                "sha256": self._sha.hexdigest()}

    def abort(self) -> None:
        try:
            self._fh.close()
        except OSError:
            pass
        try:
            self._tmp.unlink()
        except OSError:
            pass
