"""``file_manage(action='search' | 'wait')``: a regex over, and a wait on, a
file on the target, built from the file RPCs alone (no shell on the target).

LogTail (:meth:`file_read_tail`) returns the end of a file and its size
without reading the rest, so it serves small files and every poll; more than
it can carry comes as one ranged Download. Matching runs in a child process
(:mod:`._regex_worker`).
"""
from __future__ import annotations

import asyncio
import json
import ntpath
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

import grpc

from ..agent_client._errors import AgentRpcError
from ..agent_client.files import RemoteFileError
from . import _regex_worker as worker
from ._coverage import coverage
from ._error_enrich import enrich_error

_MiB = 1 << 20

#: the most one LogTail answer carries
TAIL_RPC_MAX = 4 * _MiB
#: search: matches kept when the caller names no number
SEARCH_MATCHES = 50
#: search: how much of the end of a file is scanned (default, ceiling)
SEARCH_TAIL = 64 * _MiB
SEARCH_TAIL_MAX = 1024 * _MiB
#: search: files one wildcard reads, and folder entries asked for to find them
SEARCH_FILES = 50
_LIST_CAP = 10_000
#: search: no further file of a wildcard is started after this
SEARCH_BUDGET_S = 45.0
#: a match run is killed after this (plus 1 s per 32 MiB scanned)
REGEX_TIMEOUT_S = 10.0
#: wait: budget ceiling (below the MCP deadline) and poll interval
WAIT_MAX_S = 50.0
WAIT_POLL_S = 0.3
#: wait: existing content looked at with from_offset=0, and the most unread
#: content a later offset may pull in
_WAIT_EXISTING = _MiB
_WAIT_UNREAD_MAX = 64 * _MiB
#: wait: bytes before the read position compared to notice a replaced file
_ANCHOR = 64
#: wait: a fetch this much larger than the new content still joins up when
#: the file grew between the two calls
_GROWTH = 64 * 1024
_SHOWN = 5


class _RegexTimeout(Exception):
    pass


async def _run_worker(request: dict[str, Any], timeout_s: float) -> dict:
    def run() -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, "-I", "-S", worker.__file__],
            input=json.dumps(request).encode("utf-8"), capture_output=True,
            timeout=timeout_s, check=False,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))

    try:
        done = await asyncio.to_thread(run)
    except subprocess.TimeoutExpired:
        raise _RegexTimeout(f"{timeout_s:.0f}") from None
    if done.returncode:
        tail = done.stderr.decode("utf-8", "replace").strip()[-300:]
        raise RuntimeError(f"regex worker failed: {tail}")
    return json.loads(done.stdout)


# ---------------------------------------------------------------------------
# errors
# ---------------------------------------------------------------------------

_FILE_ERRORS = {
    2: ("file_not_found", "file_manage(action='list_dir', path=<folder>) "
                          "shows what is there"),
    3: ("path_not_found", "a folder on the way does not exist: walk it with "
                          "file_manage(action='list_dir')"),
    5: ("access_denied", "the agent may not read this: check its ACL"),
    32: ("sharing_locked", "another process holds the file exclusively; "
                           "retry once it lets go"),
}
_FILE_ERRORS[33] = _FILE_ERRORS[32]


def _bad_arg(action: str, error: str, hint: str) -> dict:
    return {"ok": False, "kind": "bad_arg", "error": f"{action}: {error}",
            "hint": hint}


def _file_error(action: str, path: str, exc: RemoteFileError) -> dict:
    kind, hint = _FILE_ERRORS.get(exc.win32, (
        "read_failed", "file_manage(action='list_dir', path=<folder>) shows "
                       "whether the path is what you meant"))
    return {"ok": False, "kind": kind, "error": f"{action}: {path}: {exc}",
            "hint": hint}


def _rpc_error(action: str, exc: AgentRpcError) -> dict:
    if exc.code == grpc.StatusCode.UNIMPLEMENTED:
        return {"ok": False, "kind": "agent_version",
                "error": f"{action}: {exc}",
                "hint": "this view's agent cannot read a file's end: use the "
                        "'<machine>.kernel' view, or redeploy with "
                        "scripts/update_target.py"}
    return {"ok": False,
            **enrich_error("file_manage", action, f"{action}: {exc}")}


def _bad_regex(action: str, pattern: str) -> dict | None:
    try:
        re.compile(pattern)
    except re.error as exc:
        return _bad_arg(action, f"pattern= is not a valid regex: {exc}",
                        "Python regex syntax; escape a literal ( [ . with \\")
    return None


def _too_slow(action: str, seconds: str) -> dict:
    return _bad_arg(
        action, f"the regex did not finish within {seconds} s and was stopped",
        "nested quantifiers such as (a+)+ or (.*)* backtrack without end on "
        "some lines: simplify the pattern (or lower tail_bytes for a very "
        "large file)")


async def _stat(c, path: str) -> str:
    """'dir', 'file' or 'missing', asked through ListDir: it opens no file,
    so locks do not matter. Raises RemoteFileError when it cannot tell."""
    try:
        await c.file_list_dir(path, max_entries=1)
    except AgentRpcError:
        raise
    except RuntimeError as exc:
        error = RemoteFileError(str(exc))
        if error.win32 == 267:          # ERROR_DIRECTORY: it is a file
            return "file"
        if error.win32 in (2, 3):
            return "missing"
        raise error from None
    return "dir"


# ---------------------------------------------------------------------------
# search
# ---------------------------------------------------------------------------

class _IsDirectory(Exception):
    pass


async def _search_file(c, path: str, pattern: str, *, context: int,
                       keep: int, span: int) -> dict[str, Any]:
    """The worker's answer for the last ``span`` bytes of one file, with
    the file's size and where the scan started."""
    try:
        head = await c.file_read_tail(path, min(span + 4, TAIL_RPC_MAX))
    except RemoteFileError as exc:
        if exc.win32 not in (2, 3) and await _stat(c, path) == "dir":
            raise _IsDirectory from None
        raise
    size = head["size"]
    if not size:
        if await _stat(c, path) == "dir":
            raise _IsDirectory
        return {"rows": [], "match_total": 0, "long_lines": 0, "size": 0,
                "begin": 0, "encoding": "utf-8"}
    # An even start keeps UTF-16 units whole; one unit more than asked so
    # the worker can drop the line the cut falls in without losing one.
    begin = max(0, (max(0, size - span) & ~1) - 2)
    fd, tmp = tempfile.mkstemp(prefix="pry_search_", suffix=".bin")
    os.close(fd)
    try:
        if head["offset"] <= begin:
            await asyncio.to_thread(Path(tmp).write_bytes,
                                    head["data"][begin - head["offset"]:])
        else:
            await c.file_read_range(path, begin, size - begin, tmp)
        found = await _run_worker(
            {"op": "scan", "file": tmp, "pattern": pattern,
             "context": context, "keep": keep, "partial": begin > 0},
            REGEX_TIMEOUT_S + (size - begin) / (32 * _MiB))
    finally:
        try:
            os.unlink(tmp)
        except OSError:
            pass
    found.update(size=size, begin=begin,
                 via_snapshot=head.get("via_snapshot", False))
    return found


async def _wildcard_files(c, folder: str, leaf: str
                          ) -> tuple[list[str], int]:
    """``(files matching, newest first, entries listed)``."""
    name = re.compile("".join(
        ".*" if ch == "*" else "." if ch == "?" else re.escape(ch)
        for ch in leaf), re.IGNORECASE)
    entries = await c.file_list_dir(folder, max_entries=_LIST_CAP)
    files = [e for e in entries
             if not e["dir"] and name.fullmatch(ntpath.basename(e["name"]))]
    files.sort(key=lambda e: e["mtime_unix"], reverse=True)
    return [e["name"] for e in files], len(entries)


async def search(c, path: str, pattern: str, *, context: int, keep: int,
                 tail_bytes: int) -> dict[str, Any]:
    """``{rows, extras, warnings, coverage}``, or an error dict."""
    if not pattern:
        return _bad_arg("search", "pattern=<regex> is required",
                        "file_manage(action='tail') shows the end of a file")
    bad = _bad_regex("search", pattern)
    if bad:
        return bad
    folder, leaf = ntpath.split(path)
    wildcard = "*" in leaf or "?" in leaf
    plain = folder.removeprefix("\\\\?\\")
    if "*" in plain or "?" in plain or (wildcard and not folder):
        return _bad_arg("search", f"{path!r}: a wildcard may only be in the "
                        "last part of a full path",
                        r"e.g. path='C:\logs\*.log'")
    span = min(int(tail_bytes) if tail_bytes > 0 else SEARCH_TAIL,
               SEARCH_TAIL_MAX)
    context = max(0, min(context, 20))
    rows: list[dict] = []
    extras: dict[str, Any] = {}
    warnings: list[str] = []
    limits: set[str] = set()
    failed: list[dict] = []
    total = scanned = 0
    started = time.monotonic()
    try:
        names = [path]
        if wildcard:
            try:
                names, listed = await _wildcard_files(c, folder, leaf)
            except AgentRpcError:
                raise
            except RuntimeError as exc:
                return _file_error("search", folder,
                                   RemoteFileError(str(exc)))
            extras["directory"] = folder
            if listed >= _LIST_CAP:
                limits.add("listing_capped")
                warnings.append(f"the folder has over {_LIST_CAP} entries: "
                                "newer matching files may be missing")
            left_out = len(names) - SEARCH_FILES
            if left_out > 0:
                extras["files_left_out"] = left_out
                limits.add("files_left_out")
                warnings.append(f"only the {SEARCH_FILES} newest matching "
                                f"files were searched, {left_out} were not")
                names = names[:SEARCH_FILES]
            elif not names:
                warnings.append(f"no file in {folder} matches {leaf!r}")
        for index, name in enumerate(names):
            if time.monotonic() - started > SEARCH_BUDGET_S:
                limits.add("time_budget")
                warnings.append(f"time budget used up: {len(names) - index} "
                                "files were not searched")
                break
            try:
                found = await _search_file(
                    c, name, pattern, context=context,
                    keep=keep - len(rows), span=span)
            except RemoteFileError as exc:
                if not wildcard:
                    return _file_error("search", name, exc)
                failed.append({"file": ntpath.basename(name),
                               "error": str(exc)})
                continue
            scanned += 1
            total += found["match_total"]
            partial = found["begin"] > 0
            binary = found["encoding"] == "binary"
            if partial:
                limits.add("tail_only")
            if partial and not binary:
                extras["line_numbers"] = (
                    "line_in_scan counts from where the scanned end of the "
                    "file starts, not from the start of the file")
            if found["long_lines"]:
                limits.add("long_lines_split")
            if found.get("via_snapshot"):
                extras["via_snapshot"] = True
            no_context = "context= does not apply to a binary file"
            if binary and context and no_context not in warnings:
                warnings.append(no_context)
            for row in found["rows"]:
                if binary:
                    row["offset"] += found["begin"]
                elif partial:
                    row["line_in_scan"] = row.pop("line")
                rows.append({"file": ntpath.basename(name), **row}
                            if wildcard else row)
            if not wildcard:
                extras.update(encoding=found["encoding"], size=found["size"])
                if partial:
                    extras["scanned_bytes"] = found["size"] - found["begin"]
    except _IsDirectory:
        return _bad_arg("search", f"{path} is a directory",
                        "name a file, or a wildcard such as "
                        rf"path='{path.rstrip(chr(92))}\*.log'")
    except _RegexTimeout as exc:
        return _too_slow("search", str(exc))
    except AgentRpcError as exc:
        return _rpc_error("search", exc)
    if failed:
        if not scanned:
            return _file_error("search", failed[0]["file"],
                               RemoteFileError(failed[0]["error"]))
        extras["files_failed"] = failed[:_SHOWN]
        limits.add("file_unreadable")
        warnings.append(f"{len(failed)} files could not be read")
    if wildcard:
        extras["files_scanned"] = scanned
    extras["match_total"] = total
    if total > len(rows):
        extras["note"] = (f"the last {len(rows)} of {total} matches; raise "
                          "max_matches= or narrow the pattern")
    return {"rows": rows, "extras": extras, "warnings": warnings,
            "coverage": coverage("scan-window",
                                 "partial" if limits else "complete",
                                 *sorted(limits))}


# ---------------------------------------------------------------------------
# wait
# ---------------------------------------------------------------------------

class _Follow:
    """How far into one file a wait has read."""

    def __init__(self, c, path: str, from_offset: int) -> None:
        self.c = c
        self.path = path
        self.from_offset = from_offset
        self.pos = -1                   # -1 until the first look
        self.size = 0
        self.exists = False             # at the last look
        self.carry = b""                # the unterminated last line
        self.anchor = b""               # the bytes just before pos
        self.encoding = ""
        self.skip = False               # the first line is a fragment
        self.rotated = False
        self.unread = False             # older content was never looked at

    def restart(self) -> None:
        self.pos, self.carry, self.anchor = 0, b"", b""
        self.encoding, self.skip, self.rotated = "", False, True

    def missing(self) -> None:
        """The file is not there: whatever appears is new content."""
        self.size, self.exists = 0, False
        if self.pos < 0:
            self.pos = 0
        elif self.pos:
            self.restart()

    async def read(self) -> list[tuple[int, str]]:
        """``(offset, line)`` of what became readable since the last call,
        the unterminated last line included."""
        probe = await self.c.file_read_tail(self.path, _ANCHOR)
        self.size, tail = probe["size"], probe["data"]
        self.exists = True
        if self.pos < 0:
            self._begin(tail)
        else:
            same = min(len(tail), len(self.anchor))
            if self.size < self.pos or (
                    self.size == self.pos and same
                    and tail[-same:] != self.anchor[-same:]):
                self.restart()
        if self.size <= self.pos:
            return []
        if self.size - self.pos > _WAIT_UNREAD_MAX:
            self.pos = (self.size - _WAIT_UNREAD_MAX) & ~1
            self.carry, self.anchor = b"", b""
            self.skip = self.unread = True
        chunk = await self._fetch()
        if chunk is None:               # replaced: the next call starts over
            self.restart()
            return []
        self.pos += len(chunk)
        self.anchor = (self.anchor + chunk)[-_ANCHOR:]
        return self._lines(self.carry + chunk)

    def _begin(self, tail: bytes) -> None:
        if self.from_offset < 0:
            self.pos, self.anchor = self.size, tail
        elif not self.from_offset:
            start = max(0, self.size - _WAIT_EXISTING) & ~1
            self.pos = max(0, start - 2)
            self.skip = self.unread = self.pos > 0
        elif self.from_offset <= self.size:
            self.pos = self.from_offset
        else:
            self.restart()

    async def _fetch(self) -> bytes | None:
        """The bytes from ``pos`` on, or None when what comes before them is
        no longer what was read (the file was replaced)."""
        start = self.pos - len(self.anchor)
        want = self.size - start
        data: bytes | None = None
        if want + _GROWTH <= TAIL_RPC_MAX:
            got = await self.c.file_read_tail(self.path, want + _GROWTH)
            if got["offset"] <= start:
                data = got["data"][start - got["offset"]:]
        if data is None:                # too much for one tail: a range
            fd, tmp = tempfile.mkstemp(prefix="pry_wait_", suffix=".bin")
            os.close(fd)
            try:
                await self.c.file_read_range(self.path, start, want, tmp)
                data = await asyncio.to_thread(Path(tmp).read_bytes)
            finally:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
        if not data.startswith(self.anchor):
            return None
        return data[len(self.anchor):]

    def _lines(self, buf: bytes) -> list[tuple[int, str]]:
        encoding = self.encoding
        if not encoding:
            encoding = worker.sniff(buf[:8192])[0]
            if encoding == "binary":
                encoding = "utf-8"
            if len(buf) >= 8 or b"\n" in buf:
                self.encoding = encoding
        at = self.pos - len(buf)
        lines, used = worker.split_lines(buf, encoding)
        self.carry = buf[used:]
        step = len("\n".encode(encoding))
        out: list[tuple[int, bytes]] = []
        for raw in lines:
            out.append((at, raw))
            at += len(raw) + step
        if self.skip and out:
            del out[0]
            self.skip = False
        if len(self.carry) > _MiB:      # no newline in sight: a line anyway
            out.append((at, self.carry))
            self.carry = b""
        if self.carry and not self.skip:
            out.append((at, self.carry))
        return [(offset, worker.decode(raw, encoding)[0].lstrip("\ufeff"))
                for offset, raw in out]


async def _last_lines(c, path: str) -> list[str]:
    """The last few lines, short: what a wait that was not met shows."""
    try:
        got = await c.file_read_tail(path, 4096)
    except RemoteFileError:
        return []
    data, offset = got["data"], got["offset"]
    if offset % 2:                      # keep UTF-16 units whole
        data = data[1:]
    encoding = worker.sniff(data)[0]
    if encoding == "binary":
        return []
    lines, used = worker.split_lines(data, encoding)
    if data[used:]:
        lines.append(data[used:])
    if offset and len(lines) > 1:
        del lines[0]
    return [worker.cut(worker.decode(raw, encoding)[0].lstrip("\ufeff"))
            for raw in lines[-_SHOWN:]]


def _answer(condition: str, met: bool, started: float) -> dict[str, Any]:
    return {"ok": True, "condition": condition, "met": met,
            "timed_out": not met,
            "waited_s": round(time.monotonic() - started, 2)}


async def _wait_path(c, path: str, *, gone: bool, budget: float,
                     started: float) -> dict[str, Any]:
    first = True
    while True:
        what = await _stat(c, path)
        met = (what == "missing") == gone
        if met or time.monotonic() - started + WAIT_POLL_S > budget:
            break
        first = False
        await asyncio.sleep(WAIT_POLL_S)
    out = _answer("gone" if gone else "exists", met, started)
    if met:
        out["matched_existing"] = first
    if what == "dir":
        out["is_dir"] = True
    elif what == "file":
        try:
            out["size"] = (await c.file_read_tail(path, 1))["size"]
        except RemoteFileError:
            pass                        # locked: it exists all the same
        if not met:
            out["tail"] = await _last_lines(c, path)
    return out


async def _wait_line(c, follow: _Follow, pattern: str, *, budget: float,
                     started: float) -> dict[str, Any]:
    path = follow.path
    if await _stat(c, path) == "dir":
        return _bad_arg("wait", f"{path} is a directory and pattern= reads "
                        "lines", "name the log file, or drop pattern= to wait "
                                 "for the directory")
    first = True
    looked = existing = False       # existing: what matched was there before
    hits: list[list] = []
    lines: list[tuple[int, str]] = []
    while True:
        unreadable = None
        lines = []
        try:
            lines = await follow.read()
            existing, looked = not looked, True
        except RemoteFileError as exc:
            if exc.win32 in (2, 3):
                follow.missing()
                looked = True
            elif first and exc.win32 == 5:
                return _file_error("wait", path, exc)
            else:       # a writer's lock or a pending delete can pass
                unreadable = exc
        if lines:
            texts = [text for _, text in lines]
            hits = (await _run_worker(
                {"op": "match", "pattern": pattern, "lines": texts},
                REGEX_TIMEOUT_S + sum(map(len, texts)) / (32 * _MiB)))["hits"]
        if hits or time.monotonic() - started + WAIT_POLL_S > budget:
            break
        first = False
        await asyncio.sleep(WAIT_POLL_S)
    if unreadable is not None:
        return _file_error("wait", path, unreadable)
    pos = max(follow.pos, 0)
    line_start = pos if follow.skip else pos - len(follow.carry)
    # an unterminated line that matched counts as read
    if any(lines[i][0] >= line_start for i, _ in hits):
        line_start = pos
    out = _answer("match", bool(hits), started)
    out.update(size=follow.size, next_offset=line_start)
    if hits:
        out.update(
            matched_existing=existing, match_total=len(hits),
            matches=[{"offset": lines[i][0], "text": text}
                     for i, text in hits[-_SHOWN:]])
    elif follow.size:
        out["tail"] = await _last_lines(c, path)
    elif not follow.exists:
        out["note"] = "the file does not exist"
    if follow.rotated:
        out["rotated"] = True
    if follow.unread:
        out["note"] = ("older content was not looked at: a wait reads at most "
                       "the last 1 MiB of what is already there")
    return out


async def wait(c, path: str, pattern: str, *, timeout_s: float,
               from_offset: int, gone: bool) -> dict[str, Any]:
    """Block until ``path`` exists (``gone``: does not), or a line of it
    matches ``pattern``. Not met in time is an answer, not an error."""
    if gone and pattern:
        return _bad_arg("wait", "gone=true waits for the file to disappear "
                        "and takes no pattern=", "drop one of the two")
    if from_offset < -1:
        return _bad_arg("wait", f"from_offset={from_offset}",
                        "0 = existing content counts, -1 = only what is "
                        "written from now on, N = from byte N")
    bad = _bad_regex("wait", pattern)
    if bad:
        return bad
    leaf = ntpath.basename(path)
    if "*" in leaf or "?" in leaf:
        return _bad_arg("wait", f"{path!r} is a wildcard; wait takes one path",
                        "find the file with file_manage(action='list_dir')")
    budget = min(timeout_s if timeout_s > 0 else 30.0, WAIT_MAX_S)
    started = time.monotonic()
    follow = _Follow(c, path, from_offset)
    try:
        if pattern:
            return await _wait_line(c, follow, pattern, budget=budget,
                                    started=started)
        return await _wait_path(c, path, gone=gone, budget=budget,
                                started=started)
    except _RegexTimeout as exc:
        return _too_slow("wait", str(exc))
    except RemoteFileError as exc:
        return _file_error("wait", path, exc)
    except AgentRpcError as exc:
        # lost mid-wait is not "not met"; say where to take up again
        out = _rpc_error("wait", exc)
        out["waited_s"] = round(time.monotonic() - started, 2)
        if follow.pos >= 0:
            out["next_offset"] = follow.pos - len(follow.carry)
        return out
