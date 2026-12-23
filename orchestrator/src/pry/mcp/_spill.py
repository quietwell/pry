"""Auto-spill: replace over-budget response payloads with on-disk artifacts.

Layer 2 of the hard cutover. Every envelope produced by `_guard` flows
through `maybe_spill(env, budget_bytes, spill_dir)` in `_envelope.finalize`.
When the serialized envelope exceeds the byte budget, the largest field in
`data` is written to `<spill_dir>/<sha256>.<ext>` and the inline value is
replaced by a small preview plus an `env["artifact"]` slot the caller uses
to fetch the rest.

The caller retrieves spilled content via a new action on `file_manage`:

    file_manage(action="read_artifact", sha256=..., offset=..., length=...)
    file_manage(action="read_artifact", sha256=..., page=..., page_size=...)

Those answers are never spilled themselves: they are cut to the budget
(:func:`read_page`, :func:`fit_rows`) and carry the call for the rest.

Content types:
    hex     — the field was a hex string, written as raw bytes (.bin)
    text    — the field was arbitrary text (.txt)
    jsonl   — list of records, one per line, indexed by a .idx sidecar
    json    — structured payload (dict / list of scalars) written pretty
    listing — text listing that grows in "pages" (IDA disasm / decompile); rare

Sha256 is over the RAW bytes written to disk, so identical payloads dedupe.
A sidecar `.idx` next to a `.jsonl` file holds the byte offset of each row
so `read_rows(page, page_size)` seeks in O(1).
"""
from __future__ import annotations

import hashlib
import io
import json
import logging
import os
import re
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Callable, Iterable

log = logging.getLogger(__name__)

# Field names that carry byte-buffer content. Their string value is either
# hex-encoded bytes (default) or plain text (some tools).
_HEX_FIELDS: frozenset[str] = frozenset({
    "hex", "bytes_hex", "raw", "content_hex", "dump",
})
_TEXT_FIELDS: frozenset[str] = frozenset({
    "stdout", "stderr", "output", "text", "payload", "roundtrip",
    "cmd_output", "content", "listing",
})
# Fields we should never spill — they are metadata, not payload.
_NEVER_SPILL: frozenset[str] = frozenset({
    "summary", "artifact", "warnings", "error", "kind", "tool", "action", "ok",
    "size", "size_bytes", "item_count", "item_total", "sha256", "preview",
    "count", "truncated", "next_cursor", "next_page", "elapsed_ms",
    "encoding", "replay_hint", "content_type",
})

_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")


def _replay_hint(sha: str, ct: str) -> str:
    """How to get the rest of a spilled payload back, per content type.

    For `text` — which is what a spilled ``stdout``/``stderr``/``output``
    field is — searching is almost always what the caller wants, and
    ``grep_artifact`` already does regex-with-context over the file
    locally with no target contact. The hint used to name only
    ``read_artifact(offset=0)``, so at the one moment a caller held a
    truncated multi-megabyte command output, it told them to page through
    it from the first byte. Naming the search verb first is the whole
    point of this function.

    Binary content gets no grep suggestion (regex over a hex blob is the
    wrong advice) and `jsonl` keeps its row-paging hint.
    """
    read = f"file_manage(action='read_artifact', sha256='{sha}'"
    if ct == "jsonl":
        return f"{read}, page=0, page_size=64)"
    if ct in ("text", "listing"):
        return (
            f"file_manage(action='grep_artifact', sha256='{sha}', "
            f"pattern='...') to search; {read}, tail_lines=50) for the "
            f"end; {read}, offset=0) for the start"
        )
    if ct == "json":
        return f"{read}, offset=0)"
    return f"{read}, offset=0)"


# ---------------------------------------------------------------------------
# Public: read a spilled artifact back
# ---------------------------------------------------------------------------

#: Per-read ceiling, so one read cannot blow the caller's budget.
_MAX_READ = 4 * 1024 * 1024

#: How far back from EOF a `tail_lines` read may scan for line starts.
#: A log line past this is read as one truncated line rather than
#: dragging the whole file into memory.
_TAIL_SCAN_CAP = 4 * 1024 * 1024


def _tail_window(path: Path, total: int, *, tail_lines: int,
                 tail_bytes: int) -> int:
    """Byte offset where a tail read should start.

    `tail_bytes` is exact. `tail_lines` walks back from EOF counting
    newlines, capped at `_TAIL_SCAN_CAP`, and lands on the byte after the
    (n+1)-th newline from the end so the first line returned is whole.
    """
    if tail_bytes > 0:
        return max(0, total - min(int(tail_bytes), _MAX_READ))
    want = max(1, int(tail_lines))
    scan = min(total, _TAIL_SCAN_CAP)
    with path.open("rb") as f:
        f.seek(total - scan)
        blob = f.read(scan)
    # Walk back over newlines. A trailing newline does not open a line.
    end = len(blob)
    if end and blob[-1:] == b"\n":
        end -= 1
    seen = 0
    pos = end
    while pos > 0:
        nl = blob.rfind(b"\n", 0, pos)
        if nl < 0:
            # Fewer than `want` lines in the scanned window: if we
            # scanned the whole file, start at 0; otherwise the window
            # boundary is the honest start.
            return (total - scan) if scan < total else 0
        seen += 1
        pos = nl
        if seen >= want:
            return (total - scan) + nl + 1
    return (total - scan) if scan < total else 0


def _span(path: Path, total: int, *, offset: int, length: int,
          tail_lines: int, tail_bytes: int) -> tuple[int, int, bool]:
    """``(offset, length, is_tail)`` of the byte range a read asks for."""
    tail_lines = max(0, int(tail_lines))
    tail_bytes = max(0, int(tail_bytes))
    want_tail = bool(tail_lines or tail_bytes)
    if want_tail and int(offset or 0) > 0:
        raise ValueError(
            "read_slice: tail_lines/tail_bytes and offset are mutually "
            "exclusive — pass one or the other")
    if want_tail:
        offset = _tail_window(path, total, tail_lines=tail_lines,
                              tail_bytes=tail_bytes)
        return offset, min(total - offset, _MAX_READ), True
    offset = max(0, int(offset))
    length = min(int(length) if length > 0 else total - offset,
                 total - offset, _MAX_READ)
    return offset, max(0, length), False


def read_slice(sha256: str, spill_dir: Path,
               offset: int = 0, length: int = 0,
               *, path: Path | None = None,
               tail_lines: int = 0, tail_bytes: int = 0) -> dict[str, Any]:
    """Read a byte range from a spilled artifact. Works for .bin / .txt / .json.
    `length=0` reads to EOF (bounded by 4 MiB per read to keep responses
    within the caller's budget). Returns a dict suitable for use as an
    envelope's `data` field.

    `tail_lines` / `tail_bytes` read from the END instead: the caller gets
    the last N lines (line-aligned, for text content types) or the last N
    bytes without having to learn the size first. The result reports
    `tail: True` and the `offset` it landed on, so a follow-up ranged read
    knows where it is in the file. Passing a tail with a non-zero `offset`
    is a caller error — :class:`ValueError`, since one or the other.

    `path=` reads a resolved artifact file directly — the
    whole-store sha index (``_artifacts.find_artifact_by_sha``) finds
    dumps/ingested payloads that never passed through spill/."""
    if path is None:
        path = _resolve_by_sha(sha256, spill_dir)
        _touch(path)  # LRU: a read keeps the payload alive in the sweep
    total = path.stat().st_size
    offset, length, want_tail = _span(path, total, offset=offset,
                                      length=length, tail_lines=tail_lines,
                                      tail_bytes=tail_bytes)

    with path.open("rb") as f:
        f.seek(offset)
        data = f.read(length)

    ct = _content_type_from_ext(path.suffix)
    result: dict[str, Any] = {
        "sha256": sha256,
        "content_type": ct,
        "size": total,
        "offset": offset,
        "length": len(data),
        "next_offset": offset + len(data) if offset + len(data) < total else None,
    }
    if want_tail:
        result["tail"] = True
        result["from_offset"] = offset
    if ct in _TEXT_TYPES:
        text = data.decode("utf-8", errors="replace")
        result["text"] = text
        if want_tail:
            result["lines_returned"] = len(text.splitlines())
    else:
        result["hex"] = data.hex()
    return result


def read_rows(sha256: str, spill_dir: Path,
              page: int = 0, page_size: int = 64,
              offset: int = 0, tail: int = 0) -> dict[str, Any]:
    """Read a page of rows from a .jsonl spill using the .idx sidecar for
    O(1) seek. ``offset`` > 0 is a row index and wins over ``page``;
    ``tail`` > 0 reads the last that many rows instead. Returns a dict
    with `items` and next-page metadata suitable for envelope data."""
    path = _resolve_by_sha(sha256, spill_dir)
    if path.suffix != ".jsonl":
        raise ValueError(
            f"read_rows: artifact {sha256[:12]}... is not a .jsonl spill "
            f"(got {path.suffix}); use offset/length reads instead"
        )
    idx_path = path.with_suffix(".idx")
    if not idx_path.exists():
        raise FileNotFoundError(
            f"read_rows: index sidecar missing for {sha256[:12]}..."
        )
    _touch(path)

    offsets: list[int] = json.loads(idx_path.read_text(encoding="utf-8"))
    total = len(offsets)
    page = max(0, int(page))
    page_size = max(1, min(int(page_size), 1000))
    offset = max(0, int(offset))
    start = offset or page * page_size
    if tail:
        page_size = max(1, min(int(tail), 1000))
        start = max(0, total - page_size)
    end = min(start + page_size, total)

    items: list[dict] = []
    if start < total:
        with path.open("rb") as f:
            f.seek(offsets[start])
            end_off = offsets[end] if end < total else path.stat().st_size
            blob = f.read(end_off - offsets[start])
        for line in blob.splitlines():
            if not line.strip():
                continue
            items.append(json.loads(line))

    result: dict[str, Any] = {
        "sha256": sha256,
        "content_type": "jsonl",
        "items": items,
    }
    if tail:
        result["tail"] = True
    elif not offset:
        result["page"] = page
    result.update(page_size=page_size, item_count=len(items),
                  item_total=total, offset=start,
                  next_offset=end if end < total else None)
    if "page" in result and end < total:
        result["next_page"] = page + 1
    return result


# ---------------------------------------------------------------------------
# Public: read-back answers, cut to the budget instead of spilled
# ---------------------------------------------------------------------------

#: serialized size of a ``read_artifact`` byte page when no ``length=`` is sent
PAGE_BYTES = 16 * 1024

#: a row or line this small is never shortened: the envelope is what is over
_KEEP_WHOLE = 256

#: key under which a read-back handler leaves its cut in ``data``; ``_emit``
#: calls it with the finished envelope and does not spill that answer
FIT_KEY = "_fit"


def _over(env: dict, budget: int) -> bool:
    return budget > 0 and len(json.dumps(env, default=str)) > budget


def fit_units(env: dict, budget: int, units: int,
              render: Callable[[int], None], *, floor: int = 1) -> int:
    """``render(k)`` writes k units of a page into ``env``. Leaves it at the
    largest k <= ``units`` whose answer fits ``budget``, never below
    ``floor`` (a page must advance), and returns that k. ``budget`` <= 0
    keeps all of them."""
    render(units)
    if units <= floor or not _over(env, budget):
        return units
    low, high = floor, units - 1
    while low < high:
        mid = (low + high + 1) // 2
        render(mid)
        if _over(env, budget):
            high = mid - 1
        else:
            low = mid
    render(low)
    return low


def _shorten(value: Any, cap: int) -> Any:
    if isinstance(value, str) and len(value) > cap + 24:
        return f"{value[:cap]}...[{len(value) - cap} chars cut]"
    if isinstance(value, dict):
        return {k: _shorten(v, cap) for k, v in value.items()}
    if isinstance(value, list):
        return [_shorten(v, cap) for v in value]
    return value


def fit_rows(env: dict, budget: int, key: str,
             count: Callable[[int], None]) -> None:
    """Cut the rows (or characters) under ``data[key]`` to ``budget``;
    ``count(k)`` writes the counters and continuation for k of them. A row
    over the budget on its own is shortened, never dropped."""
    data = env["data"]
    rows = data[key]

    def render(k: int) -> None:
        data[key] = rows[:k]
        count(k)

    k = fit_units(env, budget, len(rows), render)
    if (k != 1 or isinstance(rows, str) or not _over(env, budget)
            or len(json.dumps(rows[0], default=str)) <= _KEEP_WHOLE):
        return
    row = rows[0]
    data["note"] = ("one row is over the response budget and was shortened; "
                    "verbosity='raw' returns it whole")

    def strings(cap: int) -> None:
        data[key] = [_shorten(row, cap)]

    fit_units(env, budget, budget, strings, floor=32)
    if _over(env, budget):      # too many fields or elements for that
        text = json.dumps(row, default=str)

        def prefix(n: int) -> None:
            data[key] = [{"cut_row": text[:n]}]

        fit_units(env, budget, min(len(text), budget), prefix, floor=64)


def _char_end(raw: bytes, n: int) -> int:
    """``n`` moved back so ``raw[:n]`` does not end inside a UTF-8 character;
    where that would leave nothing, forward to the end of that character."""
    for i in range(n - 1, max(n - 4, -1), -1):
        lead = raw[i]
        if lead & 0xC0 == 0x80:
            continue
        need = (4 if lead >= 0xF0 else 3 if lead >= 0xE0
                else 2 if lead >= 0xC0 else 1)
        if i + need <= n:
            break
        if i:
            return i
        end = n
        while end < min(need, len(raw)) and raw[end] & 0xC0 == 0x80:
            end += 1
        return end
    return n


def _tail_begin(raw: bytes, begin: int, *, cut: bool) -> int:
    """Where a tail starting at ``raw[begin]`` really starts: on the next
    line when it was cut mid-line, and never inside a UTF-8 character (a
    tail shorter than the last character takes all of it)."""
    if cut and raw[begin - 1:begin] != b"\n":
        newline = raw.find(b"\n", begin, len(raw) - 1)
        if newline >= 0:
            return newline + 1
    start, end = begin, min(begin + 3, len(raw))
    while start < end and raw[start] & 0xC0 == 0x80:
        start += 1
    if start < len(raw):
        return start
    first = max(0, len(raw) - 4)
    while begin > first and raw[begin] & 0xC0 == 0x80:
        begin -= 1
    return begin


def _offer_next(env: dict, sha256: str, again: dict,
                where: dict | None) -> None:
    """Set (or drop) the ready-to-run call for the rest of an artifact."""
    if where is None:
        env.pop("next", None)
        return
    args = {"action": "read_artifact", "sha256": sha256, **where, **again}
    env["next"] = {"page": {"tool": "file_manage", "action": "read_artifact",
                            "args": args}}


def _bytes_answer(sha256: str, path: Path, *, budget: int, offset: int,
                  length: int, tail_lines: int, tail_bytes: int,
                  again: dict) -> dict[str, Any]:
    total = path.stat().st_size
    asked = int(length)
    offset, want, tail = _span(path, total, offset=offset, length=length,
                               tail_lines=tail_lines, tail_bytes=tail_bytes)
    ct = _content_type_from_ext(path.suffix)
    is_text = ct in _TEXT_TYPES
    field = "text" if is_text else "hex"
    if asked > 0:
        again = {"length": asked, **again}
    elif budget > 0 and not tail:
        budget = min(budget, PAGE_BYTES)
    # a byte serializes to at least one character: no page outgrows the budget
    units = min(want, budget) if budget > 0 else want
    # both read a few bytes past the range: a tail before it (line start,
    # start of its first character), a page after it (end of its last one)
    base = max(0, total - units - 4) if tail else offset
    with path.open("rb") as f:
        f.seek(base)
        raw = f.read(total - base if tail else units + 4)

    result: dict[str, Any] = {
        "sha256": sha256, "content_type": ct, "size": total,
        "offset": offset, "length": 0, "next_offset": None,
    }
    if tail:
        result.update(tail=True, from_offset=offset)

    def fit(env: dict) -> None:
        data = env["data"]

        def render(n: int) -> None:
            cut = n < want
            if tail:
                begin = len(raw) - n
                if is_text:
                    begin = _tail_begin(raw, begin, cut=cut)
                chunk, start = raw[begin:], base + begin
                data["from_offset"] = start
            else:
                end = (_char_end(raw, n)
                       if is_text and offset + n < total else n)
                chunk, start = raw[:end], offset
            after = start + len(chunk)
            data.update(offset=start, length=len(chunk),
                        next_offset=after if after < total else None)
            data[field] = (chunk.decode("utf-8", errors="replace")
                           if is_text else chunk.hex())
            if tail and is_text:
                data["lines_returned"] = len(data[field].splitlines())
            data.pop("note", None)
            if cut and len(chunk) < want and (tail or asked > 0):
                data["note"] = (
                    "cut to the response budget: the requested tail starts "
                    f"at offset={offset}" if tail else
                    "cut to the response budget; next continues")
            _offer_next(env, sha256, again,
                        {"offset": after} if after < total else None)

        fit_units(env, budget, units, render, floor=min(units, 64))

    result[FIT_KEY] = fit
    return result


def _rows_answer(sha256: str, spill_dir: Path, *, budget: int, offset: int,
                 page: int, page_size: int, again: dict,
                 tail_lines: int = 0) -> dict[str, Any]:
    result = read_rows(sha256, spill_dir, page=page, page_size=page_size,
                       offset=offset, tail=tail_lines)
    paged = "page" in result        # addressed by page, not by row offset
    start, total = result["offset"], result["item_total"]
    fetched = result["item_count"]
    if result["page_size"] != 64:
        again = {"page_size": result["page_size"], **again}

    def fit(env: dict) -> None:
        data = env["data"]

        def count(k: int) -> None:
            end = start + k
            data["item_count"] = k
            data["next_offset"] = end if end < total else None
            data.pop("next_page", None)
            if paged and k == fetched and end < total:
                data["next_page"] = data["page"] + 1
            data.pop("note", None)
            if k < fetched:
                data["note"] = (f"{k} of {fetched} rows fit the response "
                                "budget; next continues")
            _offer_next(env, sha256, again,
                        {"offset": end} if end < total else None)

        def count_tail(k: int) -> None:
            data["items"] = data["items"][::-1]
            data.update(item_count=k, offset=total - k, next_offset=None)
            data.pop("note", None)
            if k < fetched:
                data["note"] = (
                    f"the last {k} of {fetched} rows fit the response budget; "
                    f"the earlier ones start at offset={start}")
            env.pop("next", None)

        if tail_lines:
            # newest first while cutting, so what is dropped is the oldest
            data["items"] = data["items"][::-1]
            fit_rows(env, budget, "items", count_tail)
        else:
            fit_rows(env, budget, "items", count)

    result[FIT_KEY] = fit
    return result


def _listing_answer(sha256: str, spill_dir: Path, *, budget: int,
                    offset: int, page: int, page_size: int,
                    again: dict, tail_lines: int = 0) -> dict[str, Any]:
    result, lines, more = read_listing_page(sha256, spill_dir, page=page,
                                        page_size=page_size, offset=offset,
                                        tail=tail_lines)
    paged = "page" in result
    first = result["offset"]
    if int(page_size) >= 1024:
        again = {"page_size": result["page_size"], **again}

    def fit(env: dict) -> None:
        data = env["data"]

        def render(k: int) -> None:
            chunk = b"".join(lines[-k:] if tail_lines else lines[:k])
            cut = k < len(lines)
            if tail_lines:
                start = first + len(lines) - k
                data.update(text=chunk.decode("utf-8", errors="replace"),
                            item_count=len(chunk), lines_returned=k,
                            offset=start, next_offset=None)
                data.pop("note", None)
                if cut:
                    data["note"] = (
                        f"the last {k} of {len(lines)} lines fit the response "
                        f"budget; the earlier ones start at offset={first}")
                env.pop("next", None)
                return
            rest = cut or more
            # a byte chunk ending mid-line has no line to resume from
            on_line = cut or chunk.endswith(b"\n")
            data.update(text=chunk.decode("utf-8", errors="replace"),
                        item_count=len(chunk), lines_returned=k,
                        next_offset=first + k if rest and on_line else None)
            data.pop("next_page", None)
            data.pop("note", None)
            if cut:
                data["note"] = (f"{k} of {len(lines)} lines fit the response "
                                "budget; next continues")
            elif more and paged:
                data["next_page"] = data["page"] + 1
            where = None
            if rest:
                where = ({"page": data["next_page"]} if "next_page" in data
                         else {"offset": first + k})
            _offer_next(env, sha256, again, where)

        k = fit_units(env, budget, len(lines), render)
        if not lines:
            return
        line = lines[-1] if tail_lines else lines[0]
        if k != 1 or not _over(env, budget) or len(line) <= _KEEP_WHOLE:
            return
        data["note"] = ("one line is over the response budget and was "
                        "shortened; verbosity='raw' returns it whole")

        def prefix(n: int) -> None:
            end = _char_end(line, n)
            data["item_count"] = end
            data["text"] = (line[:end].decode("utf-8", errors="replace")
                            + f"...[{len(line) - end} bytes cut]\n")

        fit_units(env, budget, min(len(line), budget), prefix, floor=64)

    result[FIT_KEY] = fit
    return result


def _refuse_byte_args(rows: bool, *, offset: int, page: int, length: int,
                      tail_lines: int, tail_bytes: int) -> None:
    """:class:`ValueError` for what a row or line artifact cannot answer:
    silently reading the first page instead looked like the answer."""
    if int(length) > 0:
        what = ".jsonl artifact is read by rows" if rows \
            else ".listing artifact is read by lines"
        raise ValueError(
            f"read_artifact: length= counts bytes and a {what}: use "
            "page_size= with offset=, or tail_lines=N")
    if rows and int(tail_bytes) > 0:
        raise ValueError(
            "read_artifact: tail_bytes= would cut a .jsonl row in half: use "
            "tail_lines=N for the last N rows")
    if (int(tail_lines) > 0 or int(tail_bytes) > 0) \
            and (int(offset) > 0 or int(page) > 0):
        raise ValueError(
            "read_artifact: tail_lines/tail_bytes and offset/page are "
            "mutually exclusive: pass one or the other")


def read_page(sha256: str, spill_dir: Path, *, budget: int,
              offset: int = 0, length: int = 0,
              tail_lines: int = 0, tail_bytes: int = 0,
              page: int = 0, page_size: int = 64,
              path: Path | None = None,
              max_bytes: int = 0, verbosity: str = "normal") -> Any:
    """The ``read_artifact`` answer for any artifact: ``data`` carrying
    under :data:`FIT_KEY` the cut to the call's budget (``max_bytes``, else
    ``budget``; <= 0 or ``verbosity='raw'`` cuts nothing). ``path=`` is a
    store artifact outside spill/, read as bytes."""
    again: dict[str, Any] = {}
    if max_bytes:
        again["max_bytes"] = budget = int(max_bytes)
    if verbosity == "raw":
        again["verbosity"] = "raw"
        budget = -1
    if path is None:
        stem = sha256.lower()
        listing = (spill_dir / f"{stem}.listing").exists()
        rows = not listing and (spill_dir / f"{stem}.jsonl").exists()
        if listing or rows:
            _refuse_byte_args(rows, offset=offset, page=page, length=length,
                              tail_lines=tail_lines, tail_bytes=tail_bytes)
        # a listing is plain text, so a byte tail reads it like any other
        if listing and not int(tail_bytes) > 0:
            return _listing_answer(sha256, spill_dir, budget=budget,
                                   offset=offset, page=page,
                                   page_size=page_size, again=again,
                                   tail_lines=max(0, int(tail_lines)))
        if rows:
            return _rows_answer(sha256, spill_dir, budget=budget,
                                offset=offset, page=page,
                                page_size=page_size, again=again,
                                tail_lines=max(0, int(tail_lines)))
        path = _resolve_by_sha(sha256, spill_dir)
        _touch(path)
    return _bytes_answer(sha256, path, budget=budget, offset=offset,
                         length=length, tail_lines=tail_lines,
                         tail_bytes=tail_bytes, again=again)


# ---------------------------------------------------------------------------
# Public: spill a payload if it's over budget
# ---------------------------------------------------------------------------

def maybe_spill(env: dict, *, budget_bytes: int, spill_dir: Path,
                preview_bytes: int = 512,
                artifacts_root: Path | None = None,
                ledger: Any | None = None,
                request: dict | None = None) -> dict:
    """If the envelope's serialized size is over budget, pick the biggest
    field in `data` and spill it. Mutates `env` in place and returns it.

    Rules:
      * Never spill from `error`, `summary`, `warnings`, or top-level metadata.
      * Prefer known byte-buffer fields (hex, bytes_hex, stdout, ...).
      * Fall back to the largest value in `data` by serialized size.
      * Skip when `data` isn't a dict/list (nothing to peel off).
      * Skip when budget is <= 0 (caller disabled spill).

    Part 3 evidence wiring: the keyword args `artifacts_root`, `ledger`,
    and `request` default to None, and a bare call behaves exactly as
    before. When all three are wired (from `_emit`), a successful spill
    ALSO retains the complete pre-spill payload as an evidence record and
    sets `env["evidence"]` with a `continuation` handle pointing at
    `knowledge_manage(action='evidence_get')` — `continuation` supersedes
    the legacy `replay_hint`, which is kept unchanged for back-compat.
    A producer-stamped `env["evidence"]` (heavy tools with detail=)
    already owns the complete record; only the continuation is added then.
    """
    if budget_bytes is None or budget_bytes <= 0:
        return env

    try:
        current_size = len(json.dumps(env, default=str))
    except (TypeError, ValueError):
        return env

    if current_size <= budget_bytes:
        return env

    data = env.get("data")
    if not isinstance(data, (dict, list)):
        return env

    spill_dir.mkdir(parents=True, exist_ok=True)
    wired = artifacts_root is not None and ledger is not None

    # Case 1: data is a list of records — spill the whole list as .jsonl.
    if isinstance(data, list):
        if _spill_list(env, data, spill_dir, preview_bytes=preview_bytes):
            _mark_truncated(env)
            if wired:
                _evidence_after_spill(env, data=data,
                                      artifacts_root=artifacts_root,
                                      ledger=ledger, request=request,
                                      field="data")
        return env

    # Case 2: data is a dict — find the biggest spillable field.
    field_name, field_value = _pick_biggest_field(data)
    if field_name is None:
        return env

    original = dict(data) if wired else None
    if _spill_field(env, data, field_name, field_value, spill_dir,
                    preview_bytes=preview_bytes):
        _mark_truncated(env)
        if wired:
            _evidence_after_spill(env, data=original,
                                  artifacts_root=artifacts_root,
                                  ledger=ledger, request=request,
                                  field=field_name)
    return env


def _evidence_after_spill(env: dict, *, data: Any,
                          artifacts_root: Path | None,
                          ledger: Any, request: dict | None,
                          field: str) -> None:
    """Part 3: retain the pre-spill payload as an evidence record after a
    successful spill. Best-effort — the spill itself already succeeded, so
    retention failures only skip the `evidence` block."""
    try:
        from .evidence import store as _ev_store
    except Exception:  # pragma: no cover — import safety
        return
    # evidence_get counts characters of a string field, rows of a list
    limit = 4096 if isinstance(data, dict) \
        and isinstance(data.get(field), str) else 64
    block = env.get("evidence")
    if isinstance(block, dict) and block.get("evidence_id"):
        # Heavy tool already retained the complete record; just add the
        # continuation handle (the payload was NOT fully delivered inline).
        block.setdefault(
            "continuation",
            _ev_store.continuation(str(block["evidence_id"]), limit=limit))
        return
    if data is None:
        return
    if artifacts_root is None:
        return
    try:
        _record, ev_block = _ev_store.retain_record(
            request=request or {}, data=data,
            artifacts_root=artifacts_root, ledger=ledger,
            tool=str(env.get("tool") or ""),
            action=str(env.get("action") or ""),
            detail="complete", operation=f"spill:{field}")
        # The inline payload was NOT fully delivered — the continuation
        # is mandatory for spill-path evidence (Task 3.3).
        ev_block["continuation"] = _ev_store.continuation(
            str(ev_block["evidence_id"]), limit=limit)
        env["evidence"] = ev_block
    except Exception as exc:  # noqa: BLE001 — retention is best-effort
        log.warning("evidence retention after spill dropped: %s", exc)


# ---------------------------------------------------------------------------
# Internals
# ---------------------------------------------------------------------------

def _resolve_by_sha(sha256: str, spill_dir: Path) -> Path:
    if not sha256 or not re.fullmatch(r"[0-9a-fA-F]{64}", sha256):
        raise ValueError(f"invalid sha256 {sha256!r}")
    for ext in (".bin", ".txt", ".jsonl", ".json", ".listing"):
        p = spill_dir / f"{sha256.lower()}{ext}"
        if p.exists():
            return p
    raise FileNotFoundError(
        f"no spilled artifact with sha256 {sha256[:12]}... in {spill_dir}"
    )


_TEXT_TYPES = ("text", "json", "jsonl", "listing")


def _content_type_from_ext(ext: str) -> str:
    return {
        ".bin": "hex",
        ".txt": "text",
        ".jsonl": "jsonl",
        ".json": "json",
        ".listing": "listing",
    }.get(ext, "bin")


def _pick_biggest_field(data: dict) -> tuple[str | None, Any]:
    """Return (name, value) for the biggest spillable field in `data`,
    scored by serialized JSON size. Deterministic across process runs —
    frozenset iteration order over the known-field allowlist is
    randomized under PYTHONHASHSEED, so we score every candidate the
    same way instead of returning the first known-name hit."""
    known = _HEX_FIELDS | _TEXT_FIELDS
    biggest: tuple[str | None, Any, int] = (None, None, 0)
    for k, v in data.items():
        if k in _NEVER_SPILL:
            continue
        if not _is_spillable(k, v):
            continue
        try:
            sz = len(json.dumps(v, default=str))
        except (TypeError, ValueError):
            continue
        # Known-name fields tie-break as bigger — they carry byte-buffer
        # semantics the caller expects to spill (hex/stdout/output/...),
        # and we lean toward preserving those over a wider row-list
        # sibling with slightly higher serialized size.
        weight = sz * 2 if k in known else sz
        if weight > biggest[2]:
            biggest = (k, v, weight)
    return biggest[0], biggest[1]


def _is_spillable(name: str, value: Any) -> bool:
    if name in _NEVER_SPILL:
        return False
    if isinstance(value, str):
        return len(value) > 128
    if isinstance(value, (list, dict)):
        return True
    return False


def _spill_field(env: dict, data: dict, name: str, value: Any,
                 spill_dir: Path, *, preview_bytes: int) -> bool:
    """Spill one field. Returns True on success (mutates env/data)."""
    if isinstance(value, str):
        if name in _HEX_FIELDS and _HEX_RE.fullmatch(value) and len(value) % 2 == 0:
            raw = bytes.fromhex(value)
            ext, ct = ".bin", "hex"
            preview = raw[: min(64, preview_bytes // 8)].hex()
        elif name in _HEX_FIELDS:
            # A `hex` field that isn't valid hex — treat as text.
            raw = value.encode("utf-8", errors="replace")
            ext, ct = ".txt", "text"
            preview = value[:preview_bytes]
        else:
            raw = value.encode("utf-8", errors="replace")
            ext, ct = ".txt", "text"
            preview = value[:preview_bytes]
    elif isinstance(value, list):
        # If every item is a dict, use jsonl; otherwise json.
        if value and all(isinstance(x, dict) for x in value):
            raw, offsets = _serialize_jsonl(value)
            ext, ct = ".jsonl", "jsonl"
            preview_rows = value[:8]
        else:
            raw = json.dumps(value, indent=2, default=str).encode("utf-8")
            ext, ct = ".json", "json"
            preview_rows = value[:8] if len(value) > 8 else value
        preview = None
    elif isinstance(value, dict):
        raw = json.dumps(value, indent=2, default=str).encode("utf-8")
        ext, ct = ".json", "json"
        preview = None
    else:
        return False

    sha = hashlib.sha256(raw).hexdigest()
    dest = spill_dir / f"{sha}{ext}"
    _store_payload(dest, raw, offsets if ct == "jsonl" else None)

    # Replace field in `data` with a compact reference.
    if ct == "jsonl":
        data[name] = {
            "spilled": True,
            "preview_rows": preview_rows,
        }
        item_total = len(value)
        env.setdefault("summary", {}).setdefault("item_total", item_total)
    elif ct == "json":
        data[name] = {
            "spilled": True,
            "preview": preview_rows if isinstance(value, list) else None,
        }
    else:
        data[name] = {
            "spilled": True,
            "preview": preview,
        }

    env["artifact"] = {
        "sha256": sha,
        "size": len(raw),
        "content_type": ct,
        "field": name,
        "preview": preview if preview is not None else "",
        "replay_hint": _replay_hint(sha, ct),
    }
    return True


def _spill_list(env: dict, data: list, spill_dir: Path,
                *, preview_bytes: int) -> bool:
    """Spill an entire list payload (when `data` itself is a list of records)."""
    if data and all(isinstance(x, dict) for x in data):
        raw, offsets = _serialize_jsonl(data)
        ext, ct = ".jsonl", "jsonl"
    else:
        raw = json.dumps(data, indent=2, default=str).encode("utf-8")
        ext, ct = ".json", "json"

    sha = hashlib.sha256(raw).hexdigest()
    dest = spill_dir / f"{sha}{ext}"
    _store_payload(dest, raw, offsets if ct == "jsonl" else None)

    env["data"] = {
        "spilled": True,
        "preview_rows": data[:8] if ct == "jsonl" else data[:8],
        "item_total": len(data),
    }
    env.setdefault("summary", {})["item_total"] = len(data)
    env["artifact"] = {
        "sha256": sha,
        "size": len(raw),
        "content_type": ct,
        "field": "data",
        "preview": "",
        "replay_hint": _replay_hint(sha, ct),
    }
    return True


def _atomic_write(dest: Path, data: bytes) -> None:
    """tmp (unique per writer) + ``os.replace``: a crash mid-write can no
    longer leave a truncated payload under its content hash — which the
    ``exists()`` dedupe check would then have trusted forever."""
    tmp = dest.with_name(f".{dest.name}.{os.getpid()}."
                         f"{uuid.uuid4().hex[:8]}.tmp")
    try:
        tmp.write_bytes(data)
        os.replace(tmp, dest)
    finally:
        try:
            tmp.unlink()
        except OSError:
            pass


def _store_payload(dest: Path, raw: bytes,
                   offsets: list[int] | None) -> None:
    """Content-addressed write of a spill payload (+ ``.idx`` sidecar).
    The sidecar lands first so a reader that sees the ``.jsonl`` always
    finds its index. An existing payload is refreshed (mtime = LRU)."""
    if offsets is not None:
        idx_path = dest.with_suffix(".idx")
        if not idx_path.exists():
            _atomic_write(idx_path, json.dumps(offsets).encode("utf-8"))
    if dest.exists():
        _touch(dest)
    else:
        _atomic_write(dest, raw)
    maybe_sweep(dest.parent)


def _touch(path: Path) -> None:
    """Bump mtime so the size sweep evicts least-recently-USED first."""
    try:
        os.utime(path, None)
    except OSError:
        pass


# ------------------------------------------------------------------ sweep --
# Spill payloads were never pruned. A size cap (default 2 GiB, evicting
# the least recently written/read first) and an optional TTL keep the
# store bounded; the sweep runs in a daemon thread at most every
# _SWEEP_INTERVAL_S. PRY_MCP_SPILL_MAX_MB / PRY_MCP_SPILL_TTL_DAYS,
# 0 disables a limit.

def _env_float(name: str, default: float) -> float:
    try:
        return float(os.environ.get(name, default))
    except (TypeError, ValueError):
        return default


SPILL_MAX_MB = _env_float("PRY_MCP_SPILL_MAX_MB", 2048.0)
SPILL_TTL_DAYS = _env_float("PRY_MCP_SPILL_TTL_DAYS", 0.0)
_SWEEP_INTERVAL_S = 600.0
_SWEEP_LOCK = threading.Lock()
_LAST_SWEEP: dict[str, float] = {}
_SPILL_NAME_RE = re.compile(r"^[0-9a-f]{64}\.(bin|txt|jsonl|json|listing|idx)$")


def sweep_spill(spill_dir: Path, *, max_bytes: int | None = None,
                ttl_s: float | None = None,
                now: float | None = None) -> list[str]:
    """Evict spill payloads past the TTL, then least-recently-used until
    the directory fits ``max_bytes``. A ``.jsonl`` and its ``.idx`` go
    together. Stale ``*.tmp`` (>1 h) are removed. Blocking; returns the
    removed file names."""
    max_bytes = (int(SPILL_MAX_MB * 1024 * 1024)
                 if max_bytes is None else max_bytes)
    ttl_s = SPILL_TTL_DAYS * 86400.0 if ttl_s is None else ttl_s
    now = time.time() if now is None else now
    spill_dir = Path(spill_dir)
    if not spill_dir.is_dir():
        return []
    groups: dict[str, list[tuple[Path, int, float]]] = {}
    for p in spill_dir.iterdir():
        try:
            st = p.stat()
        except OSError:
            continue
        if p.name.endswith(".tmp"):
            if now - st.st_mtime > 3600:
                try:
                    p.unlink()
                except OSError:
                    pass
            continue
        if not _SPILL_NAME_RE.match(p.name):
            continue
        groups.setdefault(p.name[:64], []).append(
            (p, int(st.st_size), float(st.st_mtime)))
    entries = sorted(((max(m for _p, _s, m in g), sum(s for _p, s, _m in g),
                       g) for g in groups.values()), key=lambda e: e[0])
    total = sum(e[1] for e in entries)
    removed: list[str] = []
    for mtime, size, files in entries:
        expired = bool(ttl_s) and now - mtime > ttl_s
        over = bool(max_bytes) and total > max_bytes
        if not (expired or over):
            break  # ascending mtime: every later group is younger
            # and the total only shrinks
        # payload before sidecar: a half-removed group never leaves a
        # payload whose index is missing
        for p, _s, _m in sorted(files, key=lambda f: f[0].suffix == ".idx"):
            try:
                p.unlink()
                removed.append(p.name)
            except OSError:
                pass
        total -= size
    return removed


def maybe_sweep(spill_dir: Path) -> bool:
    """Kick a background sweep if the interval elapsed (never blocks)."""
    key = str(spill_dir)
    now = time.monotonic()
    with _SWEEP_LOCK:
        last = _LAST_SWEEP.get(key)
        if last is not None and now - last < _SWEEP_INTERVAL_S:
            return False
        _LAST_SWEEP[key] = now

    def _run() -> None:
        try:
            gone = sweep_spill(spill_dir)
            if gone:
                log.info("spill sweep: removed %d file(s)", len(gone))
        except Exception as exc:  # noqa: BLE001 — housekeeping only
            log.warning("spill sweep failed: %s", exc)

    threading.Thread(target=_run, name="pry-spill-sweep",
                     daemon=True).start()
    return True


def _serialize_jsonl(rows: Iterable[dict]) -> tuple[bytes, list[int]]:
    """Serialize a list of dicts as line-delimited JSON, returning bytes and
    the byte offset of each row so a .idx sidecar can seek in O(1)."""
    out = bytearray()
    offsets: list[int] = []
    for row in rows:
        offsets.append(len(out))
        line = json.dumps(row, default=str).encode("utf-8")
        out.extend(line)
        out.append(0x0A)  # '\n'
    return bytes(out), offsets


def _mark_truncated(env: dict) -> None:
    # ``truncated`` is shared with the paging boundary signal, so a caller
    # cannot tell from it alone whether to recover via ``offset``/cursor (more
    # pages) or via the on-disk artifact (payload spilled). ``spilled`` is the
    # unambiguous spill marker; the ``artifact``/``evidence`` blocks carry the
    # retrieval handle. ``truncated`` stays set for back-compat.
    summary = env.setdefault("summary", {})
    summary["truncated"] = True
    summary["spilled"] = True


def _char_start(raw: bytes, pos: int) -> int:
    """``pos`` moved back to the start of the UTF-8 character it is in."""
    for back in range(4):
        at = pos - back
        if at <= 0 or at >= len(raw) or raw[at] & 0xC0 != 0x80:
            return max(0, at)
    return pos


def read_listing_page(sha256: str, spill_dir: Path, *, page: int = 0,
                      page_size: int = 0, offset: int = 0, tail: int = 0
                      ) -> tuple[dict[str, Any], list[bytes], bool]:
    """``(metadata, lines, more_follows)`` of one page of a ``.listing``
    spill (the IDA disasm / decompile fold): byte chunk ``page``, with
    ``offset`` > 0 the lines from that index on, up to a chunk, or with
    ``tail`` > 0 the last that many lines.

    Chunk size defaults to ``PRY_IDA_JOB_CHUNK_BYTES`` (24 KiB), the same
    unit the fold uses to grow the listing on disk. A caller-supplied
    ``page_size`` below 1024 bytes is ignored so the row-paging default
    (64) does not fragment the listing into micro-chunks.
    """
    path = _resolve_by_sha(sha256, spill_dir)
    if path.suffix != ".listing":
        raise ValueError(
            f"read_artifact: {sha256[:12]}... is not a "
            f".listing spill (got {path.suffix}); use offset/length reads"
        )
    _touch(path)

    # Default MUST match idalib_stdio_shim.CHUNK_BYTES (24000) — the shim
    # writes .listing files in that unit, and its `summary.item_total`
    # advertised in the chunked envelope is computed with the same
    # constant. A mismatch would make the reader disagree with the
    # producer about how many pages a listing has.
    default_chunk = 24000
    try:
        default_chunk = int(os.environ.get(
            "PRY_IDA_JOB_CHUNK_BYTES", default_chunk))
    except (TypeError, ValueError):
        pass
    if default_chunk <= 0:
        default_chunk = 24000

    page = max(0, int(page))
    offset = max(0, int(offset))
    ps = int(page_size)
    chunk = ps if ps >= 1024 else default_chunk

    raw = path.read_bytes()
    total = len(raw)
    if tail:
        every = io.BytesIO(raw).readlines()
        lines = every[-tail:]
        first, more = len(every) - len(lines), False
    elif offset:
        rest = io.BytesIO(raw).readlines()[offset:]
        size = count = 0
        for line in rest:
            if count and size + len(line) > chunk:
                break
            size += len(line)
            count += 1
        lines, first, more = rest[:count], offset, count < len(rest)
    else:
        start = _char_start(raw, min(page * chunk, total))
        end = _char_start(raw, min((page + 1) * chunk, total))
        lines = io.BytesIO(raw[start:end]).readlines()
        first, more = raw.count(b"\n", 0, start), end < total

    result: dict[str, Any] = {
        "sha256": sha256,
        "content_type": "listing",
        "size": total,
    }
    if tail:
        result["tail"] = True
    elif not offset:
        result["page"] = page
    result.update(page_size=chunk, item_count=sum(map(len, lines)),
                  item_total=(total + chunk - 1) // chunk, offset=first,
                  lines_returned=len(lines))
    return result, lines, more


def store_text(text: str, spill_dir: Path) -> dict[str, Any]:
    """Write *text* into the spill store under its content hash.

    For callers that filter a payload before the envelope is built and
    must keep the full version reachable — ``exec_manage``'s inline
    ``grep`` / ``tail_lines``, which would otherwise make the filtered
    text the only copy. Content-addressed, so re-storing identical text
    dedupes. Returns ``{sha256, size, lines}``; retrieve with
    ``read_slice`` / ``grep_artifact`` like any other spilled payload.
    """
    raw = text.encode("utf-8", errors="replace")
    sha = hashlib.sha256(raw).hexdigest()
    dest = spill_dir / f"{sha}.txt"
    if not dest.exists():
        _store_payload(dest, raw, None)
    else:
        _touch(dest)
    return {"sha256": sha, "size": len(raw),
            "lines": text.count("\n") + (1 if text and not
                                         text.endswith("\n") else 0)}


__all__ = [
    "maybe_spill",
    "read_slice",
    "read_rows",
    "read_listing_page",
    "read_page",
    "fit_rows",
    "fit_units",
    "store_text",
]
