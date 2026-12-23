"""Decoding and regex matching for ``file_manage(action='search' | 'wait')``.

Run as a child process (one JSON request on stdin, one JSON answer on
stdout): ``re`` holds the GIL and cannot be interrupted, so a pattern that
backtracks for hours in a thread would freeze the whole orchestrator, while
a process can be killed. Stdlib imports only - the child starts with ``-S``.
"""
from __future__ import annotations

import json
import re
import sys
from collections import deque
from typing import Any, BinaryIO

#: bytes read at a time
CHUNK = 1 << 20
#: a longer line is matched in pieces of this size
LINE_MAX = 8 << 20
#: binary files have no lines: the longest match sure to be found across reads
OVERLAP = 4096
#: characters of a line kept around its match
WIDTH = 400

_BOMS = ((b"\xef\xbb\xbf", "utf-8"), (b"\xff\xfe", "utf-16-le"),
         (b"\xfe\xff", "utf-16-be"))
_CONTROL = bytes(set(range(32)) - set(b"\t\n\v\f\r\x1b"))


def sniff(sample: bytes) -> tuple[str, int]:
    """``(encoding, BOM length)`` of the text starting at ``sample``:
    'utf-8' (lines that are not are read as cp1252), 'utf-16-le',
    'utf-16-be' or 'binary'. Without a BOM, UTF-16 shows as NULs in every
    other byte."""
    for bom, encoding in _BOMS:
        if sample.startswith(bom):
            return encoding, len(bom)
    half = len(sample) // 2
    if half >= 2:
        even, odd = sample[0:half * 2:2].count(0), sample[1::2].count(0)
        if odd > 0.3 * half and even < 0.05 * half:
            return "utf-16-le", 0
        if even > 0.3 * half and odd < 0.05 * half:
            return "utf-16-be", 0
    control = len(sample) - len(sample.translate(None, _CONTROL))
    return ("binary" if control > 0.05 * len(sample) else "utf-8"), 0


def split_lines(buf: bytes, encoding: str) -> tuple[list[bytes], int]:
    """The complete lines of ``buf`` (which starts on a character), without
    their newline, and the number of bytes they take."""
    newline = "\n".encode(encoding if encoding != "binary" else "latin-1")
    step = len(newline)
    lines: list[bytes] = []
    start = at = 0
    while (found := buf.find(newline, at)) >= 0:
        if found % step:            # the halves of two UTF-16 units
            at = found + 1
            continue
        lines.append(buf[start:found])
        start = at = found + step
    return lines, start


def decode(raw: bytes, encoding: str) -> tuple[str, str]:
    """``(line, encoding it was read as)``."""
    if encoding != "utf-8":
        return raw.decode(encoding, "replace").rstrip("\r"), encoding
    for name in ("utf-8", "cp1252"):
        try:
            return raw.decode(name).rstrip("\r"), name
        except UnicodeDecodeError:
            pass
    return raw.decode("latin-1").rstrip("\r"), "latin-1"


def cut(text: str, start: int = 0, end: int = 0) -> str:
    """``text``, or about :data:`WIDTH` characters of it around the match
    at ``start:end``, marking what was left out."""
    if len(text) <= WIDTH:
        return text
    lead = (WIDTH - min(end - start, WIDTH)) // 2
    first = max(0, min(start - lead, len(text) - WIDTH))
    after = len(text) - first - WIDTH
    return ((f"[+{first} chars]..." if first else "")
            + text[first:first + WIDTH]
            + (f"...[+{after} chars]" if after else ""))


def scan(req: dict[str, Any]) -> dict[str, Any]:
    """Regex over ``req['file']``: the count of matches and the last
    ``keep`` of them. ``partial`` = the file starts somewhere inside the
    target file, so its first line is a fragment and is not looked at."""
    pattern = re.compile(req["pattern"])
    with open(req["file"], "rb") as fh:
        head = fh.read(8192)
        encoding, bom = sniff(head)
        if req["partial"]:
            bom = 0                 # a BOM is only at the start of a file
        fh.seek(bom)
        if encoding == "binary":
            return _scan_bytes(fh, pattern, req["keep"])
        return _scan_text(fh, pattern, encoding, req)


def _scan_text(fh: BinaryIO, pattern: re.Pattern, encoding: str,
               req: dict[str, Any]) -> dict[str, Any]:
    context = req["context"]
    rows: deque[dict] = deque(maxlen=req["keep"])
    before: deque[str] = deque(maxlen=context)
    open_rows: list[dict] = []      # still collecting lines after the match
    total = number = long_lines = 0
    used_encodings: set[str] = set()
    skip = req["partial"]
    carry = b""
    while True:
        chunk = fh.read(CHUNK)
        buf = carry + chunk
        if not buf:
            break
        lines, used = split_lines(buf, encoding)
        carry = buf[used:]
        if carry and (not chunk or len(carry) > LINE_MAX):
            long_lines += bool(chunk)
            lines.append(carry)
            carry = b""
        for raw in lines:
            if skip:
                skip = False
                continue
            number += 1
            line, read_as = decode(raw, encoding)
            used_encodings.add(read_as)
            for row in open_rows:
                row["after"].append(cut(line))
            open_rows = [r for r in open_rows if len(r["after"]) < context]
            found = pattern.search(line)
            if found:
                total += 1
                row = {"line": number, "text": cut(line, *found.span())}
                if context:
                    row.update(before=list(before), after=[])
                    open_rows.append(row)
                rows.append(row)
            if context:
                before.append(cut(line))
    other = used_encodings - {"utf-8"}
    return {"encoding": sorted(other)[0] if other else encoding,
            "match_total": total, "rows": list(rows),
            "long_lines": long_lines}


def _scan_bytes(fh: BinaryIO, pattern: re.Pattern,
                keep: int) -> dict[str, Any]:
    """Bytes as latin-1, one character per byte, so positions are byte
    offsets."""
    rows: deque[dict] = deque(maxlen=keep)
    total = base = done = 0         # base: offset of buf[0] in the file
    buf = ""
    while True:
        chunk = fh.read(CHUNK)
        buf += chunk.decode("latin-1")
        # a match starting past this may continue in the next read
        limit = max(0, len(buf) - OVERLAP) if chunk else len(buf)
        for found in pattern.finditer(buf):
            start, end = found.span()
            if chunk and start >= limit:
                break
            if base + start < done:
                continue
            total += 1
            done = base + max(end, start + 1)
            around = buf[max(0, start - 40):min(end + 40, start + 160)]
            rows.append({
                "offset": base + start,
                "text": "".join(c if " " <= c <= "~" else "." for c in around)})
        if not chunk:
            break
        base += limit
        buf = buf[limit:]
    return {"encoding": "binary", "match_total": total, "rows": list(rows),
            "long_lines": 0}


def match(req: dict[str, Any]) -> dict[str, Any]:
    """``[index, shortened line]`` of each of ``req['lines']`` that matches."""
    pattern = re.compile(req["pattern"])
    return {"hits": [[i, cut(line, *found.span())]
                     for i, line in enumerate(req["lines"])
                     if (found := pattern.search(line))]}


def main() -> None:
    req = json.loads(sys.stdin.buffer.read())
    answer = {"scan": scan, "match": match}[req["op"]](req)
    sys.stdout.write(json.dumps(answer))


if __name__ == "__main__":
    main()
