"""Code-cave scan — runs of pure padding inside executable sections.

A "cave" here is a run of one repeated filler byte long enough to hold a
stub. The hard part is not finding runs, it is not lying about them, so
three rules are baked in:

* **Purity is measured and reported, never assumed.** Every row carries
  the percentage of the run that is the filler byte. The default
  ``min_purity=100`` reports only genuinely pure padding; lowering it is
  an explicit caller choice and the number is always in the row, so a
  "cave" that is 92% ``0xCC`` can never read as clean padding.

* **One filler byte per run.** An ``0x00`` run adjacent to an ``0xCC``
  run is two rows, never one merged row — merging them is how a mixed
  region acquires a plausible-looking purity score it does not deserve.

* **Executable sections only, and never past ``VirtualSize``.** Section
  alignment slack is not a cave you can execute from in a loaded image;
  it is reported only when the caller asks for it, and then it is
  labelled.

``.pdata`` cross-referencing is the fourth rule and it lives in the
caller: a run *inside* a ``RUNTIME_FUNCTION``'s extent is almost
certainly data or alignment the unwinder covers, so each row says
whether it sits in a gap between functions.

Pure functions over bytes — no I/O, no PE parsing — so the whole thing is
unit-testable without a target or a file.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Any, Iterable, Sequence

#: Filler bytes scanned when the caller names none. ``0x00`` is BSS-ish
#: padding and section slack, ``0xCC`` is the MSVC ``int3`` filler
#: between functions, ``0x90`` is ``nop`` padding.
DEFAULT_FILL_BYTES: tuple[int, ...] = (0x00, 0xCC, 0x90)

#: Below this a "cave" cannot hold anything useful, and the row count
#: explodes. Callers may raise it, not lower it past 4.
MIN_CAVE_SIZE = 4

#: Hard ceiling on returned rows so a pathological image (a .text full of
#: 0x00) cannot produce a million-row response. Reported as truncation.
MAX_CAVES = 4096


@dataclass(frozen=True)
class SectionSpan:
    """The slice of one section to scan. ``data`` is the section's bytes
    as they exist in the buffer being scanned (file or in-memory image)."""

    name: str
    rva: int
    data: bytes
    characteristics: int = 0
    #: True when this span covers bytes past VirtualSize (alignment
    #: slack), so rows can be labelled rather than silently included.
    is_slack: bool = False


def _runs_of(data: bytes, fill: int, *, min_size: int
             ) -> list[tuple[int, int]]:
    """Maximal runs of exactly *fill* in *data*, as ``(start, length)``.

    Exact runs only: this is what keeps one row to one filler byte.
    """
    out: list[tuple[int, int]] = []
    n = len(data)
    i = 0
    while i < n:
        if data[i] != fill:
            i += 1
            continue
        j = i + 1
        while j < n and data[j] == fill:
            j += 1
        if j - i >= min_size:
            out.append((i, j - i))
        i = j
    return out


def _grow_window(data: bytes, start: int, length: int, fill: int,
                 *, min_purity: float) -> tuple[int, int, float]:
    """Grow a seed run outward while purity stays at or above *min_purity*.

    Used only when ``min_purity < 100``. A region of 60 ``0xCC`` bytes
    with one stray byte in the middle is one ~98%-pure cave, not two
    30-byte ones — but only when the caller asked for impure caves.
    Growth is greedy, one byte at a time, taking whichever side keeps
    purity higher, so the result is the largest contiguous window around
    the seed that still meets the bar.

    Returns ``(start, length, purity_pct)``.
    """
    n = len(data)
    lo, hi = start, start + length
    hits = length                      # the seed is pure by construction

    def purity(h: int, span: int) -> float:
        return 100.0 * h / span if span else 0.0

    while True:
        cand: list[tuple[float, int, int, int]] = []
        if lo > 0:
            h = hits + (1 if data[lo - 1] == fill else 0)
            cand.append((purity(h, hi - lo + 1), h, lo - 1, hi))
        if hi < n:
            h = hits + (1 if data[hi] == fill else 0)
            cand.append((purity(h, hi - lo + 1), h, lo, hi + 1))
        if not cand:
            break
        cand.sort(key=lambda c: -c[0])
        best_pct, best_h, new_lo, new_hi = cand[0]
        if best_pct < min_purity:
            break
        hits, lo, hi = best_h, new_lo, new_hi
    return lo, hi - lo, purity(hits, hi - lo)


def _in_gap(rva: int, length: int,
            gaps: Sequence[tuple[int, int]]) -> bool:
    """True when ``[rva, rva+length)`` lies entirely inside one gap."""
    end = rva + length
    for g_start, g_end in gaps:
        if g_start <= rva and end <= g_end:
            return True
    return False


def pdata_gaps(functions: Iterable[dict[str, Any]], *,
               section_rva: int = 0, section_end: int = 0,
               ) -> list[tuple[int, int]]:
    """Gaps between consecutive ``RUNTIME_FUNCTION`` extents, as RVA pairs.

    *functions* are rows shaped like ``analysis.pe`` emits
    (``begin_rva`` / ``end_rva``). Overlapping or unsorted input is
    normalised. When ``section_rva``/``section_end`` are given, the span
    before the first function and after the last are included — padding
    at a section's head or tail is still a gap.
    """
    spans = sorted(
        (int(f["begin_rva"]), int(f["end_rva"]))
        for f in functions
        if int(f.get("end_rva") or 0) > int(f.get("begin_rva") or 0))
    # Coalesce overlaps so a gap is never reported inside a function.
    merged: list[list[int]] = []
    for b, e in spans:
        if merged and b <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], e)
        else:
            merged.append([b, e])
    out: list[tuple[int, int]] = []
    if section_end > section_rva:
        cursor = section_rva
        for b, e in merged:
            if e <= section_rva or b >= section_end:
                continue
            if b > cursor:
                out.append((cursor, min(b, section_end)))
            cursor = max(cursor, e)
        if cursor < section_end:
            out.append((cursor, section_end))
        return out
    for i in range(len(merged) - 1):
        gap_start, gap_end = merged[i][1], merged[i + 1][0]
        if gap_end > gap_start:
            out.append((gap_start, gap_end))
    return out


def scan_caves(sections: Sequence[SectionSpan], *,
               min_size: int = 24,
               fill_bytes: Sequence[int] | None = None,
               min_purity: float = 100.0,
               align: int = 16,
               gaps: Sequence[tuple[int, int]] | None = None,
               max_caves: int = MAX_CAVES,
               ) -> dict[str, Any]:
    """Scan *sections* for padding runs.

    Returns ``{caves, count, truncated, scanned_bytes, fill_bytes,
    min_purity}``. Each cave row carries ``rva``, ``size``, ``fill``,
    ``purity``, ``section``, the ``align``-ed usable sub-range, and
    ``in_pdata_gap`` when *gaps* was supplied.

    Rows are sorted by size descending — the biggest usable cave first,
    which is what a caller picking one actually wants.
    """
    fills = tuple(fill_bytes) if fill_bytes else DEFAULT_FILL_BYTES
    min_size = max(MIN_CAVE_SIZE, int(min_size))
    align = max(1, int(align))
    min_purity = max(0.0, min(100.0, float(min_purity)))
    impure = min_purity < 100.0
    # At 100% purity a cave IS a maximal run, so the run threshold is
    # min_size. Below it, a qualifying window can be assembled from runs
    # that are each shorter than min_size (two 20-byte runs either side
    # of one stray byte make a 41-byte 97.6%-pure cave), so seed from
    # shorter runs and grow.
    seed_size = max(MIN_CAVE_SIZE, min_size // 4) if impure else min_size

    rows: list[dict[str, Any]] = []
    scanned = 0
    for sec in sections:
        data = sec.data
        scanned += len(data)
        for fill in fills:
            # Windows grown from different seeds in one impure region
            # collapse onto the same span — keep one row per span.
            seen: set[tuple[int, int]] = set()
            for start, length in _runs_of(data, fill, min_size=seed_size):
                s, ln, purity = (start, length, 100.0)
                if impure:
                    s, ln, purity = _grow_window(
                        data, start, length, fill, min_purity=min_purity)
                if ln < min_size or purity < min_purity:
                    continue
                if (s, ln) in seen:
                    continue
                seen.add((s, ln))
                rva = sec.rva + s
                a_rva = (rva + align - 1) // align * align
                a_size = ln - (a_rva - rva)
                if a_size < min_size:
                    # Aligning ate the cave — report the raw run but say
                    # the aligned window is unusable rather than
                    # advertising a size the caller cannot use.
                    a_rva, a_size = rva, 0
                row: dict[str, Any] = {
                    "rva": rva,
                    "size": ln,
                    "fill": fill,
                    "purity": round(purity, 2),
                    "section": sec.name,
                    "aligned_rva": a_rva,
                    "aligned_size": max(0, a_size),
                }
                if sec.is_slack:
                    row["section_slack"] = True
                    row["note"] = ("in section alignment slack, past "
                                   "VirtualSize — not reliably mapped "
                                   "executable in a loaded image")
                if gaps is not None:
                    row["in_pdata_gap"] = _in_gap(rva, ln, gaps)
                rows.append(row)

    rows.sort(key=lambda r: (-r["size"], r["rva"]))
    truncated = len(rows) > max_caves
    if truncated:
        rows = rows[:max_caves]
    return {
        "caves": rows,
        "count": len(rows),
        "truncated": truncated,
        "scanned_bytes": scanned,
        "fill_bytes": [f for f in fills],
        "min_purity": min_purity,
        "min_size": min_size,
        "align": align,
    }


def spans_from_image(img: Any, *, only_exec: bool = True,
                     names: Sequence[str] | None = None,
                     include_slack: bool = False,
                     ) -> list[SectionSpan]:
    """Build :class:`SectionSpan` list from a parsed ``analysis.pe.PeImage``.

    Reads each section through ``read_rva`` so file and image layouts both
    work. Stops at ``VirtualSize`` unless *include_slack*; a short read
    (a salvaged in-memory image with holes) simply yields a shorter span,
    which the purity maths handles without special-casing.
    """
    want = {str(n).lower() for n in (names or [])}
    out: list[SectionSpan] = []
    for sec in getattr(img, "sections", []) or []:
        if want and sec.name.lower() not in want:
            continue
        if only_exec and not sec.exec:
            continue
        vsize = int(sec.vsize or 0)
        if vsize <= 0:
            continue
        body = img.read_rva(sec.va, vsize)
        if body:
            out.append(SectionSpan(name=sec.name, rva=sec.va, data=body,
                                   characteristics=sec.characteristics))
        if not include_slack:
            continue
        raw = int(getattr(sec, "raw_size", 0) or 0)
        if raw > vsize:
            slack = img.read_rva(sec.va + vsize, raw - vsize)
            if slack:
                out.append(SectionSpan(
                    name=sec.name, rva=sec.va + vsize, data=slack,
                    characteristics=sec.characteristics, is_slack=True))
    return out


def without_holes(spans: Sequence[SectionSpan],
                  holes: Sequence[tuple[int, int]]) -> list[SectionSpan]:
    """Cut the ``[start, end)`` RVA ranges in *holes* out of *spans*."""
    out: list[SectionSpan] = []
    cuts = sorted((a, b) for a, b in holes if b > a)
    for span in spans:
        at, end = span.rva, span.rva + len(span.data)
        for start, stop in cuts:
            if stop <= at or start >= end:
                continue
            if start > at:
                out.append(replace(
                    span, rva=at,
                    data=span.data[at - span.rva:start - span.rva]))
            at = max(at, stop)
        if at == span.rva:
            out.append(span)
        elif at < end:
            out.append(replace(span, rva=at, data=span.data[at - span.rva:]))
    return out


__all__ = [
    "DEFAULT_FILL_BYTES",
    "MAX_CAVES",
    "MIN_CAVE_SIZE",
    "SectionSpan",
    "pdata_gaps",
    "scan_caves",
    "spans_from_image",
    "without_holes",
]
