"""IDA-style byte-pattern search over a static buffer.

``memory_manage(action='pattern_scan')`` only reaches LIVE memory, so a
wildcard signature could not be run against an artifact already on disk
— the one thing you do after pulling a binary. This module is the static
half: the same pattern grammar, matched against a buffer, with every hit
located in the PE (file offset, RVA, VA, containing section, whether that
section is executable).

Design rules, in the spirit of :mod:`pry.analysis.caves`:

* **One pattern grammar in the codebase.** Tokens are parsed by
  ``pry.sdk.scan.parse_mask`` — the same parser the live scan uses — so
  ``?``, ``??`` and the nibble forms (``6?``, ``?F``) mean exactly what
  they mean there. Nothing is re-implemented here.

* **A hit outside a raw-backed section is still a hit.** It is reported
  with ``in_section: false`` and no section name rather than dropped —
  a signature landing in the headers, in alignment slack or in the
  overlay is a real finding, and silently filtering it would read as
  "not present".

* **Zero hits get a reason.** When the full pattern misses, the longest
  prefix that still matches is reported with its match count, so a stale
  signature shows WHERE it diverged instead of just coming back empty.

Pure functions over bytes + a parsed :class:`pry.analysis.pe.PeImage` —
no I/O, no target contact.
"""

from __future__ import annotations

from typing import Any

#: Hard ceiling on returned hit rows. A 2-byte pattern over a 4 MB image
#: can match tens of thousands of times; past this the answer is "your
#: pattern is too short", reported as truncation.
MAX_HITS = 1024

#: Ceiling on how many matches are COUNTED (for ``hits_total`` and for
#: the prefix diagnostic). Past this the figure is a floor, flagged as
#: such — a one-byte-ish pattern over a 256 MB artifact must not build a
#: million-element list to tell the caller its pattern is too short.
MAX_COUNTED = 100_000


class PatternError(Exception):
    """Malformed pattern. Carries a ``kind`` for the envelope."""

    def __init__(self, message: str, hint: str = "") -> None:
        super().__init__(message)
        self.kind = "bad_pattern"
        self.hint = hint or (
            "tokens are space-separated hex bytes with '?' or '??' for a "
            "wildcard byte, e.g. '55 8B EC 83 EC ?? 53 56'")


def _parse_mask():
    """The canonical token parser, imported lazily (``pry.sdk`` pulls the
    symbol stack in at import time)."""
    from ..sdk.scan import parse_mask
    return parse_mask


def parse_pattern(text: str) -> tuple[bytes, str]:
    """``'55 8B EC 83 EC ?? 53'`` -> ``(bytes, mask)``.

    Raises :class:`PatternError` — never a bare ``ValueError`` — for an
    empty pattern, a token that is not a hex byte or wildcard, and for a
    pattern with no fixed byte at all (which matches every offset and is
    never what the caller meant).
    """
    from ..sdk.reader import PryError
    raw = str(text or "").strip()
    if not raw:
        raise PatternError("pattern= is required (IDA-style byte pattern)")
    # Commas and per-byte 0x/\x prefixes are what people paste; accept
    # them rather than failing on punctuation. Done per token so a bare
    # '0x' inside a token can never be eaten by a blind replace.
    toks = []
    for tok in raw.replace(",", " ").split():
        for pfx in ("0x", "0X", "\\x", "\\X"):
            if len(tok) > len(pfx) and tok.startswith(pfx):
                tok = tok[len(pfx):]
                break
        toks.append(tok)
    norm = " ".join(toks)
    try:
        pat, mask = _parse_mask()(norm)
    except PryError as exc:
        raise PatternError(f"bad pattern: {exc}") from None
    if not pat:
        raise PatternError("pattern= parsed to zero bytes")
    if not any(m not in "?" for m in mask):
        raise PatternError(
            f"pattern is {len(pat)} wildcard byte(s) and no fixed byte — "
            "it would match every offset",
            hint="pin at least one byte, e.g. '55 8B EC ?? ??'")
    return pat, mask


def _section_rows(img) -> list[dict]:
    """Per-section span in BUFFER-offset terms for *img*'s layout, so one
    offset->section lookup serves both file and image layout."""
    if img is None:
        return []
    rows: list[dict] = []
    image_layout = img.layout == "image"
    for s in img.sections:
        if image_layout:
            start, span = s.va, max(s.vsize, s.raw_size)
        else:
            start, span = s.raw_off, s.raw_size
        if span <= 0:
            continue
        rows.append({"name": s.name.rstrip("\0"), "start": start,
                     "end": start + span, "rva": s.va, "exec": s.exec,
                     "writable": s.writable})
    return rows


def locate(img, off: int, sections: list[dict], base_va: int = 0) -> dict:
    """Place one buffer offset: ``rva``/``va``/``section``/``section_exec``.

    ``rva``/``va`` are ``-1`` when the offset maps nowhere in the image
    (``in_section`` is then false and the row says so).
    """
    base = base_va or (img.image_base if img is not None else 0)
    hit = next((s for s in sections if s["start"] <= off < s["end"]), None)
    if hit is not None:
        rva = hit["rva"] + (off - hit["start"])
        return {"file_offset": off, "rva": rva, "va": base + rva,
                "section": hit["name"], "section_exec": bool(hit["exec"]),
                "in_section": True}
    row: dict[str, Any] = {"file_offset": off, "rva": -1, "va": -1,
                           "section": "", "section_exec": False,
                           "in_section": False}
    if img is not None:
        va = img.off_to_va(off)
        if va >= 0:
            row["rva"] = va - img.image_base
            row["va"] = base + (va - img.image_base)
    row["note"] = ("outside every raw-backed section (PE headers, section "
                   "alignment slack or appended overlay)")
    return row


def match_iter(data: bytes, pat: bytes, mask: str):
    """Lazily yield offsets where ``(pat, mask)`` matches *data*.

    Same semantics as ``pry.sdk.scan.pattern_scan``, generated instead of
    materialized: a short prefix over a 256 MB artifact can match a
    million times, and the probe below only needs "is there one" and a
    capped count.
    """
    from ..sdk.scan import _mask_regex
    if not mask or not any(c in "?HL" for c in mask):
        start = 0
        while True:
            i = data.find(pat, start)
            if i < 0:
                return
            yield i
            start = i + 1
    rx = _mask_regex(bytes(pat), mask)
    if rx is None:
        return
    for m in rx.finditer(data):
        yield m.start()


def _prefix_probe(data: bytes, pat: bytes, mask: str) -> dict:
    """Longest prefix of *pat* that still matches, and how often.

    Prefix matching is monotone — if the first ``L`` bytes match
    somewhere, so does every shorter prefix — so a binary search costs
    ``log2(len(pat))`` passes instead of one pass per prefix, and each
    pass stops at its first hit.
    """
    def _any(length: int) -> bool:
        return next(match_iter(data, pat[:length], mask[:length]), None) \
            is not None

    n = len(pat)
    lo, hi = 0, n - 1          # lo always matches (0 trivially), hi unknown
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if _any(mid):
            lo = mid
        else:
            hi = mid - 1
    if lo <= 0:
        return {"matched_bytes": 0, "matches": 0,
                "note": f"not even the first byte (0x{pat[0]:02x}) occurs "
                        "in this image"}
    n_hits = 0
    for _ in match_iter(data, pat[:lo], mask[:lo]):
        n_hits += 1
        if n_hits >= MAX_COUNTED:
            break
    out: dict[str, Any] = {
        "matched_bytes": lo,
        "matches": n_hits,
        "pattern_prefix": " ".join(
            "??" if m == "?" else f"{b:02X}"
            for b, m in zip(pat[:lo], mask[:lo])),
        "diverges_at_byte": lo,
    }
    if n_hits >= MAX_COUNTED:
        out["matches_capped"] = True
    if mask[lo] not in "?":
        out["expected_byte"] = pat[lo]
        out["note"] = (f"the first {lo} byte(s) match at "
                       f"{out['matches']} place(s); byte {lo} of the "
                       f"pattern (0x{pat[lo]:02x}) is where it diverges — "
                       "wildcard it or re-derive the signature")
    else:
        out["note"] = (f"the first {lo} byte(s) match at "
                       f"{out['matches']} place(s) and the pattern "
                       "diverges past that")
    return out


def scan(data: bytes, img=None, *, pattern: str, base_va: int = 0,
         max_hits: int = MAX_HITS) -> dict:
    """Search *data* for *pattern* and locate every hit in *img*.

    Returns ``{"pattern", "pattern_bytes", "wildcards", "hits",
    "hits_total", "capped", "layout", "image_base", ["prefix_probe"]}``.
    *img* may be ``None`` (a raw, non-PE buffer): hits are then reported
    with ``in_section: false`` and no RVA/VA.

    Raises :class:`PatternError` for a malformed pattern.
    """
    pat, mask = parse_pattern(pattern)
    cap = max(1, min(int(max_hits or MAX_HITS), MAX_HITS))
    offsets: list[int] = []
    total = 0
    for off in match_iter(data, pat, mask):
        total += 1
        if len(offsets) < cap:
            offsets.append(off)
        if total >= MAX_COUNTED:
            break
    sections = _section_rows(img)
    base = base_va or (img.image_base if img is not None else 0)
    out: dict[str, Any] = {
        "pattern": " ".join("??" if m == "?" else f"{b:02X}"
                            for b, m in zip(pat, mask)),
        "pattern_bytes": len(pat),
        "wildcards": sum(1 for m in mask if m in "?HL"),
        "layout": (img.layout if img is not None else "blob"),
        "image_base": base,
        "scanned_bytes": len(data),
        "hits_total": total,
        "capped": total > len(offsets),
        "hits": [locate(img, o, sections, base) for o in offsets],
    }
    if total >= MAX_COUNTED:
        out["hits_total_is_a_floor"] = True
    if not total:
        # Cheap and the thing a caller actually wants when a signature
        # goes stale: where does it stop matching?
        out["prefix_probe"] = _prefix_probe(data, pat, mask)
    return out


__all__ = ["MAX_COUNTED", "MAX_HITS", "PatternError", "locate",
           "match_iter", "parse_pattern", "scan"]
