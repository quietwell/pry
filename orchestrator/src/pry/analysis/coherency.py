"""Image-coherency mismatch classifier.

SI feature #1 (image coherency scoring) ports System Informer's
``imgcoherency`` to pry. The C++ fast path on umagent/agent walks
the mapped image vs the on-disk file, skipping bits set in the exclusion
bitmap (relocs, IAT, LoadConfig overrides, CFG tables, ImageBase in the
optional header), and produces a bytes_mismatched / bytes_compared ratio
plus a list of ``MismatchRange`` entries (RVA + length + section hint).

This module stays Python-only and testable without a target. It takes
the C++ side's ``mismatches`` list plus a section layout and emits a
single ``classification`` label — the semantic bucket an operator cares
about (``iat_hooked`` / ``inline_hooked`` / ``section_overwritten`` /
``relocs_unresolved`` / ``clean`` / ``unknown``).

The rules follow the slice doc (04-umagent-orchestrator.md §Feature 1,
"Core logic outline" step 8):

* every mismatch inside ``.idata`` or an IAT thunk run → ``iat_hooked``
* every mismatch is a run of <= 16 bytes at (or <= 32 bytes past) the
  start of a ``.text`` section → ``inline_hooked``
* any one section has > 60% of its bytes mismatched →
  ``section_overwritten``
* mismatches touch the reloc directory with a shaky exclusion bitmap →
  ``relocs_unresolved`` (implementation bug, not a hook)
* no mismatches → ``clean``
* otherwise ``unknown``.
"""

from __future__ import annotations

from typing import Any, Iterable


# Section-name heuristics. Case-insensitive; checked against ``name``
# field on each mismatch row (populated by the C++ side) or against the
# section layout the caller passes in.
_IAT_SECTION_NAMES = frozenset({".idata", ".iat"})
_TEXT_SECTION_NAMES = frozenset({".text"})


def _section_for_rva(rva: int, sections: Iterable[dict[str, Any]]) -> dict[str, Any] | None:
    """Return the section row (dict with ``name``, ``va``, ``size``) that
    contains *rva*, or ``None`` when no section matches. Linear scan — the
    section count is bounded by the PE spec (<=96)."""
    for sec in sections:
        try:
            va = int(sec.get("va", 0))
            size = int(sec.get("size", sec.get("vsize", 0)))
        except (TypeError, ValueError):
            continue
        if size <= 0:
            continue
        if va <= rva < va + size:
            return sec
    return None


def classify(
    mismatches: list[dict[str, Any]],
    *,
    sections: list[dict[str, Any]] | None = None,
    reloc_dir: tuple[int, int] | None = None,
) -> str:
    """Return a single-label classification for *mismatches*.

    *mismatches* is the list from the C++ side; each row carries at
    least ``rva`` and ``length``. ``hint`` / ``section`` are optional
    pre-labels the C++ fast path can set (e.g. ``iat_slot`` for IAT
    overlap) — they short-circuit the Python heuristics when present.

    *sections* is the module's section layout as a list of
    ``{"name": str, "va": int, "size": int}`` dicts. May be omitted
    when every mismatch already carries a ``section`` field.

    *reloc_dir* is the ``(rva, size)`` tuple of the base-reloc data
    directory. When mismatches overlap this range and the exclusion
    bitmap did not swallow them, we flag ``relocs_unresolved`` so the
    operator knows this is a config/implementation drift, not a hook.
    """
    if not mismatches:
        return "clean"

    sections = sections or []
    # First pass: resolve per-mismatch section hints and tally section
    # overlap by name. We also check reloc overlap because that pins
    # the ``relocs_unresolved`` bucket.
    reloc_rva, reloc_size = (reloc_dir or (0, 0))
    reloc_end = reloc_rva + reloc_size
    reloc_hits = 0
    section_hits: dict[str, int] = {}
    section_sizes: dict[str, int] = {}
    for sec in sections:
        name = str(sec.get("name", "")).lower()
        try:
            section_sizes[name] = int(sec.get("size", sec.get("vsize", 0)))
        except (TypeError, ValueError):
            section_sizes[name] = 0

    all_iat = True
    all_inline = True
    for m in mismatches:
        try:
            rva = int(m.get("rva", 0))
            length = int(m.get("length", 0))
        except (TypeError, ValueError):
            all_iat = False
            all_inline = False
            continue
        if length <= 0:
            continue
        # Reloc overlap — any touch is a signal.
        if reloc_size and rva < reloc_end and rva + length > reloc_rva:
            reloc_hits += 1
        # Section lookup — prefer the pre-labelled hint when the C++
        # side set one; otherwise walk the layout.
        sec_name = str(m.get("section", "")).lower()
        if not sec_name:
            sec = _section_for_rva(rva, sections)
            sec_name = str(sec.get("name", "")).lower() if sec else ""
        if sec_name:
            section_hits[sec_name] = section_hits.get(sec_name, 0) + length
        hint = str(m.get("hint", "")).lower()
        # IAT bucket: C++ hint wins; else section-name match.
        in_iat = hint in {"iat_slot", "iat"} or sec_name in _IAT_SECTION_NAMES
        if not in_iat:
            all_iat = False
        # Inline-hook bucket: short run near a .text section start.
        if sec_name in _TEXT_SECTION_NAMES and length <= 16:
            sec = _section_for_rva(rva, sections)
            sec_va = int(sec.get("va", 0)) if sec else 0
            if rva - sec_va > 32:
                all_inline = False
        else:
            all_inline = False

    if reloc_hits:
        # Reloc touches with the exclusion bitmap "shaky" — i.e. the
        # scorer surfaced them instead of swallowing them. Treat it as
        # a drift finding so operators don't chase a phantom hook.
        return "relocs_unresolved"

    if all_iat:
        return "iat_hooked"

    # Section-overwritten: a single section has > 60% mismatched bytes.
    for name, hit_bytes in section_hits.items():
        sec_size = section_sizes.get(name, 0)
        if sec_size and hit_bytes * 100 >= 60 * sec_size:
            return "section_overwritten"

    if all_inline:
        return "inline_hooked"

    return "unknown"


# ---------------------------------------------------------------------------
# Per-section rollup
# ---------------------------------------------------------------------------

#: Sampling modes, as ``ImageCoherencyRequest.Mode`` names them. Only
#: ``full`` compares every byte of SizeOfImage, so only ``full`` supports
#: an honest per-section ratio.
_FULL_MODES = frozenset({"full", "2", "FULL"})


def rollup(mismatches: list[dict[str, Any]],
           sections: list[dict[str, Any]] | None = None,
           *, mode: str = "normal",
           bytes_compared: int = 0,
           bytes_mismatched: int = 0) -> dict[str, Any]:
    """Per-section coherency breakdown from the data the agent already sends.

    ``ImageCoherencyResponse`` carries the section layout (``sections``)
    and labels every mismatch run with its ``section``, so this is a pure
    orchestrator-side rollup — no extra RPC.

    The honesty constraint: on a **sampled** run (``quick`` / ``normal``)
    the agent compares a per-section share of a fixed budget — ~192 KiB
    for ``quick``, 40 MiB proportionally for ``normal`` — and does not
    report that share per section. Dividing mismatched bytes by the
    section's *size* would then understate the mismatch rate, sometimes by
    orders of magnitude. So on a sampled run ``bytes_compared`` and
    ``coherency`` come back ``None`` with a ``sampled`` flag, and only
    ``mode='full'`` gets a ratio. A null is honest; a wrong ratio is the
    kind of number someone acts on.

    Returns ``{per_section, sampled, mode, coverage_limits}``. Sections
    are ordered by mismatched bytes descending, so the interesting one is
    first.
    """
    sections = list(sections or [])
    sampled = str(mode or "").strip().lower() not in _FULL_MODES

    stats: dict[str, dict[str, Any]] = {}
    for sec in sections:
        name = str(sec.get("name") or "").strip()
        if not name:
            continue
        try:
            size = int(sec.get("size", sec.get("vsize", 0)) or 0)
            va = int(sec.get("va", 0) or 0)
        except (TypeError, ValueError):
            size, va = 0, 0
        stats[name.lower()] = {
            "name": name,
            "va": va,
            "size": size,
            "characteristics": int(sec.get("characteristics", 0) or 0),
            "bytes_mismatched": 0,
            "mismatch_ranges": 0,
        }

    outside = {"name": "", "va": 0, "size": 0, "characteristics": 0,
               "bytes_mismatched": 0, "mismatch_ranges": 0}

    for m in mismatches or []:
        try:
            rva = int(m.get("rva", 0) or 0)
            length = int(m.get("length", 0) or 0)
        except (TypeError, ValueError):
            continue
        if length <= 0:
            continue
        name = str(m.get("section") or "").strip().lower()
        if not name:
            # The classifier does the same fallback: resolve from the
            # echoed layout when the agent left the label empty.
            sec = _section_for_rva(rva, sections)
            name = str((sec or {}).get("name") or "").strip().lower()
        row = stats.get(name) if name else None
        if row is None:
            row = outside
        row["bytes_mismatched"] += length
        row["mismatch_ranges"] += 1

    per_section: list[dict[str, Any]] = []
    for row in stats.values():
        out = dict(row)
        if sampled:
            out["bytes_compared"] = None
            out["coherency"] = None
            out["sampled"] = True
        else:
            out["bytes_compared"] = out["size"]
            out["coherency"] = (
                round(1.0 - out["bytes_mismatched"] / out["size"], 6)
                if out["size"] else None)
            out["sampled"] = False
        per_section.append(out)

    per_section.sort(key=lambda r: (-r["bytes_mismatched"],
                                    r["name"].lower()))

    res: dict[str, Any] = {
        "per_section": per_section,
        "sampled": sampled,
        "mode": str(mode or ""),
    }
    if outside["mismatch_ranges"]:
        # Mismatches outside every section (header, gaps) are real and
        # must not vanish into a section's tally.
        res["outside_sections"] = {
            "bytes_mismatched": outside["bytes_mismatched"],
            "mismatch_ranges": outside["mismatch_ranges"],
            "note": "mismatch runs outside every section span — PE "
                    "headers or inter-section padding",
        }
    limits: list[str] = []
    if sampled:
        limits.append("per_section_sampled")
    if bytes_compared and bytes_mismatched:
        total_ranged = sum(r["bytes_mismatched"] for r in per_section) \
            + outside["bytes_mismatched"]
        if total_ranged < bytes_mismatched:
            # max_mismatch_ranges clipped the run list, so the per-section
            # tallies are lower bounds. Say so.
            limits.append("mismatch_ranges_capped")
            res["ranges_capped"] = {
                "bytes_in_ranges": total_ranged,
                "bytes_mismatched_total": bytes_mismatched,
                "note": "the response's mismatch-range list was capped, so "
                        "per-section byte counts are lower bounds",
            }
    if limits:
        res["coverage_limits"] = limits
    return res


__all__ = ["classify", "rollup"]
