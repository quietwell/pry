"""``vad`` verb body.

Phase R5 move — lifted from ``mem.py``'s ``register()`` closure, then
reworked for the allocation-protection semantics:

* A VAD records the ALLOCATION-time protection. VirtualProtect never
  updates it (the live per-page protection is in the PTEs), so the row
  field is ``alloc_protect``, never "protect". For the current protection
  use ``memory_manage(action='regions')``.
* ``mem_type`` (``image`` | ``private`` | ``mapped`` | ``private_or_mapped``
  | a VadType name) is derived from VadType + the PrivateMemory bit that
  drivers reporting ``ext_valid`` provide. Older drivers cannot tell
  private from mapped (and used a wrong protection table): their rows get
  ``mem_type='private_or_mapped'`` plus a warning.
"""

from __future__ import annotations

from typing import Any

from ..._coverage import coverage as _coverage
from ..._decode_enums import vad_mem_type
from .._runtime.envelope import _envelope_err, _envelope_ok, _list_envelope
from .._runtime.response import _decode_list, _hexify_dict
from .._runtime.row_filters import (
    VAD_FILTER_KEYS,
    FilterError,
    _apply_vad_filter,
    _vad_summary,
)

ALLOC_PROTECT_NOTE = (
    "alloc_protect is the VAD's ALLOCATION-time protection; VirtualProtect "
    "never updates it, so it can differ from the live page protection. Use "
    "memory_manage(action='regions') for current protection and "
    "MEM_IMAGE/MAPPED/PRIVATE.")

LEGACY_DRIVER_WARNING = (
    "driver predates VAD ext_valid: alloc_protect was decoded with the "
    "legacy protection table (RW reads as WRITECOPY, several guard/nocache "
    "variants are wrong) and private vs mapped cannot be told apart "
    "(mem_type='private_or_mapped'). Rebuild/redeploy the driver for exact "
    "values; memory_manage(action='regions') gives live protection now.")


def _to_i(v: Any) -> int:
    return int(v, 0) if isinstance(v, str) else int(v or 0)


def normalize_vad_row(e: dict) -> dict:
    """Wire row (``protect``, ``vad_type``, ext fields) -> verb row."""
    start = _to_i(e.get("start", 0))
    end = _to_i(e.get("end", 0))
    ext = bool(e.get("ext_valid"))
    private = bool(e.get("private_memory")) if ext else None
    vt = int(e.get("vad_type", 0))
    row: dict[str, Any] = {
        "start": start,
        "end": end,
        "size": max(0, end - start),
        "alloc_protect": int(e.get("protect", 0)),
        "vad_type": vt,
        "mem_type": vad_mem_type(vt, private, ext),
        "commit_charge": _to_i(e.get("commit_charge", 0)),
    }
    if ext:
        row["private"] = private
        row["raw_protection"] = int(e.get("raw_protection", 0))
        row["mem_commit"] = bool(e.get("mem_commit"))
    return row


async def handle_vad(ctx, c, *, pid: int, filter: Any, summary: bool,
                     fields: list[str] | None, limit: int, offset: int,
                     max_results: int, addr: int = 0) -> str:
    vads_wire = await c.vad_list(pid)
    vads = [normalize_vad_row(e) for e in vads_wire]
    legacy = bool(vads_wire) and not any(e.get("ext_valid") for e in vads_wire)
    warnings: list[str] = []
    if legacy:
        warnings.append(LEGACY_DRIVER_WARNING)

    # Dict-shaped filter uses VAD-specific semantics (address / range
    # overlap, mem_type, protect flags); apply it here so str filters
    # still route through apply_page_opts below. address= (the verb arg)
    # selects the VAD containing it unless the filter already says so.
    flt: dict | None = None
    if isinstance(filter, dict) and filter:
        flt = dict(filter)
    if addr and not (flt and "address" in flt):
        flt = {**(flt or {}), "address": addr}
    if flt:
        try:
            vads = _apply_vad_filter(vads, flt)
        except FilterError as exc:
            env = _envelope_err(
                f"memory_manage.vad: {exc}", tool="memory_manage",
                action="vad")
            env["error"]["kind"] = "bad_arg"
            env["error"]["hint"] = (
                "dict filter keys for vad: " + ", ".join(VAD_FILTER_KEYS)
                + " (e.g. filter={'address': '0x7ff6...'} or "
                "{'mem_type': 'image'}); a plain string filter does a "
                "substring match, hex needles also match integer fields")
            return _hexify_dict(env, add_int_mirror=True)
    if summary:
        env = _envelope_ok(
            {"summary": _vad_summary(vads), "notes": [ALLOC_PROTECT_NOTE]},
            kind="vad", tool="memory_manage", action="vad",
            item_count=0, item_total=len(vads),
            coverage=_coverage("enumeration", "complete"),
            warnings=warnings,
        )
        return _hexify_dict(env, add_int_mirror=True)
    # attach _decoded siblings for alloc_protect + vad_type
    vads = _decode_list(vads, "vad")
    eff_limit = limit or max_results
    pass_filter = "" if isinstance(filter, dict) else filter
    env = _list_envelope(
        vads, tool="memory_manage", action="vad",
        limit=eff_limit, offset=offset,
        fields=fields or (),
        filter=pass_filter,
        summary=False,
        global_cap=ctx.cfg.mcp_max_items(),
        extras={"notes": [ALLOC_PROTECT_NOTE]},
        warnings=warnings,
    )
    env["coverage"] = _coverage("enumeration", "complete")
    return _hexify_dict(env, add_int_mirror=True)
