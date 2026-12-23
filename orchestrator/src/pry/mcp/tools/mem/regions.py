"""``regions`` verb body — VirtualQueryEx-equivalent region map.

Memory.QueryRegions walks the target with VirtualQueryEx, so unlike ``vad``
the rows carry the CURRENT page protection (``protect``), the allocation-time
protection (``allocation_protect``), the commit state and the real
MEM_IMAGE / MEM_MAPPED / MEM_PRIVATE type. When the agent cannot open the
process (PPL ...) it answers from the driver VAD rows (``source='vad'``):
allocation protection only; ``protect``/``type``/``state`` are then absent
and an envelope warning says so. Never silently pretend.
"""

from __future__ import annotations

from typing import Any

from ....agent_client._errors import is_unimplemented
from ..._coverage import coverage as _coverage
from ..._decode_enums import decode_mem_state, decode_protect, vad_mem_type
from .._runtime.envelope import _envelope_err, _envelope_ok, _list_envelope
from .._runtime.response import _decode_list, _hexify_dict
from .._runtime.row_filters import (
    REGION_FILTER_KEYS,
    FilterError,
    _apply_region_filter,
)

_MEM_TYPE_LABEL = {0x20000: "private", 0x40000: "mapped", 0x1000000: "image"}
_MEM_FREE = 0x10000

PROTECT_NOTE = (
    "protect is the CURRENT protection of the region's first page "
    "(VirtualQueryEx), allocation_protect the protection it was created "
    "with; type is MEM_IMAGE/MEM_MAPPED/MEM_PRIVATE.")

VAD_SOURCE_WARNING = (
    "regions came from the driver's VAD rows ({reason}): allocation "
    "protection only. protect/state/type are NOT live values and are "
    "omitted; mem_type is derived from VadType + the PrivateMemory bit.")


def _to_i(v: Any) -> int:
    return int(v, 0) if isinstance(v, str) else int(v or 0)


def normalize_region_row(e: dict, *, source: str) -> dict:
    base = _to_i(e.get("base", 0))
    size = _to_i(e.get("size", 0))
    row: dict[str, Any] = {"base": base, "size": size, "end": base + size,
                           "allocation_protect": int(e.get("allocation_protect", 0))}
    if source == "vad":
        ext = bool(e.get("ext_valid"))
        vt = int(e.get("vad_type", 0))
        row["vad_type"] = vt
        row["mem_type"] = vad_mem_type(
            vt, bool(e.get("private_memory")) if ext else None, ext)
        return row
    state = int(e.get("state", 0))
    typ = int(e.get("type", 0))
    row["allocation_base"] = _to_i(e.get("allocation_base", 0))
    row["protect"] = int(e.get("protect", 0))
    row["state"] = state
    row["type"] = typ
    row["mem_type"] = "free" if state == _MEM_FREE else _MEM_TYPE_LABEL.get(typ, "")
    if e.get("mapped_file"):
        row["mapped_file"] = e["mapped_file"]
    return row


def _regions_summary(rows: list[dict]) -> dict:
    by_mem_type: dict[str, int] = {}
    by_protect: dict[str, int] = {}
    by_state: dict[str, int] = {}
    committed = 0
    for r in rows:
        mt = str(r.get("mem_type") or "unknown")
        by_mem_type[mt] = by_mem_type.get(mt, 0) + 1
        if "protect" in r:
            p = decode_protect(r["protect"]) if r["protect"] else "-"
            by_protect[p] = by_protect.get(p, 0) + 1
        if "state" in r:
            st = decode_mem_state(r["state"])
            by_state[st] = by_state.get(st, 0) + 1
            if r["state"] == 0x1000:
                committed += int(r.get("size", 0))
    out: dict[str, Any] = {"total": len(rows), "by_mem_type": by_mem_type,
                           "by_state": by_state, "by_protect": by_protect,
                           "committed_bytes": committed}
    return out


def _bad_arg(msg: str, hint: str) -> str:
    env = _envelope_err(msg, tool="memory_manage", action="regions")
    env["error"]["kind"] = "bad_arg"
    env["error"]["hint"] = hint
    return _hexify_dict(env, add_int_mirror=True)


async def handle_regions(ctx, c, *, pid: int, addr: int, size: int,
                         filter: Any, want_names: bool, summary: bool,
                         fields: list[str] | None, limit: int, offset: int,
                         max_results: int) -> str:
    if not pid:
        return _bad_arg("memory_manage.regions: pid required",
                        "memory_manage(action='regions', pid=1234)")
    flt: dict | None = dict(filter) if isinstance(filter, dict) and filter else None
    if flt:
        unknown = sorted(k for k in flt if k not in REGION_FILTER_KEYS)
        if unknown:
            return _bad_arg(
                f"memory_manage.regions: filter: unknown key(s) {unknown}; "
                f"accepted keys: {list(REGION_FILTER_KEYS)}",
                "e.g. filter={'protect': 'EXECUTE', 'mem_type': 'private'} "
                "or {'address': '0x7ff6...'}; a plain string filter does a "
                "substring match (hex needles also match integer fields)")

    # Request flags (also implied by a state selector).
    f = flt or {}
    state_sel = f.get("state")
    sel = {str(x).strip().lower() for x in
           (state_sel if isinstance(state_sel, (list, tuple, set))
            else ([state_sel] if state_sel is not None else []))}
    include_free = bool(f.get("include_free")) or bool(
        sel & {"free", "mem_free", str(_MEM_FREE)})
    include_reserve = bool(f.get("include_reserve")) or bool(
        sel & {"reserve", "reserved", "mem_reserve", "8192"})

    # Window: address+size, or address alone = the region containing it.
    win_addr, win_size = addr, size
    if not win_addr and f.get("address") is not None:
        try:
            win_addr = _to_i(f["address"])
        except (TypeError, ValueError):
            return _bad_arg("memory_manage.regions: filter.address must be "
                            "an int or '0x...' string", "filter={'address': '0x7ff6...'}")
    if win_addr and not win_size:
        win_size = 1

    try:
        res = await c.query_regions(
            pid, address=win_addr, size=win_size,
            include_free=include_free, include_reserve=include_reserve,
            want_names=bool(want_names))
    except Exception as exc:  # noqa: BLE001
        if is_unimplemented(exc) or isinstance(exc, AttributeError):
            env = _envelope_err(
                "memory_manage.regions: this agent does not implement "
                "Memory.QueryRegions (agent predates the verb)",
                tool="memory_manage", action="regions")
            env["error"]["kind"] = "not_supported"
            env["error"]["hint"] = (
                "redeploy a current agent/umagent build; meanwhile "
                "memory_manage(action='vad') gives allocation protection "
                "only, debug_manage(action='regions') works on an attached "
                "debugee")
            return _hexify_dict(env, add_int_mirror=True)
        raise

    source = res.get("source") or "virtualquery"
    rows = [normalize_region_row(e, source=source) for e in res.get("regions", [])]
    warnings: list[str] = []
    extras: dict[str, Any] = {"source": source, "notes": [PROTECT_NOTE]}
    if source == "vad":
        reason = res.get("source_reason") or "process could not be opened"
        warnings.append(VAD_SOURCE_WARNING.format(reason=reason))
        extras["source_reason"] = reason

    if flt:
        try:
            rows = _apply_region_filter(rows, flt)
        except FilterError as exc:
            return _bad_arg(f"memory_manage.regions: {exc}",
                            "filter keys: " + ", ".join(REGION_FILTER_KEYS))
    if summary:
        env = _envelope_ok(
            {"summary": _regions_summary(rows), "source": source,
             "notes": [PROTECT_NOTE]},
            kind="regions", tool="memory_manage", action="regions",
            item_count=0, item_total=len(rows),
            coverage=_coverage("enumeration", "complete"),
            warnings=warnings,
        )
        return _hexify_dict(env, add_int_mirror=True)

    rows = _decode_list(rows, "region")
    pass_filter = "" if isinstance(filter, dict) else filter
    env = _list_envelope(
        rows, tool="memory_manage", action="regions",
        limit=limit or max_results, offset=offset,
        fields=fields or (), filter=pass_filter, summary=False,
        global_cap=ctx.cfg.mcp_max_items(), extras=extras,
        warnings=warnings,
    )
    env["coverage"] = _coverage("enumeration", "complete")
    return _hexify_dict(env, add_int_mirror=True)
