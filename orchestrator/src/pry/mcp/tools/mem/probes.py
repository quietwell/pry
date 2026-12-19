"""``probe_va`` / ``va_translate`` / ``imports`` / ``exports`` /
``heaps`` / ``phys_ranges`` verb bodies.

Phase R5 move — lifted verbatim from ``mem.py``'s ``register()`` closure.
"""

from __future__ import annotations

from typing import Any

from ..._coverage import coverage as _coverage
from ....session.sysinfo_cache import security_posture, vbs_hvci_note
from .._runtime.addrs import _enrich_win32
from .._runtime.driver_gate import _require_driver
from .._runtime.envelope import _list_envelope
from .._runtime.response import _hexify_dict, _j


async def handle_probe_va(ctx, c, *, pid: int, addr: int,
                          space: str) -> str:
    # 1-byte read with allow_fault forced OFF. `readable`
    # tells you whether the address currently backs valid
    # memory without the risk of the driver's soft-fault
    # fallback bugchecking the target — the exact primitive
    # for walking unknown kernel pools.
    try:
        await c.mem_read(pid, addr, 1, space, allow_fault=False)
        return _j({"ok": True, "readable": True,
                   "address": hex(addr), "space": space})
    except Exception as exc:  # noqa: BLE001 - probe never raises
        return _j({"ok": True, "readable": False,
                   "address": hex(addr), "space": space,
                   "reason": _enrich_win32(str(exc))})


async def _vbs_caveat(ctx, c) -> str:
    """Item 12a: the VBS/HVCI SLAT caveat for the view behind ``c``.

    Reads the per-view security-posture cache (session/sysinfo_cache.py —
    seeded by ``target_manage(action='sysinfo')`` and earlier fetches,
    invalidated on boot change); a cold cache is filled by one
    best-effort ``host_info()`` fetch (va_translate is not hot). Returns
    "" when the posture is unknown or VBS/HVCI is not running, and never
    raises: the caveat must never fail the translate.
    """
    session = getattr(ctx, "session", None)
    view = getattr(c, "view_name", "") or ""
    get = getattr(session, "sysinfo_posture", None)
    put = getattr(session, "note_sysinfo_posture", None)
    posture = None
    if get is not None and view:
        try:
            posture = get(view)
        except Exception:  # noqa: BLE001 - cache is best-effort
            posture = None
    if posture is None:
        try:
            hi = await c.host_info(include_security_products=False,
                                   include_hardware=False)
        except Exception:  # noqa: BLE001 - caveat is best-effort
            return ""
        if not (isinstance(hi, dict) and hi.get("ok")):
            return ""
        posture = security_posture(hi)
        if put is not None and view:
            try:
                put(view, posture)
            except Exception:  # noqa: BLE001 - cache is best-effort
                pass
    return vbs_hvci_note(posture)


async def handle_va_translate(ctx, c, *, pid: int, addr: int,
                              space: str) -> str:
    if not hasattr(c, "mem_va_translate"):
        return _j({"ok": False,
                   "error": "va_translate: agent < v7 (Memory.VaTranslate missing)",
                   "hint": "rebuild agent + comm + driver with ABI v7"})
    r = await c.mem_va_translate(addr, space=space, pid=pid)
    r.update({"ok": True, "va": hex(addr), "space": space, "pid": pid,
              "pa_hex": hex(r["pa"])})
    # Item 12a: page permissions from the v13 tail (plan §12). `perms` is
    # a 3-char rwx summary: r always (a present x86 page is readable),
    # w from the R/W ANDed across levels, x when NX (ORed across levels)
    # is clear. When flags_valid is false — old driver, not present, or
    # an old agent that predates the fields — the permissions are
    # unknown: perms goes null with a redeploy hint, and the bools
    # already mapped to null upstream. Never a bare false.
    if r.get("flags_valid"):
        r["leaf_entry"] = hex(r["leaf_entry"])
        r["perms"] = ("r"
                      + ("w" if r.get("writable") else "-")
                      + ("-" if r.get("nx") else "x"))
    else:
        r["perms"] = None
        r["hint"] = ("driver predates permission reporting — "
                     "redeploy the driver")
    # VBS/HVCI caveat: SLAT/EPT can be stricter than the guest page
    # tables the walk reports. Best-effort — never fails the translate.
    note = ""
    try:
        note = await _vbs_caveat(ctx, c)
    except Exception:  # noqa: BLE001 - caveat is best-effort
        note = ""
    if note:
        r["note"] = note
    return _j(r)


def _pe_walk_error(action: str, module: str, pid: int, msg: str) -> dict:
    """Classify an agent-side live-image PE walk failure.

    ``mem_imports`` / ``mem_exports`` raise ``RuntimeError(status.error)``,
    and letting that escape turned every one of them into
    ``kind='unknown'`` / ``class='internal'`` — including the one that
    said ``not PE32+``, i.e. "this module is 32-bit", which is a plain
    fact about the target and not an orchestrator bug.
    """
    low = msg.lower()
    hint = ""
    if "pe32" in low or "optional-header magic" in low:
        kind = "pe_parse"
        hint = ("the module is 32-bit (PE32) and the deployed agent's "
                "live-image walker only accepted PE32+. Rebuild and "
                "redeploy the agent/umagent; meanwhile pull the module "
                "with file_manage(action='dump_module', "
                f"module={module!r}, pid={pid}) and read it with "
                "bin_manage(action='exports'|'imports'), which has "
                "always parsed PE32")
    elif "not found" in low or "no module" in low:
        kind = "module_not_found"
        hint = (f"memory_manage(action='modules', pid={pid}, "
                "filter=…) to browse the loaded names")
    elif ("dos" in low or "nt signature" in low or "e_lfanew" in low
            or "sizeofimage" in low or "header" in low):
        kind = "pe_parse"
        hint = ("the mapped headers did not parse — the image may be "
                "paged out or deliberately malformed")
    else:
        kind = "read_failed"
    out = {"ok": False, "kind": kind,
           "error": f"{action}: {msg}", "module": module, "pid": pid}
    if hint:
        out["hint"] = hint
    return out


async def handle_imports(ctx, c, *, pid: int, module: str, name: str,
                         kernel_lookup: bool, filter: Any, summary: bool,
                         fields: list[str] | None, limit: int, offset: int,
                         max_results: int) -> str:
    if not module:
        return _j({"ok": False, "kind": "bad_arg",
                   "error": "imports requires 'module'"})
    if kernel_lookup:
        guard = await _require_driver(ctx, "memory_manage", "imports", name)
        if guard: return _j(guard)
    try:
        ents = await c.mem_imports(pid, module, kernel_lookup)
    except RuntimeError as exc:
        return _j(_pe_walk_error("imports", module, pid, str(exc)))
    hooked = sum(1 for e in ents if e.get("hooked"))
    warnings: list[str] = []
    # iat_hook_check_version >= 1 agents fill hook_reason/expected and
    # compare against the export the loader would bind. Older agents flag
    # any slot whose owning module's basename differs from the import's
    # DLL — every API-set (api-ms-win-* -> KERNELBASE) and forwarded
    # (KERNEL32 -> ntdll) import reads as hooked there.
    if hooked and not any(e.get("hook_reason") for e in ents):
        warnings.append(
            "hooked uses the agent's basename heuristic (agent predates "
            "iat_hook_check_version) — API-set and forwarded imports are "
            "false positives; treat only resolved_module='' (outside every "
            "module) as a strong signal")
    eff_limit = limit or max_results
    env = _list_envelope(
        ents, tool="memory_manage", action="imports",
        limit=eff_limit, offset=offset,
        fields=fields or (),
        filter=filter,
        summary=summary,
        global_cap=ctx.cfg.mcp_max_items(),
        extras={"module": module, "hooked": hooked},
        warnings=warnings,
    )
    env["coverage"] = _coverage("enumeration", "complete")
    from ..._hex_addresses import HEX_ADDRESS_KEYS as _HAK
    return _hexify_dict(env, add_int_mirror=True,
                        addr_keys=_HAK | {"iat_slot", "resolved", "expected"})


async def handle_exports(ctx, c, *, pid: int, module: str, name: str,
                         kernel_lookup: bool, filter: Any, summary: bool,
                         fields: list[str] | None, limit: int, offset: int,
                         max_results: int) -> str:
    if not module:
        return _j({"ok": False, "kind": "bad_arg",
                   "error": "exports requires 'module'"})
    if kernel_lookup:
        guard = await _require_driver(ctx, "memory_manage", "exports", name)
        if guard: return _j(guard)
    try:
        ents = await c.mem_exports(pid, module, kernel_lookup)
    except RuntimeError as exc:
        return _j(_pe_walk_error("exports", module, pid, str(exc)))
    eff_limit = limit or max_results
    env = _list_envelope(
        ents, tool="memory_manage", action="exports",
        limit=eff_limit, offset=offset,
        fields=fields or (),
        filter=filter,
        summary=summary,
        global_cap=ctx.cfg.mcp_max_items(),
        extras={"module": module},
    )
    env["coverage"] = _coverage("enumeration", "complete")
    return _hexify_dict(env, add_int_mirror=True)


async def handle_heaps(ctx, c, *, pid: int, want_blocks: bool,
                       max_blocks: int) -> str:
    heaps = await c.mem_heaps(pid, want_blocks, max_blocks)
    return _j({"count": len(heaps), "heaps": heaps,
               "coverage": _coverage("enumeration", "complete")})


async def handle_phys_ranges(ctx, c) -> str:
    # Enumerate MmGetPhysicalMemoryRanges (re-queried per call).
    # Returned Base/Size come back as hex strings for LLM clients.
    ranges = await c.phys_ranges()
    total = sum(r["size"] for r in ranges)
    return _j({"count": len(ranges),
               "total_ram_bytes": total,
               "total_ram_gib": round(total / (1 << 30), 3),
               "coverage": _coverage("enumeration", "complete"),
               "ranges": [{"base": hex(r["base"]),
                           "size": hex(r["size"]),
                           "kind": r["kind"]} for r in ranges]})
