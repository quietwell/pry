"""``threads`` verb body (NtQSI system-wide per-thread inventory).

Phase R5 move — lifted verbatim from ``mem.py``'s ``register()`` closure.

Eight opt-in enrichment columns via the new
``ThreadInspect`` service. Each ``include_<field>=True`` kwarg fans out
one additional RPC per row through ``asyncio.gather`` with a 16-way
concurrency cap. The base response shape stays bit-identical to the original
when every include flag is off — see slice doc §Feature 4.
"""

from __future__ import annotations

import asyncio
from typing import Any

from ..._coverage import coverage as _coverage
from .._runtime.envelope import _list_envelope
from .._runtime.response import _j, _j_hex
from ..._decode_enums import name_thread_row as _name_thread_row


# --------------------------------------------------------------------------
# Opt-in column fan-out
# --------------------------------------------------------------------------

# Column name -> (client method name, driver-sourced?).
# Driver-sourced columns live behind the ``ThreadInspect.WaitInfo`` /
# ``ThreadInspect.IrpList`` RPCs; umagent-only ones ride direct Win32.
_OPTIN_COLUMNS: dict[str, tuple[str, bool]] = {
    # Driver-sourced (share one WAIT_INFO RPC in principle; here each
    # include flag names the column that lands in the row).
    "last_syscall":       ("thread_wait_info", True),
    "kernel_stack_usage": ("thread_wait_info", True),
    "pending_irp":        ("thread_irp_list", True),
    # Umagent-only (direct Win32).
    "impersonation":      ("thread_impersonation", False),
    "com_apartment":      ("thread_com_apartment", False),
    "rpc_usage":          ("thread_rpc_usage", False),
    "power_throttling":   ("thread_power_throttling", False),
    "fiber":              ("thread_fiber", False),
}


def _degrade_sentinel(error: str) -> dict[str, Any]:
    """Build a ``{"error": "..."}`` sentinel for a column that didn't
    populate. Keys stay slice-doc-compatible so the operator eyeballs
    one shape across all columns."""
    return {"error": error}


def _column_from_waitinfo(column: str, res: dict[str, Any]) -> dict[str, Any] | None:
    if not res.get("ok"):
        err = (res.get("error") or res.get("kind") or "").lower()
        if "wave_3_pending" in err or err == "wave_3_pending":
            return _degrade_sentinel("wave_3_pending")
        if "no_driver" in err or err == "no_driver":
            return _degrade_sentinel("no_driver")
        if "no_thread" in err:
            return _degrade_sentinel("no_thread")
        if "access_denied" in err:
            return _degrade_sentinel("access_denied")
        if err:
            return _degrade_sentinel(err)
        return _degrade_sentinel("unknown")
    if column == "last_syscall":
        return {
            "number": int(res.get("last_syscall_number") or 0),
            "name": res.get("last_syscall_name") or "",
            "status_hex": res.get("last_syscall_status_hex") or "",
        }
    if column == "kernel_stack_usage":
        return {
            "base_hex": int(res.get("kernel_stack_base_hex") or 0),
            "limit_hex": int(res.get("kernel_stack_limit") or 0),
            "rsp_hex": int(res.get("kernel_stack_rsp") or 0),
            "excursion": int(res.get("kernel_stack_excursion") or 0),
            "max_excursion": 0,
        }
    return None


def _column_from_irp(res: dict[str, Any]) -> dict[str, Any] | None:
    if not res.get("ok"):
        err = (res.get("error") or res.get("kind") or "").lower()
        for key in ("wave_3_pending", "no_driver", "no_thread",
                    "access_denied"):
            if key in err or err == key:
                return _degrade_sentinel(key)
        return _degrade_sentinel(err or "unknown")
    return {
        "pending": bool(res.get("pending")),
        "irp_count": int(res.get("irp_count") or 0),
        "irps": list(res.get("irps") or []),
    }


def _column_from_impersonation(res: dict[str, Any]) -> dict[str, Any]:
    if not res.get("ok"):
        err = (res.get("error") or res.get("kind") or "").lower()
        if "no_thread" in err:
            return _degrade_sentinel("no_thread")
        if "access_denied" in err:
            return {"present": None, "error": "access_denied"}
        if "not_supported" in err:
            return _degrade_sentinel("not_supported")
        return _degrade_sentinel(err or "unknown")
    return {
        "present": bool(res.get("present")),
        "user": res.get("user") or "",
        "level": res.get("level") or "",
        "is_self": bool(res.get("is_self")),
        "sid": res.get("sid") or "",
    }


def _column_from_com(res: dict[str, Any]) -> dict[str, Any]:
    if not res.get("ok"):
        err = (res.get("error") or res.get("kind") or "").lower()
        for key in ("no_thread", "no_teb", "not_supported"):
            if key in err or err == key:
                return _degrade_sentinel(key)
        return _degrade_sentinel(err or "unknown")
    return {
        "type": res.get("type") or "none",
        "flags": list(res.get("flags") or []),
        "teb_rfo_hex": int(res.get("teb_rfo") or 0),
    }


def _column_from_rpc(res: dict[str, Any]) -> dict[str, Any]:
    if not res.get("ok"):
        err = (res.get("error") or res.get("kind") or "").lower()
        if "wct_timeout" in err or err == "wct_timeout":
            return {"error": "wct_timeout"}
        if "no_thread" in err:
            return _degrade_sentinel("no_thread")
        if "not_supported" in err:
            return _degrade_sentinel("not_supported")
        return _degrade_sentinel(err or "unknown")
    return {
        "in_rpc_call": bool(res.get("in_rpc_call")),
        "server": res.get("server") or "",
        "chain_length": int(res.get("chain_length") or 0),
    }


def _column_from_power(res: dict[str, Any]) -> dict[str, Any]:
    if not res.get("ok"):
        err = (res.get("error") or res.get("kind") or "").lower()
        for key in ("no_thread", "not_supported"):
            if key in err or err == key:
                return _degrade_sentinel(key)
        return _degrade_sentinel(err or "unknown")
    return {
        "control_mask_hex": int(res.get("control_mask") or 0),
        "state_mask_hex": int(res.get("state_mask") or 0),
    }


def _column_from_fiber(res: dict[str, Any]) -> bool | dict[str, Any]:
    if not res.get("ok"):
        err = (res.get("error") or res.get("kind") or "").lower()
        for key in ("no_thread", "no_teb", "not_supported"):
            if key in err or err == key:
                return _degrade_sentinel(key)
        return _degrade_sentinel(err or "unknown")
    return bool(res.get("has_fiber_data"))


#: user-view (umagent) columns and their ThreadInspect.Columns mask bit.
_USER_COLUMNS: dict[str, int] = {
    "impersonation": 1, "com_apartment": 2, "rpc_usage": 4,
    "power_throttling": 8, "fiber": 16,
}
_USER_COLUMN_CONVERTERS = {
    "impersonation": lambda r: _column_from_impersonation(r),
    "com_apartment": lambda r: _column_from_com(r),
    "rpc_usage": lambda r: _column_from_rpc(r),
    "power_throttling": lambda r: _column_from_power(r),
    "fiber": lambda r: _column_from_fiber(r),
}
_USER_COLUMN_CALLS = {
    "impersonation": "thread_impersonation",
    "com_apartment": "thread_com_apartment",
    "rpc_usage": "thread_rpc_usage",
    "power_throttling": "thread_power_throttling",
    "fiber": "thread_fiber",
}


async def _enrich_one_row(kc, uc, row: dict[str, Any],
                          flags: dict[str, bool],
                          sem: asyncio.Semaphore,
                          batched: dict[int, dict[str, Any]] | None = None
                          ) -> dict[str, Any]:
    """Fill the requested columns on one row. ``kc`` serves the
    driver-sourced columns (the caller's view); ``uc`` the user-view ones
    (the caller's view when it IS the user view, else its connected
    ``.user`` sibling, else ``None`` = skip them — the caller reports that
    once instead of N per-row ``not_supported`` sentinels). ``batched``
    holds the user columns already fetched through ThreadInspect.Columns."""
    tid = int(row.get("tid") or 0)
    if tid <= 0:
        return row
    row = dict(row)
    async with sem:
        waitinfo_res: dict[str, Any] | None = None
        if flags.get("last_syscall") or flags.get("kernel_stack_usage"):
            waitinfo_res = await kc.thread_wait_info(tid)
        if flags.get("last_syscall"):
            row["last_syscall"] = _column_from_waitinfo("last_syscall",
                                                         waitinfo_res or {})
        if flags.get("kernel_stack_usage"):
            row["kernel_stack"] = _column_from_waitinfo(
                "kernel_stack_usage", waitinfo_res or {})
        if flags.get("pending_irp"):
            irp = await kc.thread_irp_list(tid)
            row["pending_irp"] = _column_from_irp(irp)
        if uc is None:
            return row
        have = (batched or {}).get(tid)
        for col in _USER_COLUMNS:
            if not flags.get(col):
                continue
            if have is not None and col in have:
                res = have[col]
            elif have is not None:
                # the batch answered for this tid but not this column:
                # the thread exited between enumeration and the batch.
                res = {"ok": False, "error": "no_thread"}
            else:
                res = await getattr(uc, _USER_COLUMN_CALLS[col])(tid)
            row[col] = _USER_COLUMN_CONVERTERS[col](res)
    return row


async def _enrich_rows(kc, rows: list[dict[str, Any]],
                       flags: dict[str, bool],
                       concurrency: int = 16, *,
                       uc: Any = "same") -> tuple[list[dict[str, Any]], bool]:
    """Enrich every row. Returns ``(rows, batched)`` — ``batched`` says the
    user columns came from one ThreadInspect.Columns call."""
    if not any(flags.values()):
        return rows, False
    if uc == "same":
        uc = kc
    mask = sum(bit for col, bit in _USER_COLUMNS.items() if flags.get(col))
    batched: dict[int, dict[str, Any]] | None = None
    if uc is not None and mask and hasattr(uc, "thread_columns"):
        tids = [int(r.get("tid") or 0) for r in rows
                if int(r.get("tid") or 0) > 0]
        try:
            batched = await uc.thread_columns(tids, mask)
        except Exception:  # noqa: BLE001 - fall back to the per-tid fan-out
            batched = None
        if not isinstance(batched, dict):
            batched = None
    sem = asyncio.Semaphore(max(1, int(concurrency)))
    tasks = [_enrich_one_row(kc, uc, r, flags, sem, batched) for r in rows]
    return list(await asyncio.gather(*tasks)), batched is not None


def _module_ranges(mods: list[dict[str, Any]] | None
                   ) -> list[tuple[int, int, str]]:
    ranges = []
    for m in mods or []:
        try:
            b = int(m.get("base", 0) or 0)
            z = int(m.get("size", 0) or 0)
            if b and z:
                ranges.append((b, b + z, str(m.get("name", ""))))
        except Exception:
            continue
    return ranges


def _attribute_rows(rows: list[dict[str, Any]],
                    ranges: list[tuple[int, int, str]] | None) -> int:
    """Set ``in_module`` / ``module`` / ``attributed_on`` on each row.

    ``win32_start_va`` (the address CreateThread was given) is used when
    the view filled it; ``start_va`` (ETHREAD.StartAddress) is
    RtlUserThreadStart for nearly every user thread, so it is only the
    fallback. With no module list (``ranges is None``) or no address at
    all, ``in_module`` is left ABSENT — never ``False`` without evidence.
    Returns how many rows could not be attributed."""
    unattributed = 0
    for r in rows:
        w32 = int(r.get("win32_start_va", 0) or 0)
        sv = int(r.get("start_va", 0) or 0)
        va, on = (w32, "win32_start_va") if w32 else (sv, "start_va")
        if ranges is None or not va:
            r.pop("in_module", None)
            unattributed += 1
            continue
        hit = next(((lo, hi, nm) for lo, hi, nm in ranges
                    if lo <= va < hi), None)
        r["in_module"] = hit is not None
        r["attributed_on"] = on
        if hit:
            r["module"] = hit[2]
    return unattributed


async def handle_threads(ctx, c, *, pid: int, kernel: bool,
                         with_context: bool, filter: Any,
                         summary: bool, fields: list[str] | None,
                         limit: int, offset: int,
                         max_results: int,
                         # opt-in columns:
                         include_last_syscall: bool = False,
                         include_kernel_stack_usage: bool = False,
                         include_pending_irp: bool = False,
                         include_impersonation: bool = False,
                         include_com_apartment: bool = False,
                         include_rpc_usage: bool = False,
                         include_power_throttling: bool = False,
                         include_fiber: bool = False,
                         name: str = "",
                         rows_only: bool = False) -> Any:
    try:
        res = await c.thread_list(pid=pid, kernel=kernel,
                                  with_context=with_context)
    except Exception as exc:
        msg = str(exc)
        if "UNIMPLEMENTED" in msg:
            return _j({"ok": False, "kind": "agent_version",
                       "error": ("threads: agent < v11 "
                                 "(Memory.ThreadList missing)"),
                       "hint": ("rebuild + redeploy the agent "
                                "(scripts/update_target.py "
                                "--component agent)")})
        return _j({"ok": False, "kind": "thread_enum_failed",
                   "error": msg})
    if not res.get("ok"):
        return _j({"ok": False, "kind": "thread_enum_failed",
                   "error": res.get("error",
                                    "thread list failed")})
    rows = res.get("threads", [])
    for r in rows:
        _name_thread_row(r)
    # Module attribution: flag start addresses outside every loaded
    # module (the injected-thread *sense* — a fact, not a verdict). The
    # KERNEL module list only for pid 0 / kernel=True; a user process's
    # threads are matched against that process's own module list.
    want_kernel_list = bool(kernel) or not pid
    ranges: list[tuple[int, int, str]] | None
    try:
        ranges = _module_ranges(await c.mem_modules(pid, want_kernel_list))
    except Exception:
        ranges = None
    if rows_only:
        _attribute_rows(rows, ranges)
        return rows
    unattributed = _attribute_rows(rows, ranges)

    include_flags: dict[str, bool] = {
        "last_syscall": bool(include_last_syscall),
        "kernel_stack_usage": bool(include_kernel_stack_usage),
        "pending_irp": bool(include_pending_irp),
        "impersonation": bool(include_impersonation),
        "com_apartment": bool(include_com_apartment),
        "rpc_usage": bool(include_rpc_usage),
        "power_throttling": bool(include_power_throttling),
        "fiber": bool(include_fiber),
    }
    # User-view columns are Win32 calls only the umagent makes. On the
    # kernel view, route them to the connected '.user' sibling; with no
    # sibling, skip them and say so ONCE (the old path issued one RPC per
    # row only to collect N identical not_supported sentinels).
    warnings: list[str] = []
    cov_limits: list[str] = []
    routed_via = ""
    want_user = [col for col in _USER_COLUMNS if include_flags.get(col)]
    uc: Any = c
    view_kind = ""
    try:
        view_kind = ctx.session.view_kind_of(
            ctx.session.resolve_view_name(name))
    except Exception:  # noqa: BLE001 - unknown kind: use the caller's view
        view_kind = ""
    if want_user and view_kind == "kernel":
        from .._runtime.driver_gate import sibling_view
        sib = sibling_view(ctx, name, kind="user")
        uc = ctx.session.clients.get(sib) if sib else None
        if uc is not None:
            routed_via = sib
        else:
            warnings.append(
                f"include columns {want_user} are served by the user view "
                "only and no '<machine>.user' view is connected — skipped; "
                "connect it (target_manage connect views='both') or pass "
                "name='<machine>.user'")
            cov_limits.append("not_supported")
    rows, batched = await _enrich_rows(c, rows, include_flags,
                                       concurrency=16, uc=uc)

    if res.get("truncated"):
        cov_limits.append("provider_truncated")
    if unattributed and ranges is None:
        cov_limits.append("module_attribution_unavailable")
    # Partial coverage marker: at least one enrichment degraded on at
    # least one row. We walk the enriched rows once to find any
    # ``error`` sentinels under a known column key.
    if any(include_flags.values()):
        reasons: set[str] = set()
        for r in rows:
            for col in ("last_syscall", "kernel_stack", "pending_irp",
                        "impersonation", "com_apartment", "rpc_usage",
                        "power_throttling", "fiber"):
                v = r.get(col)
                if isinstance(v, dict) and v.get("error"):
                    reasons.add(str(v["error"]))
        for key in sorted(reasons):
            # Keep the coverage limits terse — slice doc §Edge cases
            # names the canonical reasons.
            if key in {"wave_3_pending", "no_driver", "no_thread",
                        "access_denied", "wct_timeout", "no_teb",
                        "not_supported"}:
                if key not in cov_limits:
                    cov_limits.append(key)
            elif "partial" not in cov_limits:
                cov_limits.append("partial")
    extras: dict[str, Any] = {
        "source": res.get("source", "agent"),
        "truncated": res.get("truncated", False),
        "note": ("an attributed start address outside every loaded "
                 "module is the injected-thread shape — an observation, "
                 "not a verdict")}
    enabled = [k for k, v in include_flags.items() if v]
    if enabled:
        extras["include_columns"] = enabled
    if routed_via:
        extras["columns_routed_via"] = routed_via
    if batched:
        extras["columns_batched"] = True

    env = _list_envelope(
        rows, tool="memory_manage", action="threads",
        limit=limit or max_results, offset=offset,
        fields=fields or (),
        # str (substring) AND dict ({field: value}) filters — the dict
        # form used to be dropped here, so thread_manage(get, tid=…) and
        # list(filter={'tid': …}) answered with the first row instead.
        filter=filter,
        summary=summary,
        global_cap=ctx.cfg.mcp_max_items(),
        extras=extras,
        warnings=warnings,
    )
    scope = "thread-columns" if any(include_flags.values()) else "enumeration"
    status = "partial" if cov_limits else "complete"
    env["coverage"] = _coverage(scope, status, *cov_limits)
    return _j_hex(env)
