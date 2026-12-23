"""``memory_manage(action='heap_attrib')``: the Windows heap block that holds
each address."""
from __future__ import annotations

from typing import Any

from ....heap.attribute import attribute
from ....heap.offsets import HeapError
from ....heap.reader import OutOfBudget, OutOfTime
from ..._coverage import coverage as _coverage
from ..._hex_addresses import HEX_ADDRESS_KEYS
from .._runtime.envelope import _list_envelope
from .._runtime.response import _hexify_dict, _j
from .heap_open import Refused, hint, open_target

MAX_VAS = 4096

_ADDRESS_KEYS = HEX_ADDRESS_KEYS | {"heap", "segment_base", "block", "user_base"}
_NOT_IN_HEAP = ("not_in_heap: no Windows heap covers the address. JIT code, .NET GC "
                "objects and plain VirtualAlloc memory are not heap memory; "
                "action='regions' shows what is mapped there.")
_VERB = "heap_attrib"


def _addresses(vas: list[Any]) -> list[int]:
    out = []
    for value in vas:
        va = value if type(value) is int else int(value, 0) if isinstance(value, str) else -1
        if not 0 <= va < 1 << 64:
            raise ValueError(f"not an address: {value!r}")
        out.append(va)
    return out


async def handle_heap_attrib(
    ctx, c, *, pid: int, vas: list[Any] | None = None, timeout_s: float = 0.0,
    name: str = "", filter: Any = "", summary: bool = False,
    fields: list[str] | None = None, limit: int = 0, offset: int = 0,
    max_results: int = 0,
) -> str:
    """One row per address, in input order."""
    try:
        if not vas:
            raise Refused(_VERB, "bad_arg", "pass vas=[address, ...]")
        if len(vas) > MAX_VAS:
            raise Refused(_VERB, "too_many_vas",
                          f"{len(vas)} addresses, the most per call is {MAX_VAS}",
                          "split vas into several calls")
        try:
            addresses = _addresses(vas)
        except ValueError as exc:
            raise Refused(_VERB, "bad_arg", str(exc)) from None
        try:
            target = await open_target(ctx, c, verb=_VERB, pid=pid, timeout_s=timeout_s,
                                       name=name)
            rows = await attribute(target, addresses)
        except HeapError as exc:
            raise Refused(_VERB, exc.kind, str(exc), exc.hint) from None
        except (OutOfBudget, OutOfTime) as exc:      # before any heap was reached
            why = "timeout" if isinstance(exc, OutOfTime) else "read_budget"
            rows = [{"va": va, "verdict": "unknown", "reason": why} for va in addresses]
    except Refused as refusal:
        return refusal.body

    reasons = sorted({r["reason"] for r in rows if "reason" in r})
    extras: dict[str, Any] = {}
    if any(r["verdict"] == "not_in_heap" for r in rows):
        extras["note"] = _NOT_IN_HEAP
    if reasons:
        extras["hint"] = hint(reasons, "ask about fewer addresses")
    env = _list_envelope(
        [_hexify_dict(r, add_int_mirror=True, addr_keys=_ADDRESS_KEYS) for r in rows],
        tool="memory_manage", action="heap_attrib",
        limit=limit or max_results or len(rows), offset=offset, fields=fields or (),
        filter=filter, summary=summary, global_cap=ctx.cfg.mcp_max_items(),
        extras=extras)
    status = ("complete" if not reasons
              else "unknown" if all("reason" in r for r in rows) else "partial")
    env["coverage"] = _coverage("heap-info", status, *reasons)
    return _j(env)
