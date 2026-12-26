"""``method_at``: from a code address to the .NET method that holds it."""
from __future__ import annotations

from dataclasses import replace
from typing import Any

from ....agent_client._errors import AgentRpcError
from .._runtime.addrs import _addr, _addr_resolve
from ..mem.heap_open import Refused, unreadable
from ._common import Look, Page
from ._pages import Seen
from ._text import own_words

MAX_ADDRESSES = 1024


async def method_at(look: Look, page: Page, *, runtime: int, address: Any,
                    addresses: list[Any] | None) -> str:
    """One row per address, in input order."""
    wanted = await _addresses(look, address, addresses)

    async def see() -> Seen:
        return await _method_at(look, runtime, wanted)

    return await look.answer(
        await look.seen(page, see, runtime=runtime, addresses=wanted),
        replace(page, limit=page.limit or len(wanted)))


async def _method_at(look: Look, runtime: int, wanted: list[str]) -> Seen:
    found = await look.ask("method_at", {"addresses": wanted}, runtime=runtime)
    known = {row.get("address"): row for row in found.rows}
    # The helper judges each address by itself, and says "unknown" where it could
    # not look. That one could not be judged says nothing about the others.
    rows = [known.get(va) or {"address": va, "status": "unknown"} for va in wanted]
    if found.session.opened["stop"] or found.session.opened["holes"]:
        # but another runtime may be there, and any of the code may be its own
        for row in rows:
            if row.get("status") == "not_managed":
                row["status"] = "unknown"
                look.limits["runtimes_incomplete"] = (
                    "part of the memory could not be read when the runtimes were looked up, so "
                    "one may be missing: call again")
    if not look.limits and any(row.get("status") == "unknown" for row in rows):
        look.limits["unreadable_memory"] = ("some addresses could not be judged: note says why, "
                                            "where that is known")
    others = len(found.session.runtimes) - 1
    if others and any(row.get("status") == "not_managed" for row in rows):
        look.warnings.append(f"not_managed means: not in runtime {found.runtime['index']}. "
                             f"There are {others} more; ask each with runtime=")
    return Seen(rows, found.runtime,
                learned=any(row.get("status") != "unknown" for row in rows))


def _names_module(address: Any) -> bool:
    """``module+offset`` or ``module!export``, but not ``0x7ff60000+0x1c``."""
    return isinstance(address, str) and (
        "!" in address or "+" in address and not address.strip().lower().startswith("0x"))


async def _addresses(look: Look, address: Any, addresses: list[Any] | None) -> list[str]:
    given = [*([address] if address not in (0, "", None) else ()), *(addresses or ())]
    if not given:
        raise Refused(look.action, "bad_arg", "pass address= or addresses=[...]")
    if len(given) > MAX_ADDRESSES:
        raise Refused(look.action, "too_many_vas", f"{len(given)} addresses, the most per "
                      f"call is {MAX_ADDRESSES}", "split them into several calls")
    out = []
    for value in given:
        if not look.is_live and _names_module(value):
            raise Refused(look.action, "bad_arg", f"{value!r}: a module name in an address needs "
                          "a running process (pid=); for a dump pass the address itself",
                          "add the offset to the base of the module: action='runtimes' and "
                          "action='modules' give those of the .NET runtimes and assemblies")
        try:
            va = _addr(value) if not look.is_live else await _addr_resolve(
                value, look.client, kernel=False, pid=look.pid)
        except (ValueError, TypeError) as exc:
            if _names_module(value):       # the text may list names from the target
                raise Refused(look.action, "bad_arg", f"{value!r} did not resolve in pid "
                              f"{look.pid}: no such module or export",
                              "module_manage(action='list') and action='exports' show what "
                              "there is") from None
            raise Refused(look.action, "bad_arg", str(exc)) from None
        except AgentRpcError:
            raise
        except RuntimeError as exc:
            raise unreadable(look.action, look.user_view, f"the modules of pid {look.pid}",
                             own_words(exc)) from None
        if not 0 <= va < 1 << 64:
            raise Refused(look.action, "bad_arg", f"not an address: {value!r}")
        out.append(hex(va))
    return out
