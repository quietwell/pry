"""``runtimes``, ``modules`` and ``close``."""
from __future__ import annotations

from typing import Any

from .._runtime.response import _j
from ..context import Context
from ..mem.heap_open import Refused
from ._common import Look, Page, dump_file


async def runtimes(look: Look, page: Page) -> str:
    session = await look.open()
    await look.note(session.opened, session)
    for row in session.runtimes:
        why = _why_not(row, look.ctx.cfg.symbols.allow_download)
        if why:
            look.warnings.append(f"runtime {row.get('index')} ({row.get('module')} "
                                 f"{row.get('version') or 'of unknown version'}) cannot be "
                                 f"inspected: {why}")
    return look.answer(session.runtimes, page, session=session)


def _why_not(row: dict[str, Any], may_download: bool) -> str:
    """Why this runtime cannot be inspected; "" if it can. The helper's own
    ``reason`` says it exactly."""
    status, reason = str(row.get("status")), str(row.get("reason") or "")
    if status == "ready":
        return ""
    dac = (row.get("dac") or {}).get("name") or "its debugging DLL"
    if status == "dac_missing":
        text = f"{dac} of exactly this build was not found"
        if reason:
            text += f" ({reason})"
        if not may_download:
            text += ". symbols.allow_download is off; it lets pry fetch the DLL from Microsoft"
        elif not reason:
            text += (". symbols.allow_download is on, so Microsoft's symbol server does not "
                     "have it or was not reached")
        return text
    if status == "dac_untrusted":
        return (f"{dac} was found, but not with the signature by Microsoft that is asked for, "
                "so it is not loaded" + (f" ({reason})" if reason else "") +
                ". Old .NET Framework builds such as 4.8.9032 have no other")
    if status == "unsupported" and not reason:
        return ("that is so for NativeAOT programs, .NET Framework before 4, and a 32-bit "
                "program in a dump that a 64-bit one wrote, as dump_manage does")
    return reason or f"its status is {status}"


async def modules(look: Look, page: Page, *, runtime: int) -> str:
    found = await look.ask("modules", {}, runtime=runtime)
    if isinstance(page.filter, dict):
        # a filter leaves these out, and that must not read as "there is none"
        for key in ("in_memory", "dynamic"):
            untold = sum(key in row and row[key] is None for row in found.rows)
            if untold and str(page.filter.get(key)).lower() not in "none":
                look.warnings.append(f"{untold} module(s) with {key}=null were left out: it "
                                     "cannot be told for them. List them without filter=")
    return look.answer(found.rows, page, session=found.session, runtime=found.runtime)


async def close(ctx: Context, *, name: str, pid: int, path: str, sha256: str) -> str:
    """End the helper of a process or dump, or all those of the view."""
    if sum(map(bool, (pid, path, sha256))) > 1:
        raise Refused("close", "bad_arg", "pass pid= for a process, or path= / sha256= for a "
                      "dump, not both")
    if path or sha256:
        file = await dump_file(ctx, "close", path, sha256)
        return _j({"ok": True, "dump": file.name, "closed": await ctx.close_clr(path=file)})
    view = ctx.session.resolve_view_name(name)
    return _j({"ok": True, "view": view, "closed": await ctx.close_clr(view, pid=pid)})
