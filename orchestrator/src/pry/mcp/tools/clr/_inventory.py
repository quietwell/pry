"""``runtimes``, ``modules`` and ``close``."""
from __future__ import annotations

from ....clr.errors import quoted
from .._runtime.response import _j
from ..context import Context
from ..mem.heap_open import Refused
from ._common import KIND_OF, MAX_TOLD, Look, Page, dump_file
from ._dac import why_not
from ._pages import Seen
from ._text import own_words, version_of


async def runtimes(look: Look, page: Page) -> str:
    async def see() -> Seen:
        session = await look.open()
        await look.note(session.opened, session)
        not_ready = [row for row in session.runtimes if why_not(row)]
        for row in not_ready[:MAX_TOLD]:
            kind = KIND_OF.get(str(row.get("status")), "")
            what_helps = look.advice(kind, row) if kind else ""
            look.warnings.append(
                f"runtime {row.get('index')} ({quoted(row.get('module'))} {version_of(row)}) "
                f"cannot be inspected: {why_not(row)}" + (what_helps and f". {what_helps}"))
        if len(not_ready) > MAX_TOLD:
            look.warnings.append(f"{len(not_ready) - MAX_TOLD} more runtime(s) cannot be "
                                 "inspected: see status and reason in the rows")
        idle = [row for row in session.runtimes if row.get("status") == "ready" and row.get("reason")]
        for row in idle[:MAX_TOLD]:
            look.warnings.append(f"runtime {row.get('index')} ({quoted(row.get('module'))}): "
                                 f"{own_words(row['reason'])}. The other verbs find nothing in it")
        for row in [row for row in session.runtimes if "listed_as" in row][:MAX_TOLD]:
            other = row["listed_as"]
            why = ("Somebody may want to hide it, or the program was only packed that way"
                   if row not in idle and not why_not(row) else
                   "It is not seen running, so the program may only have mapped the file to look "
                   "into it, as scanners do")
            look.warnings.append(
                f"runtime {row.get('index')} ({quoted(row.get('module'))}) was found in the "
                "memory of the process, but its module list "
                + (f"calls it {quoted(other)}" if other else "does not have it")
                + f". Tools that go by that list do not find it under this name: use base. {why}")
        return Seen(session.runtimes)

    return await look.answer(await look.seen(page, see), page)


async def modules(look: Look, page: Page, *, runtime: int) -> str:
    async def see() -> Seen:
        found = await look.ask("modules", {}, runtime=runtime)
        return Seen(found.rows, found.runtime)

    seen = await look.seen(page, see, runtime=runtime)
    if isinstance(page.filter, dict):
        # a filter leaves these out, and that must not read as "there is none"
        for key in ("in_memory", "dynamic"):
            untold = sum(key in row and row[key] is None for row in seen.rows)
            if untold and str(page.filter.get(key)).lower() not in "none":
                look.warnings.append(f"{untold} module(s) with {key}=null were left out: it "
                                     "cannot be told for them. List them without filter=")
    return await look.answer(seen, page)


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
