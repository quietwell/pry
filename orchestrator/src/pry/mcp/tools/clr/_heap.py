"""``heap_stat``: how many objects of each type the garbage collector holds."""
from __future__ import annotations

from typing import Any

from ._common import Look, Page
from ._pages import Seen

MAX_TYPES = 20_000         # what the helper lists at most


async def heap_stat(look: Look, page: Page, *, runtime: int) -> str:
    async def see() -> Seen:
        return await _heap_stat(look, runtime)

    seen = await look.seen(page, see, runtime=runtime)
    min_count = look.options.get("min_count", 0)
    if min_count > 1 and seen.hidden != 0:
        which = f"{'the' if seen.hidden is None else seen.hidden} type(s) with fewer than " \
                f"{min_count} objects"
        if page.filter:            # what is not found may be one of those
            fits = ("row_cap" not in look.limits and len(seen.rows) + (seen.hidden or 0)
                    <= MAX_TYPES and not look.pages.was_too_long(_all_types(look)))
            look.limits["min_count"] = (
                f"options.min_count left out {which}, and filter= did not search them: "
                + ("ask without min_count" if fits else "a list with all types does not fit "
                   "into an answer. find_objects with the full name as type= counts the "
                   "objects of one type"))
            if fits:
                look.steps["all_types"] = look.repeat(options={
                    key: value for key, value in look.options.items() if key != "min_count"})
        else:
            look.warnings.append(f"options.min_count left out {which}; the totals count them")
    return await look.answer(seen, page)


def _all_types(look: Look) -> tuple[Any, ...]:
    """Names the list without min_count, so that it is not advised again if it did not fit."""
    return (look.session and look.session.key, (look.runtime or {}).get("index"))


async def _heap_stat(look: Look, runtime: int) -> Seen:
    # every type comes back, so that filter= searches them all
    min_count = look.options.get("min_count", 0)
    found = await look.ask("heap_stat", {"top": 0, "min_count": min_count}, runtime=runtime)
    cut = found.data.get("omitted_types")
    if not isinstance(cut, int):           # an older helper: a full list may be a cut one
        cut = 0 if len(found.rows) < MAX_TYPES else "some"
    if cut or "row_cap" in look.limits:
        if min_count <= 1:
            look.pages.note_too_long(_all_types(look))
        look.limits["row_cap"] = (
            f"the answer is full: {cut or 'some'} type(s) with fewer bytes than these are not "
            "listed, and filter= does not search them. options={'min_count': ...} makes room for "
            "them by leaving out rare types, and find_objects with a full name as type= counts "
            "the objects of one")
        look.steps["fewer_types"] = look.repeat(options={
            **look.options, "min_count": max(2, 2 * min_count)})
    totals = {key: found.data.get(key) for key in ("objects", "bytes", "segments")}
    hidden = found.data.get("types_below_min_count")
    return Seen(found.rows, found.runtime, "heap-info", totals,
                learned=bool(found.rows or totals["objects"]),
                hidden=hidden if isinstance(hidden, int) else None)
