"""``heap_stat``: how many objects of each type the garbage collector holds."""
from __future__ import annotations

from ._common import Look, Page

MAX_TYPES = 20_000         # what the helper lists at most
OMITTED = "omitted_types"  # how many types the helper's list lacks because of that


async def heap_stat(look: Look, page: Page, *, runtime: int) -> str:
    # every type comes back, so that filter= searches them all
    found = await look.ask("heap_stat", {"top": 0, "min_count": look.options.get("min_count", 0)},
                           runtime=runtime)
    omitted = found.data.get(OMITTED)
    if not isinstance(omitted, int):       # not told: a full list may be a cut one
        omitted = 0 if len(found.rows) < MAX_TYPES else "some"
    if omitted:
        look.limits["row_cap"] = (f"{omitted} type(s) with fewer bytes than these are not "
                                  "listed, and filter= did not search them: pass "
                                  "options={'min_count': ...}")
    cut = set(look.limits) == {"row_cap"}   # every object was counted all the same
    totals = {key: found.data.get(key) for key in ("objects", "bytes", "segments")}
    return look.answer(found.rows, page, learned=bool(found.rows or totals["objects"]),
                       session=found.session, runtime=found.runtime, scope="heap-info",
                       totals=totals,
                       lacks="types are missing from the list; the totals are right" if cut else "",
                       follow_up=look.by_dump(found.runtime) if look.limits and not cut else None)
