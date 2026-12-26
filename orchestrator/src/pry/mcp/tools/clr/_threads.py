"""``threads`` and ``stack``."""
from __future__ import annotations

from typing import Any

from ..mem.heap_open import Refused
from ._common import Look, Page
from ._pages import Seen

MAX_ENDED = 64
MAX_FRAMES = 1000          # per thread; the helper itself stops at 1024


async def threads(look: Look, page: Page, *, runtime: int) -> str:
    async def see() -> Seen:
        found = await look.ask("threads", {}, runtime=runtime, threads=True)
        _note_unstable(look, found.rows)
        return Seen(found.rows, found.runtime)

    return await look.answer(await look.seen(page, see, runtime=runtime), page)


async def stack(look: Look, page: Page, *, runtime: int, tid: int, max_frames: int) -> str:
    """The frames of one thread or of all, innermost first."""
    if not 1 <= max_frames <= MAX_FRAMES:
        raise Refused(look.action, "bad_arg", f"max_frames is from 1 to {MAX_FRAMES}")
    if not 0 <= tid < 1 << 32:       # the helper would cut it to 32 bits: another thread
        raise Refused(look.action, "bad_arg", "tid is a Windows thread id",
                      "clr_manage(action='threads') lists those of the .NET threads")

    async def see() -> Seen:
        return await _stack(look, runtime, tid, max_frames)

    return await look.answer(await look.seen(page, see, runtime=runtime, tid=tid,
                                       max_frames=max_frames), page)


async def _stack(look: Look, runtime: int, tid: int, max_frames: int) -> Seen:
    # one more than asked for, to know whether a stack goes on
    found = await look.ask("stack", {"tids": [tid] if tid else [], "max_frames": max_frames + 1},
                           runtime=runtime, threads=True)
    rows = [row for row in found.rows if row.get("frame", 0) < max_frames]
    if "row_cap" in look.limits and rows and not tid:
        last = rows[-1].get("tid")
        look.limits["row_cap"] = (f"the answer is full: thread {last} is the last one in it. Ask "
                                  "for one thread at a time with tid=")
        look.steps["one_thread"] = look.repeat(tid=last)
    cut = sorted({row.get("tid") or 0 for row in found.rows
                  if row.get("frame", 0) >= max_frames})
    if cut:
        look.limits["max_frames"] = (f"the stacks of threads {', '.join(map(str, cut[:8]))}"
                                     f"{' and others' if len(cut) > 8 else ''} go on" + (
                                         f": raise max_frames ({max_frames})"
                                         if max_frames < MAX_FRAMES else
                                         f" behind {MAX_FRAMES} frames, the most that are shown"))
        if max_frames < MAX_FRAMES:
            look.steps["more_frames"] = look.repeat(max_frames=min(4 * max_frames, MAX_FRAMES))
    # gone from Windows, although the runtime has not noticed yet
    ended = [int(one) for one in found.data.get("ended_tids") or ()]
    if tid and tid in ended:
        look.warnings.append(f"thread {tid} has ended, so it has no stack any more")
    elif tid and not rows and not look.limits:
        look.warnings.append(f"thread {tid} has no .NET frames: it runs native code only, or "
                             "is not a .NET thread. clr_manage(action='threads') lists those; "
                             "thread_manage(action='stack') shows native frames")
    _note_unstable(look, rows)
    return Seen(rows, found.runtime, totals={"ended_tids": ended[:MAX_ENDED]} if ended else {})


def _note_unstable(look: Look, rows: list[dict[str, Any]]) -> None:
    moving = {row.get("tid") for row in rows
              if not row.get("stable") and row.get("alive") is not False}    # null: not known
    if moving:
        look.warnings.append(f"{len(moving)} thread(s) ran on while they were read, or may "
                             "have (stable=false): their rows may mix two moments. Call "
                             "again, or inspect a dump")
