"""``threads`` and ``stack``."""
from __future__ import annotations

from typing import Any

from ..mem.heap_open import Refused
from ._common import Look, Page

MAX_FRAMES = 1000          # per thread; the helper itself stops at 1024


async def threads(look: Look, page: Page, *, runtime: int) -> str:
    found = await look.ask("threads", {}, runtime=runtime, threads=True)
    _note_unstable(look, found.rows)
    return look.answer(found.rows, page, session=found.session, runtime=found.runtime)


async def stack(look: Look, page: Page, *, runtime: int, tid: int, max_frames: int) -> str:
    """The frames of one thread or of all, innermost first."""
    if not 1 <= max_frames <= MAX_FRAMES:
        raise Refused(look.action, "bad_arg", f"max_frames is from 1 to {MAX_FRAMES}")
    if not 0 <= tid < 1 << 32:       # the helper would cut it to 32 bits: another thread
        raise Refused(look.action, "bad_arg", "tid is a Windows thread id",
                      "clr_manage(action='threads') lists those of the .NET threads")
    # one more than asked for, to know whether a stack goes on
    found = await look.ask("stack", {"tids": [tid] if tid else [], "max_frames": max_frames + 1},
                           runtime=runtime, threads=True)
    rows = [row for row in found.rows if row.get("frame", 0) < max_frames]
    cut = sorted({row.get("tid") or 0 for row in found.rows
                  if row.get("frame", 0) >= max_frames})
    if cut:
        look.limits["max_frames"] = (f"the stacks of threads {', '.join(map(str, cut[:8]))}"
                                     f"{' and others' if len(cut) > 8 else ''} go on: raise "
                                     f"max_frames ({max_frames})")
    if tid and not rows and not look.limits:
        look.warnings.append(f"thread {tid} has no .NET frames: it runs native code only, or "
                             "is not a .NET thread. clr_manage(action='threads') lists those; "
                             "thread_manage(action='stack') shows native frames")
    _note_unstable(look, rows)
    return look.answer(rows, page, session=found.session, runtime=found.runtime)


def _note_unstable(look: Look, rows: list[dict[str, Any]]) -> None:
    moving = {row.get("tid") for row in rows
              if not row.get("stable") and row.get("alive") is not False}    # null: not known
    if moving:
        look.warnings.append(f"{len(moving)} thread(s) ran on while they were read, or may "
                             "have (stable=false): their rows may mix two moments. Call "
                             "again, or inspect a dump")
