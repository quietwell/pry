"""Which heap block holds each address.

The target is never stopped, so what cannot be read consistently after a few
tries is reported ``unknown``, and ``not_in_heap`` is said only when the
ranges of every heap were read."""
from __future__ import annotations

import asyncio
from bisect import bisect_right

from .common import Answer, Asked, Bad, Heap, Range, Target
from .inventory import find_heaps, retrying, scan_heaps
from .reader import Unreadable


async def _confirmed(t: Target, answers: dict[int, Answer]) -> dict[int, Answer]:
    """The answers whose bytes say the same on a second read."""
    now = t.mem.fresh(checking=True)
    await now.load(*((c.address, c.size) for a in answers.values() for c in a.checks))
    kept = {}
    for va, answer in answers.items():
        try:
            for check in answer.checks:
                if check.decode(await now.get(check.address, check.size)) != check.seen:
                    break
            else:
                kept[va] = answer
        except (Bad, Unreadable):
            pass
    return kept


async def _look(t: Target, rng: Range, vas: list[int]) -> tuple[dict[int, Answer], str]:
    """Answers for the addresses of one range, and why any is missing."""
    kept: dict[int, Answer] = {}

    async def look(view: Target) -> None:
        answers: dict[int, Answer] = {}
        try:
            await rng.parse(view, Asked([va for va in vas if va not in kept]), answers)
        finally:                # also what a walk that broke off had reached
            confirmed = await _confirmed(view, answers)
            kept.update(confirmed)
        if len(confirmed) < len(answers):
            raise Bad("changed while read")

    _, reason = await retrying(t, look)
    return kept, reason


def _row(va: int, heap: Heap, rng: Range, answer: Answer | None, reason: str) -> dict:
    row: dict = {"va": va, "verdict": answer.verdict if answer else "unknown",
                 "heap": heap.address, "heap_type": heap.type,
                 "executable": heap.executable}
    if rng.segment_base is not None:
        row["segment_base"] = rng.segment_base
    if answer is None:
        row["reason"] = reason
        return row
    if answer.block is not None:
        row.update(block=answer.block, block_size=answer.block_size)
    if answer.user_base is not None:
        row.update(user_base=answer.user_base, user_size=answer.user_size)
        if 0 <= va - answer.user_base < max(answer.user_size, 1):
            row["offset"] = va - answer.user_base
    if answer.via:
        row["via"] = answer.via
    return row


async def attribute(t: Target, vas: list[int]) -> list[dict]:
    """One row per address, in input order."""
    addresses, unlisted = await find_heaps(t)
    heaps = await scan_heaps(t, addresses)
    # why some heap memory may be missing from the ranges below
    missing = unlisted or next((h.problem for h in heaps if h.problem), "")
    ranges = sorted(((rng, heap) for heap in heaps for rng in heap.ranges),
                    key=lambda pair: pair[0].lo)
    lows = [rng.lo for rng, _ in ranges]
    asked: dict[int, list[int]] = {}       # range index -> addresses in it
    for va in set(vas):
        at = bisect_right(lows, va) - 1
        if at >= 0 and va < ranges[at][0].hi:
            asked.setdefault(at, []).append(va)
    looked = await asyncio.gather(*(_look(t, ranges[at][0], sorted(inside))
                                    for at, inside in asked.items()))
    rows: dict[int, dict] = {}
    for (at, inside), (answers, reason) in zip(asked.items(), looked):
        rng, heap = ranges[at]
        for va in inside:
            rows[va] = _row(va, heap, rng, answers.get(va), reason)
    for va in vas:
        if va not in rows:
            rows[va] = ({"va": va, "verdict": "unknown", "reason": missing} if missing
                        else {"va": va, "verdict": "not_in_heap"})
    return [rows[va] for va in vas]
