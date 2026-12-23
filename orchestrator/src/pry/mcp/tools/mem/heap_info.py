"""``memory_manage(action='heap_info')``: the Windows heaps of a process, their
segments, and the blocks in them, listed or counted by size."""
from __future__ import annotations

import asyncio
from collections import Counter
from typing import Any

from ....heap.common import Answer, Heap
from ....heap.inventory import default_heap, find_heaps, list_blocks, scan_heaps
from ....heap.offsets import HeapError
from ....heap.reader import OutOfBudget, OutOfTime
from ..._coverage import coverage as _coverage
from .._runtime.envelope import _list_envelope
from .._runtime.response import _j
from .heap_open import Refused, hint, open_target

LEVELS = ("heaps", "segments", "sizes", "blocks")

_VERB = "heap_info"


def _heap_row(heap: Heap, default: int) -> dict:
    row: dict = {"heap": hex(heap.address), "heap_type": heap.type or "unknown"}
    if default:
        row["default"] = heap.address == default
    row["executable"] = heap.executable
    if heap.problem:
        row["problem"] = heap.problem
    kinds = Counter(rng.kind for rng in heap.ranges)
    row.update(segments=kinds["segment"], large_blocks=kinds["virtual"] + kinds["large"],
               committed=heap.committed,
               reserved=sum(rng.hi - rng.lo for rng in heap.ranges))
    return row


def _segment_rows(heap: Heap) -> list[dict]:
    return [{"heap": hex(heap.address), "heap_type": heap.type, "kind": rng.kind,
             "base": hex(rng.lo), "size": rng.hi - rng.lo}
            for rng in sorted(heap.ranges, key=lambda rng: rng.lo)]


def _length(block: Answer) -> int:
    """What the program asked for; of a free block, all of it."""
    return block.user_size if block.verdict == "busy" else block.block_size


def _size_rows(heap: Heap, blocks: list[Answer]) -> list[dict]:
    counts = Counter((block.verdict, _length(block)) for block in blocks)
    return [{"heap": hex(heap.address), "state": state, "size": size, "count": count,
             "bytes": size * count} for (state, size), count in counts.items()]


def _block_rows(heap: Heap, blocks: list[Answer]) -> list[dict]:
    rows, address = [], hex(heap.address)
    for block in blocks:
        row = {"heap": address, "state": block.verdict, "via": block.via,
               "block": hex(block.block or 0), "block_size": block.block_size}
        if block.user_base is not None:
            row.update(user_base=hex(block.user_base), user_size=block.user_size)
        rows.append(row)
    return rows


async def handle_heap_info(
    ctx, c, *, pid: int, base: int = 0, level: str = "", timeout_s: float = 0.0,
    name: str = "", filter: Any = "", summary: bool = False,
    fields: list[str] | None = None, limit: int = 0, offset: int = 0,
    max_results: int = 0,
) -> str:
    """One row per heap, segment, block size or block of the process, or of the
    heap at ``base``."""
    level = level or LEVELS[0]
    reasons: set[str] = set()
    heaps: list[Heap] = []
    blocks: list[list[Answer]] = []         # of each heap
    default = 0
    try:
        if level not in LEVELS:
            raise Refused(_VERB, "bad_arg", f"no level {level!r}",
                          "options={'level': 'heaps' | 'segments' | 'sizes' | 'blocks'}")
        try:
            target = await open_target(ctx, c, verb=_VERB, pid=pid, timeout_s=timeout_s,
                                       name=name, want_peb=level == "heaps")
            addresses, unlisted = await find_heaps(target)
            if base and not unlisted:
                if base not in addresses:
                    raise Refused(
                        _VERB, "heap_not_found", f"pid {pid} has no heap at {base:#x}",
                        "its heaps: " + ", ".join(f"{a:#x}" for a in addresses[:32])
                        + ". For an address inside a heap use action='heap_attrib'")
                addresses = [base]
            heaps = await scan_heaps(target, addresses)
            reasons |= {why for why in (unlisted, *(h.problem for h in heaps)) if why}
            if level == "heaps":
                default = await default_heap(target)
            for heap in heaps if level in ("sizes", "blocks") else ():
                found, missing = await list_blocks(target, heap)
                blocks.append(found)
                reasons.update(missing)
        except HeapError as exc:
            raise Refused(_VERB, exc.kind, str(exc), exc.hint) from None
        except (OutOfBudget, OutOfTime) as exc:      # before any heap was reached
            reasons.add("timeout" if isinstance(exc, OutOfTime) else "read_budget")
    except Refused as refusal:
        return refusal.body

    def answer() -> str:
        rows: list[dict] = []
        totals: Counter[str] = Counter()
        if level == "heaps":
            rows = [_heap_row(heap, default) for heap in heaps]
        elif level == "segments":
            rows = [row for heap in heaps for row in _segment_rows(heap)]
        for heap, found in zip(heaps, blocks):
            for block in found:
                totals[block.verdict] += 1
                totals[f"{block.verdict}_bytes"] += _length(block)
            rows += (_size_rows if level == "sizes" else _block_rows)(heap, found)
        if level == "sizes":
            rows.sort(key=lambda row: -row["bytes"])
        extras: dict[str, Any] = {"level": level}
        if totals:
            extras["totals"] = dict(sorted(totals.items()))
        if reasons:
            extras["hint"] = hint(sorted(reasons), "ask about one heap (base=)")
        env = _list_envelope(
            rows, tool="memory_manage", action=_VERB, limit=limit or max_results,
            offset=offset, fields=fields or (), filter=filter, summary=summary,
            global_cap=ctx.cfg.mcp_max_items(), extras=extras)
        status = "complete" if not reasons else "partial" if rows else "unknown"
        env["coverage"] = _coverage("heap-info", status, *sorted(reasons))
        return _j(env)

    return await asyncio.to_thread(answer)      # there can be a million blocks
