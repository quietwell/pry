"""The heaps of a process, the memory they own and the blocks in it."""
from __future__ import annotations

import asyncio
from dataclasses import replace

from . import nt, segment
from .common import Answer, Bad, Everything, Heap, Range, Target, list_nodes, u16, u32, u64
from .offsets import HeapError
from .reader import OutOfBudget, OutOfTime, Unreadable

_TRIES = 4
_FIRST_LISTING_BUILD = 26100    # from here the PEB array holds the default heap only
_MAX_HEAPS = 0x1000
_FAILURES = (Bad, Unreadable, OutOfBudget, OutOfTime)
_RANGES_AT_ONCE = 4             # each keeps the pages it read until it is done


def _reason(exc: Exception) -> str:
    return {Unreadable: "read_failed", OutOfBudget: "read_budget",
            OutOfTime: "timeout"}.get(type(exc), "heap_changing")


async def retrying(t: Target, work):
    """``work(view)`` on a fresh view of the target until it reads through;
    returns ``(result, "")`` or ``(None, reason)``."""
    reason = ""
    for attempt in range(_TRIES):
        try:
            return await work(t if not attempt else replace(t, mem=t.mem.fresh())), ""
        except _FAILURES as exc:
            reason = _reason(exc)
            if isinstance(exc, (OutOfBudget, OutOfTime)):
                break
    return None, reason


async def _heap_list(t: Target) -> list[int]:
    head = t.layouts.symbols.get("RtlpProcessHeaps")
    if head:
        return [await t.u64(node + 0x10) async for node in list_nodes(t, head)]
    # x64 offsets: TEB.ProcessEnvironmentBlock, then PEB.OSBuildNumber,
    # NumberOfHeaps and ProcessHeaps
    peb = await t.u64(t.teb + 0x60)
    build = u16(await t.mem.get(peb + 0x120, 2), 0)
    if build >= _FIRST_LISTING_BUILD:
        raise HeapError("unsupported_build",
                        f"Windows build {build} without ntdll!RtlpProcessHeaps: "
                        "its heaps cannot be listed",
                        "use action='regions' for the region an address lies in")
    count = u32(await t.mem.get(peb + 0xE8, 4), 0)
    if count > _MAX_HEAPS:
        raise Bad("heap count")
    array = await t.mem.get(await t.u64(peb + 0xF0), 8 * count)
    return [u64(array, 8 * i) for i in range(count)]


async def _scan(t: Target, address: int) -> Heap:
    """The ranges of one heap."""
    kinds = {nt: ("nt", "_HEAP"), segment: ("segment", "_SEGMENT_HEAP")}
    heap = Heap(address)

    async def scan(view: Target) -> None:
        heap.ranges.clear()
        heap.committed = 0
        # both heaps keep their signature at the same place
        at = view.fields("_SEGMENT_HEAP")["Signature"]
        signature = u32(await view.mem.get(address + at, 4), 0)
        walker = {0xFFEEFFEE: nt, 0xDDEEDDEE: segment}.get(signature)
        if walker is None:
            heap.problem = "unknown_heap_type"
            return
        heap.type, layout = kinds[walker]
        await walker.scan(view, heap, await view.struct(address, layout))

    _, reason = await retrying(t, scan)
    heap.problem = reason or heap.problem
    return heap


async def find_heaps(t: Target) -> tuple[list[int], str]:
    """Where the heaps are, and why there may be more. Also takes the keys the
    heaps encode their metadata with."""

    async def find(view: Target) -> list[int]:
        globals_ = view.layouts.symbols["RtlpHpHeapGlobals"]
        t.lfh_key = await view.u64(view.layouts.symbols["RtlpLFHKey"])
        keys = await view.mem.get(globals_, 16)
        t.heap_key, t.hp_lfh_key = u64(keys, 0), u64(keys, 8)
        return await _heap_list(view)

    addresses, unlisted = await retrying(t, find)
    return addresses or [], unlisted


async def scan_heaps(t: Target, addresses: list[int]) -> list[Heap]:
    """The heaps with the ranges they own."""
    return list(await asyncio.gather(*(_scan(t, address) for address in addresses)))


async def default_heap(t: Target) -> int:
    """PEB.ProcessHeap; 0 when it cannot be read."""
    if not t.teb:
        return 0

    async def read(view: Target) -> int:
        return await view.u64(await view.u64(t.teb + 0x60) + 0x30)

    return (await retrying(t, read))[0] or 0


async def _blocks(t: Target, rng: Range) -> tuple[list[Answer], str]:
    best: dict[int, Answer] = {}

    async def walk(view: Target) -> None:
        nonlocal best
        found: dict[int, Answer] = {}
        try:
            await rng.parse(view, Everything(rng.lo, rng.hi), found)
        except _FAILURES:
            if len(found) > len(best):
                best = found
            raise
        best = found

    _, reason = await retrying(replace(t, mem=t.mem.fresh()), walk)
    blocks = [a for a in best.values() if a.verdict in ("busy", "free")]
    return sorted(blocks, key=lambda a: a.block or 0), reason


async def list_blocks(t: Target, heap: Heap) -> tuple[list[Answer], list[str]]:
    """The busy and the free blocks of a heap, each as it was when it was read,
    and why any may be missing."""
    turn = asyncio.Semaphore(_RANGES_AT_ONCE)

    async def one(rng: Range) -> tuple[list[Answer], str]:
        async with turn:
            return await _blocks(t, rng)

    done = await asyncio.gather(*(one(rng) for rng in sorted(heap.ranges, key=lambda r: r.lo)))
    return ([block for blocks, _ in done for block in blocks],
            sorted({why for _, why in done if why}))
