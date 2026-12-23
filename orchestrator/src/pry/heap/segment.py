"""The x64 segment heap: page segments (backend ranges, VS and LFH
subsegments) and large blocks."""
from __future__ import annotations

from functools import partial

from .common import (
    Answer,
    Asked,
    Bad,
    Heap,
    Range,
    Target,
    checked,
    list_nodes,
    u16,
    u32,
    u64,
)
from .reader import PAGE

# GlobalFlags of a heap made with HEAP_CREATE_ENABLE_EXECUTE
_EXECUTABLE = 0x40000000
_ALLOCATED, _FIRST, _VS, _SUBSEGMENT = 0x01, 0x02, 0x04, 0x08   # RangeFlags
_MAX_REGION = 1 << 26          # the heap's own reservation is 1 MB or so
_MAX_LARGE = 1 << 16


async def scan(t: Target, heap: Heap, header: bytes) -> None:
    """The heap's ranges: its own region, page segments and large blocks."""
    SH = t.fields("_SEGMENT_HEAP")
    C = t.fields("_HEAP_SEG_CONTEXT")
    heap.executable = bool(u32(header, SH["GlobalFlags"]) & _EXECUTABLE)
    committed = u64(header, SH["UncommittedBase"])
    end = u64(header, SH["ReservedRegionEnd"])
    if heap.address < committed <= end <= heap.address + _MAX_REGION:
        heap.ranges.append(Range(heap.address, end,
                                 partial(_own, base=heap.address, committed=committed),
                                 "heap"))
        heap.committed += committed - heap.address
    for i in range(2):
        at = SH["SegContexts"] + i * t.size("_HEAP_SEG_CONTEXT")
        shift, first = header[at + C["UnitShift"]], header[at + C["FirstDescriptorIndex"]]
        async for segment in list_nodes(t, heap.address + at + C["SegmentListHead"]):
            signature = await t.u64(segment + t.fields("_HEAP_PAGE_SEGMENT")["Signature"])
            if signature != segment ^ (heap.address + at) ^ t.heap_key:
                raise Bad("page segment signature")
            heap.ranges.append(Range(
                segment, segment + (256 << shift),
                partial(_pages, segment=segment, shift=shift, first=first),
                "segment"))
            heap.committed += await _committed(t, segment)
    await _scan_large(t, heap, header)


async def _committed(t: Target, segment: int) -> int:
    """Bytes committed in a page segment: each unit's descriptor has a count,
    but none counts the header they are in."""
    step = t.size("_HEAP_PAGE_RANGE_DESCRIPTOR")
    at = t.fields("_HEAP_PAGE_RANGE_DESCRIPTOR")["CommittedPageCount"]
    counts = (await t.mem.get(segment, 256 * step))[at::step]
    return sum(counts) * PAGE + t.size("_HEAP_PAGE_SEGMENT")


async def _scan_large(t: Target, heap: Heap, header: bytes) -> None:
    """Large blocks hang off a red-black tree in the heap."""
    SH = t.fields("_SEGMENT_HEAP")
    T = t.fields("_RTL_RB_TREE")
    N = t.fields("_RTL_BALANCED_NODE")
    L = t.fields("_HEAP_LARGE_ALLOC_DATA")
    tree = SH["LargeAllocMetadata"]
    root = u64(header, tree + T["Root"])
    encoded = u64(header, tree + T["Min"]) & 1     # links are XORed with their holder
    if encoded and root:
        root ^= heap.address + tree
    stack = [root] if root else []
    seen: set[int] = set()
    while stack:
        node = stack.pop()
        if node in seen or len(seen) >= _MAX_LARGE:
            raise Bad("broken large block tree")
        seen.add(node)
        raw = await t.struct(node, "_HEAP_LARGE_ALLOC_DATA")
        for child in (u64(raw, N["Left"]), u64(raw, N["Right"])):
            if child:
                stack.append(child ^ node if encoded else child)
        address = u64(raw, L["VirtualAddress"]) & ~0xFFFF
        size = (u64(raw, L["AllocatedPages"]) >> 12) * PAGE
        if not address or not size:
            raise Bad("large block")
        heap.ranges.append(Range(address, address + size,
                                 partial(_large, node=node, address=address),
                                 "large"))
        heap.committed += size


async def _large(t: Target, vas: Asked, answers: dict[int, Answer], *,
                 node: int, address: int) -> None:
    L = t.fields("_HEAP_LARGE_ALLOC_DATA")

    def decode(raw: bytes) -> tuple[int, int]:
        return u64(raw, L["VirtualAddress"]), u64(raw, L["AllocatedPages"]) >> 12

    check, (word, pages) = checked(
        node, await t.struct(node, "_HEAP_LARGE_ALLOC_DATA"), decode)
    size, unused = pages * PAGE, word & 0xFFFF
    if word & ~0xFFFF != address or unused > size:
        raise Bad("large block")
    busy = Answer("busy", "large", address, size, address, size - unused, (check,))
    answers.update(dict.fromkeys(vas, busy))


async def _own(t: Target, vas: Asked, answers: dict[int, Answer], *,
               base: int, committed: int) -> None:
    """The heap structure and the metadata it allocates behind it."""
    answers.update(dict.fromkeys(vas, Answer("in_heap")))
    answers.update(dict.fromkeys(
        vas.within(base, committed),
        Answer("heap_internal", block=base, block_size=committed - base)))


async def _pages(t: Target, vas: Asked, answers: dict[int, Answer], *,
                 segment: int, shift: int, first: int) -> None:
    """One page segment: a descriptor per unit says what the unit is part of."""
    R = t.fields("_HEAP_PAGE_RANGE_DESCRIPTOR")
    step = t.size("_HEAP_PAGE_RANGE_DESCRIPTOR")
    descriptors = await t.mem.get(segment, 256 * step)

    def decode(raw: bytes) -> tuple[int, int, int]:
        flags = raw[R["RangeFlags"]]
        # a free range has its tree node where the unused count would be
        return flags, raw[R["UnitSize"]], u32(raw, R["UnusedBytes"]) if flags & _ALLOCATED else 0

    answers.update(dict.fromkeys(
        vas.within(segment, segment + (first << shift)),
        Answer("heap_internal", block=segment, block_size=first << shift)))
    unit, changed = first, None
    while unit < 256:
        raw = descriptors[unit * step:(unit + 1) * step]
        flags, units, unused = decode(raw)
        if not flags & _FIRST or not units:
            unit += 1
            continue
        low, size = segment + (unit << shift), units << shift
        unit += units
        here = vas.within(low, low + size)
        if not here:
            continue
        check, _ = checked(segment + (unit - units) * step, raw, decode)
        found: dict[int, Answer] = {}
        try:
            if not flags & _ALLOCATED:
                found = dict.fromkeys(here, Answer("free", "backend", low, size))
            elif not flags & _SUBSEGMENT:
                if unused > size:
                    raise Bad("unused bytes")
                found = dict.fromkeys(
                    here, Answer("busy", "backend", low, size, low, size - unused))
            else:
                await (_vs if flags & _VS else _lfh)(t, low, size, here, found)
        except Bad as exc:          # the other units can still be read
            changed = exc
        finally:
            for answer in found.values():
                if check not in answer.checks:      # one may serve several addresses
                    answer.checks += (check,)
            answers.update(found)
    if changed:
        raise changed
    for va in vas:
        answers.setdefault(va, Answer("in_heap"))


async def _vs(t: Target, low: int, size: int, vas: Asked,
              answers: dict[int, Answer]) -> None:
    """A variable-size subsegment: chunks with a 16-byte header, walked in order."""
    V = t.fields("_HEAP_VS_SUBSEGMENT")
    head = await t.struct(low, "_HEAP_VS_SUBSEGMENT")
    units = u16(head, V["Size"])
    if u16(head, V["Signature"]) & 0x7FFF != (units ^ 0x2BED) & 0x7FFF:
        raise Bad("VS subsegment signature")
    pos = low + (t.size("_HEAP_VS_SUBSEGMENT") + 15 & ~15)
    end = pos + units * 16
    if end > low + size:
        raise Bad("VS subsegment size")
    answers.update(dict.fromkeys(vas.within(low, pos), Answer(
        "heap_internal", block=low, block_size=pos - low)))
    if vas.top >= pos:
        await t.mem.load((pos, max(min(vas.top + 16, end) - pos, 16)))
    while pos <= vas.top and pos < end:

        def decode(raw: bytes, at: int = pos) -> tuple[int, int, int]:
            sizes = u64(raw, 0) ^ at ^ t.heap_key
            return sizes >> 16 & 0xFFFF, sizes >> 48 & 0xFF, u32(raw, 8) & 0x100

        raw = await t.mem.get(pos, 16)
        length, allocated, slack = decode(raw)
        if not length:
            raise Bad("VS chunk of size 0")
        after = pos + length * 16
        inside = vas.within(pos, after)
        if inside:
            check, _ = checked(pos, raw, decode)
            if allocated:
                unused = 0
                if slack:       # the count sits in the chunk's last two bytes
                    word = u16(await t.mem.get(after - 2, 2), 0)
                    unused = 1 if word & 0x8000 else word & 0x3FFF
                answer = Answer("busy", "vs", pos, after - pos, pos + 16,
                                after - pos - 16 - unused, (check,))
                if answer.user_size < 0:
                    raise Bad("unused bytes")
            else:
                answer = Answer("free", "vs", pos, after - pos, checks=(check,))
            answers.update(dict.fromkeys(inside, answer))
        pos = after
    for va in vas:
        answers.setdefault(va, Answer("in_heap"))


async def _lfh(t: Target, low: int, size: int, vas: Asked,
               answers: dict[int, Answer]) -> None:
    """An LFH subsegment: equal blocks without headers, their state in a bitmap."""
    S = t.fields("_HEAP_LFH_SUBSEGMENT")
    head = await t.struct(low, "_HEAP_LFH_SUBSEGMENT")
    count = u16(head, S["BlockCount"])
    offsets = (u32(head, S["BlockOffsets"]) ^ t.hp_lfh_key ^ (low >> 12)) & 0xFFFFFFFF
    stride, first = offsets & 0xFFFF, offsets >> 16
    if not stride or not first or first + count * stride > size:
        raise Bad("LFH offsets do not decode")
    start = low + first
    tail = start + count * stride
    answers.update(dict.fromkeys(vas.within(low, start), Answer(
        "heap_internal", block=low, block_size=first)))
    answers.update(dict.fromkeys(vas.within(tail, low + size), Answer(
        "heap_internal", block=tail, block_size=low + size - tail)))
    delayed = await _delay_freed(t, head, start, stride, count)
    for index, inside in vas.slots(start, stride, count).items():

        def state(raw: bytes, index: int = index) -> tuple[int, int]:
            word = u64(raw, 0) >> (index % 32)         # 32 blocks to a word:
            return word & 1, word >> 32 & 1             # busy half, slack half

        where = low + S["BlockBitmap"] + index // 32 * 8
        check, (busy, slack) = checked(where, await t.mem.get(where, 8), state)
        block = start + index * stride
        if not busy or index in delayed:
            answers.update(dict.fromkeys(inside, Answer(
                "free", "lfh", block, stride, checks=(check,))))
            continue
        unused = 0
        if slack:       # the count sits in the block's last two bytes
            word = u16(await t.mem.get(block + stride - 2, 2), 0)
            unused = 1 if word & 0x8000 else word & 0x3FFF
        if unused > stride:
            raise Bad("unused bytes")
        answers.update(dict.fromkeys(inside, Answer(
            "busy", "lfh", block, stride, block, stride - unused, (check,))))


async def _delay_freed(t: Target, head: bytes, start: int, stride: int, count: int
                       ) -> set[int]:
    """Indexes of blocks another thread freed: still busy in the bitmap, chained
    through their first two bytes. The indexes in the chain start at 1."""
    at = t.fields("_HEAP_LFH_SUBSEGMENT")["State"]
    ST = t.fields("_HEAP_LFH_SUBSEGMENT_STATE")
    index = u16(head, at + ST["DelayFreeList"])
    depth = u16(head, at + ST["DelayFreeCount"])
    found: set[int] = set()
    while 0 < index <= count and len(found) < depth and index - 1 not in found:
        found.add(index - 1)
        index = u16(await t.mem.get(start + (index - 1) * stride, 2), 0)
    return found
