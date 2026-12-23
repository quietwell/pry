"""The x64 NT heap: segments and VirtualAlloc'd blocks, then backend and
low-fragmentation-heap (LFH) blocks inside a segment.

A block is [header, header + size). Its data starts 16 bytes in and may run
into the first 8 bytes of the next header, so it *owns*
[header + 8, header + size + 8)."""
from __future__ import annotations

from functools import partial

from .common import (
    Answer,
    Asked,
    Bad,
    Check,
    Heap,
    Range,
    Target,
    checked,
    list_nodes,
    u16,
    u32,
    u64,
)
from .reader import PAGE, Unreadable

_SEGMENT_SIGNATURE = 0xFFEEFFEE
_LFH_SIGNATURE = 0xF0E0D0C0
_ENCODE = 0x100000           # EncodeFlagMask: headers are XORed with Encoding
_EXECUTABLE = 0x40000        # HEAP_CREATE_ENABLE_EXECUTE
_BUSY, _VIRTUAL, _LAST = 0x01, 0x08, 0x10
_GRANULARITY = 0x10000       # VirtualAlloc reservations start on these
_HEADER = 8                  # a block's own part of its header: always unused bytes
_AHEAD = 0x10000             # after a small block, read this far ahead of the walk
_REREADS = 16                # of a stretch whose blocks changed, per walk of a segment
_SMALL = 0x4000             # past a bigger one only the next header is wanted: a large
                             # block is mostly skipped, and can hold guard pages


def _decode(header: bytes, encoding: int) -> tuple[int, int, int]:
    """(size, flags, unused bytes) of a 16-byte block header."""
    value = u64(header, 8) ^ encoding
    units, flags = value & 0xFFFF, value >> 16 & 0xFF
    if value >> 24 & 0xFF != (units & 0xFF) ^ (units >> 8) ^ flags:
        raise Bad("header checksum")
    return units * 16, flags, value >> 56


async def scan(t: Target, heap: Heap, header: bytes) -> None:
    """The heap's ranges: its segments and its VirtualAlloc'd blocks."""
    H = t.fields("_HEAP")
    S = t.fields("_HEAP_SEGMENT")
    V = t.fields("_HEAP_VIRTUAL_ALLOC_ENTRY")
    encoding = (u64(header, H["Encoding"] + 8)
                if u32(header, H["EncodeFlagMask"]) & _ENCODE else 0)
    front = u64(header, H["FrontEndHeap"])
    heap.executable = bool(u32(header, H["Flags"]) & _EXECUTABLE)
    async for node in list_nodes(t, heap.address + H["SegmentList"]):
        segment = node - S["SegmentListEntry"]
        head = await t.struct(segment, "_HEAP_SEGMENT")
        if u32(head, S["SegmentSignature"]) != _SEGMENT_SIGNATURE \
                or u64(head, S["Heap"]) != heap.address:
            raise Bad("not a segment of this heap")
        base, pages = u64(head, S["BaseAddress"]), u32(head, S["NumberOfPages"])
        heap.ranges.append(Range(
            base, base + pages * PAGE,
            partial(_segment, encoding=encoding, front=front, segment=segment),
            "segment"))
        heap.committed += (pages - u32(head, S["NumberOfUnCommittedPages"])) * PAGE
    async for block in list_nodes(t, heap.address + H["VirtualAllocdBlocks"]):
        head = await t.struct(block, "_HEAP_VIRTUAL_ALLOC_ENTRY")
        # ReserveSize counts from where the reservation starts; the entry
        # sits a random number of pages above that
        base = block & ~(_GRANULARITY - 1)
        heap.ranges.append(Range(base, base + u64(head, V["ReserveSize"]),
                                 partial(_virtual, encoding=encoding, block=block),
                                 "virtual"))
        heap.committed += u64(head, V["CommitSize"])
    # pages inside free blocks that were given back, which no segment counts
    heap.committed -= u64(header, H["Counters"]
                          + t.fields("_HEAP_COUNTERS")["InBlockDeccomitSize"])


async def _virtual(t: Target, vas: Asked, answers: dict[int, Answer], *,
                   encoding: int, block: int) -> None:
    V = t.fields("_HEAP_VIRTUAL_ALLOC_ENTRY")

    def decode(raw: bytes) -> tuple[int, int]:
        # the Size field of this header holds the unused bytes
        return (u64(raw, V["CommitSize"]),
                (u64(raw, V["BusyBlock"] + 8) ^ encoding) & 0xFFFF)

    check, (commit, unused) = checked(
        block, await t.struct(block, "_HEAP_VIRTUAL_ALLOC_ENTRY"), decode)
    user = block + V["BusyBlock"] + 16
    if unused > commit:
        raise Bad("virtual block")
    busy = Answer("busy", "virtual", block, commit, user, commit - unused, (check,))
    answers.update(dict.fromkeys(vas, Answer("in_heap")))
    answers.update(dict.fromkeys(vas.within(block, block + commit), busy))


async def _segment(t: Target, vas: Asked, answers: dict[int, Answer], *,
                   encoding: int, front: int, segment: int) -> None:
    """Walk the segment's blocks up to the highest address asked about."""
    S = t.fields("_HEAP_SEGMENT")
    U = t.fields("_HEAP_UCR_DESCRIPTOR")
    head = await t.struct(segment, "_HEAP_SEGMENT")
    base = u64(head, S["BaseAddress"])
    first, last = u64(head, S["FirstEntry"]), u64(head, S["LastValidEntry"])
    gaps: dict[int, int] = {}          # uncommitted ranges: start -> size
    async for node in list_nodes(t, segment + S["UCRSegmentList"]):
        raw = await t.struct(node - U["SegmentEntry"], "_HEAP_UCR_DESCRIPTOR")
        gaps[u64(raw, U["Address"])] = u64(raw, U["Size"])

    for start, size in gaps.items():
        answers.update(dict.fromkeys(vas.within(start, start + size), Answer("in_heap")))
    vas = vas.without(gaps)
    answers.update(dict.fromkeys(
        vas.within(base, first + 8),
        Answer("heap_internal", block=base, block_size=first - base)))

    pos, loaded, size = first, first, 0
    reached = first + 8        # what lies below is answered
    before = stretch = pos, reached      # where the last two stretches read began
    tries = _REREADS
    while reached <= vas.top and pos < last:
        if pos + 16 > loaded:
            before, stretch = stretch, (pos, reached)
            ahead = _AHEAD if size < _SMALL else 16
            loaded = min([pos + ahead, last, vas.top + 16,
                          *(start for start in gaps if start > pos)])
            await t.mem.load((pos, max(loaded - pos, 16)))
        try:
            header = await t.mem.get(pos, 16)
            size, flags, unused = _decode(header, encoding)
            if not size:
                raise Bad("block of size 0")
            if reached < pos + 8:
                answers.update(dict.fromkeys(vas.within(reached, pos + 8), Answer(
                    "heap_internal", block=pos, block_size=16)))
            end = pos + size
            inside = vas.within(pos + 8, end + 8)
            if inside:
                await _entry(t, inside, answers, pos, header, encoding, front)
        except Bad:
            # most likely the blocks changed after the stretch before this one
            # was read: walk both again, not the whole segment
            if not tries:
                raise
            tries -= 1
            t.mem.forget(before[0], max(loaded, pos + 16) - before[0])
            pos, reached = stretch = before
            loaded, size = pos, 0
            for va in [va for va, answer in answers.items()
                       if va >= reached and answer.verdict != "in_heap"]:
                del answers[va]
            continue
        pos, reached = end, end + 8
        if flags & _LAST or pos in gaps:
            if pos not in gaps:
                break
            pos = reached = pos + gaps[pos]
    for va in vas:
        answers.setdefault(va, Answer("in_heap"))


async def _entry(t: Target, vas: Asked, answers: dict[int, Answer], pos: int,
                 header: bytes, encoding: int, front: int) -> None:
    """The segment's block at ``pos``, which owns ``vas``."""
    check, (size, flags, unused) = checked(pos, header,
                                           partial(_decode, encoding=encoding))
    if flags & _BUSY:
        found = await _user_blocks(t, pos + 16, size - 16)
        if found:       # the block is an LFH subsegment
            await _lfh(t, vas, answers, front, pos + 16, pos + size, *found, (check,))
            return
    if not flags & _BUSY:
        answer = Answer("free", "backend", pos, size, checks=(check,))
    elif flags & _VIRTUAL or unused < _HEADER:
        # the heap manager's own allocation, or its mark at the end of committed memory
        answer = Answer("heap_internal", block=pos, block_size=size, checks=(check,))
    else:
        if unused == 0x3F:        # too many to fit: the count follows the block
            count = u16(await t.mem.get(pos + size, 2), 0) & 0x3FFF
            if 0x3F <= count < size:
                unused = count
        if unused > size:
            raise Bad("unused bytes")
        answer = Answer("busy", "backend", pos, size, pos + 16, size - unused, (check,))
    answers.update(dict.fromkeys(vas, answer))


async def _user_blocks(t: Target, payload: int, room: int) -> tuple[bytes, bytes] | None:
    """(header, subsegment) when a block's data is an LFH subsegment's blocks."""
    D = t.fields("_HEAP_USERDATA_HEADER")
    if room < t.size("_HEAP_USERDATA_HEADER"):
        return None
    header = await t.struct(payload, "_HEAP_USERDATA_HEADER")
    if u32(header, D["Signature"]) != _LFH_SIGNATURE:
        return None
    try:
        subsegment = await t.struct(u64(header, D["SubSegment"]), "_HEAP_SUBSEGMENT")
    except Unreadable:
        return None
    # the way back keeps user data that only looks like this from counting
    if u64(subsegment, t.fields("_HEAP_SUBSEGMENT")["UserBlocks"]) != payload:
        return None
    return header, subsegment


async def _lfh(t: Target, vas: Asked, answers: dict[int, Answer], front: int,
               payload: int, end: int, header: bytes, subsegment: bytes,
               checks: tuple[Check, ...]) -> None:
    """The LFH blocks at ``payload``; ``checks`` vouch for that being there."""
    D = t.fields("_HEAP_USERDATA_HEADER")
    S = t.fields("_HEAP_SUBSEGMENT")
    stride = u16(subsegment, S["BlockSize"]) * 16
    count = u16(subsegment, S["BlockCount"])
    offsets = (u32(header, D["EncodedOffsets"]) ^ t.lfh_key ^ payload ^ front) & 0xFFFFFFFF
    if not stride or offsets >> 16 != stride:
        raise Bad("LFH offsets do not decode")
    start = payload + (offsets & 0xFFFF)
    bits, buffer = u64(header, D["BusyBitmap"]), u64(header, D["BusyBitmap"] + 8)
    if bits < count:
        raise Bad("LFH bitmap")

    tail = start + count * stride
    answers.update(dict.fromkeys(vas.within(0, start + 8), Answer(
        "heap_internal", block=payload - 16, block_size=start - payload + 16,
        checks=checks)))
    answers.update(dict.fromkeys(vas.within(tail + 8, 1 << 64), Answer(
        "heap_internal", block=tail, block_size=max(end - tail, 0), checks=checks)))

    delayed = await _delay_freed(t, subsegment, count)
    for index, inside in vas.slots(start + 8, stride, count).items():

        def busy(raw: bytes, index: int = index) -> int:
            return u64(raw, 0) >> (index % 64) & 1

        where = buffer + index // 64 * 8
        check, bit = checked(where, await t.mem.get(where, 8), busy)
        block = start + index * stride
        if not bit or block in delayed:
            answer = Answer("free", "lfh", block, stride, checks=(*checks, check))
        else:
            raw = await t.mem.get(block, 16)
            unused = raw[15] & 0x3F
            if unused == 0x3F:
                unused = u16(await t.mem.get(block + stride, 2), 0) & 0x3FFF
            # a large bucket can hold the blocks of a smaller one
            found = await _user_blocks(t, block + 16, stride - 16)
            if found:
                await _lfh(t, inside, answers, front, block + 16, block + stride,
                           *found, (*checks, check))
                continue
            if unused > stride:
                raise Bad("unused bytes")
            answer = Answer("busy", "lfh", block, stride, block + 16, stride - unused,
                            (*checks, check, checked(block, raw, lambda b: b[15])[0]))
        answers.update(dict.fromkeys(inside, answer))


async def _delay_freed(t: Target, subsegment: bytes, count: int) -> set[int]:
    """Blocks another thread freed: still busy in the bitmap, waiting on the
    subsegment's list."""
    at = t.fields("_HEAP_SUBSEGMENT")["DelayFreeList"]
    depth, node = u16(subsegment, at), u64(subsegment, at + 8) & ~0xF
    found: set[int] = set()
    while node and len(found) < min(depth, count):
        found.add(node - 16)
        node = await t.u64(node)
    return found
