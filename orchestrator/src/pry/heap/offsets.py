"""The target's ntdll: heap structure layouts and globals, from its own PDB.

The PDB is named by the CodeView record read from the target's memory, so no
copy of its ntdll.dll is needed here and no per-build table is kept."""
from __future__ import annotations

import asyncio
import struct
import time
from dataclasses import dataclass
from pathlib import Path

from .. import symbols
from .reader import Reader

# every member the walkers read
TYPES: dict[str, str] = {
    "_HEAP": "Encoding EncodeFlagMask Flags SegmentList VirtualAllocdBlocks FrontEndHeap "
             "Counters",
    "_HEAP_COUNTERS": "InBlockDeccomitSize",
    "_HEAP_SEGMENT": "SegmentSignature SegmentListEntry Heap BaseAddress NumberOfPages "
                     "NumberOfUnCommittedPages FirstEntry LastValidEntry UCRSegmentList",
    "_HEAP_UCR_DESCRIPTOR": "SegmentEntry Address Size",
    "_HEAP_VIRTUAL_ALLOC_ENTRY": "CommitSize ReserveSize BusyBlock",
    "_HEAP_SUBSEGMENT": "UserBlocks BlockSize BlockCount DelayFreeList",
    "_HEAP_USERDATA_HEADER": "SubSegment Signature EncodedOffsets BusyBitmap",
    "_SEGMENT_HEAP": "Signature GlobalFlags LargeAllocMetadata UncommittedBase "
                     "ReservedRegionEnd SegContexts",
    "_HEAP_SEG_CONTEXT": "UnitShift FirstDescriptorIndex SegmentListHead",
    "_HEAP_PAGE_SEGMENT": "Signature DescArray",
    "_HEAP_PAGE_RANGE_DESCRIPTOR": "UnusedBytes RangeFlags UnitSize "
                                   "CommittedPageCount",
    "_HEAP_VS_SUBSEGMENT": "Size Signature",
    "_HEAP_LFH_SUBSEGMENT": "State BlockCount BlockOffsets BlockBitmap",
    "_HEAP_LFH_SUBSEGMENT_STATE": "DelayFreeList DelayFreeCount",
    "_HEAP_LARGE_ALLOC_DATA": "VirtualAddress AllocatedPages",
    "_RTL_RB_TREE": "Root Min",
    "_RTL_BALANCED_NODE": "Left Right",
}
SYMBOLS = ("RtlpProcessHeaps", "RtlpLFHKey", "RtlpHpHeapGlobals")
_OPTIONAL = {"RtlpProcessHeaps"}     # older builds keep the heaps in the PEB only


class HeapError(Exception):
    """A call that cannot answer at all, as an error to return."""

    def __init__(self, kind: str, error: str, hint: str = "") -> None:
        super().__init__(error)
        self.kind = kind
        self.hint = hint


@dataclass(frozen=True)
class Layouts:
    fields: dict[str, dict[str, int]]     # type -> member -> offset
    sizes: dict[str, int]                 # type -> size
    symbols: dict[str, int]               # global -> address in the target


async def load(mem: Reader, ntdll: int, *, cache_dir: str, allow_download: bool,
               servers: list[str] | None) -> Layouts:
    """Layouts and globals of the ntdll mapped at ``ntdll``."""
    info, image_size = await _identity(mem, ntdll)
    supply = (f"put the PDB at {Path(cache_dir) / info.store_rel}, or set "
              "symbols.allow_download / symbols.servers so it can be fetched")
    work = asyncio.to_thread(_from_pdb, info, image_size, cache_dir,
                             allow_download, servers, supply)
    try:
        fields, sizes, rvas = await asyncio.wait_for(
            work, max(mem.deadline - time.monotonic(), 0.001))
    except TimeoutError:      # the download goes on in its thread
        raise HeapError("symbols_unavailable",
                        f"ntdll PDB {info.store_rel} is not ready in time",
                        "call again, or raise timeout_s; " + supply) from None
    return Layouts(fields, sizes, {name: ntdll + rva for name, rva in rvas.items()})


async def _identity(mem: Reader, base: int) -> tuple[symbols.PdbInfo, int]:
    """(PDB name/GUID/age, SizeOfImage) from the image headers in memory."""
    bad = HeapError("symbols_unavailable",
                    f"the image at {base:#x} has no readable PDB identity")
    head = await mem.get(base, 0x1000)
    pe = struct.unpack_from("<I", head, 0x3C)[0]
    opt = pe + 24
    if head[:2] != b"MZ" or opt + 168 > len(head) or head[pe:pe + 4] != b"PE\0\0" \
            or head[opt:opt + 2] != b"\x0b\x02":        # PE32+
        raise bad
    image_size = struct.unpack_from("<I", head, opt + 56)[0]
    rva, size = struct.unpack_from("<II", head, opt + 112 + 6 * 8)   # debug directory
    entries = await mem.get(base + rva, min(size, 0x400))
    for at in range(0, len(entries) - 27, 28):
        kind, length, where = struct.unpack_from("<III", entries, at + 12)
        if kind != 2:           # CodeView
            continue
        record = await mem.get(base + where, max(24, min(length, 0x400)))
        if record[:4] == b"RSDS":
            try:
                return symbols.PdbInfo(
                    name=record[24:].split(b"\0", 1)[0].decode("utf-8", "replace"),
                    guid=symbols.format_guid(record[4:20]),
                    age=struct.unpack_from("<I", record, 20)[0]), image_size
            except symbols.SymbolError:
                raise bad from None
    raise bad


def _from_pdb(info: symbols.PdbInfo, image_size: int, cache_dir: str,
              allow_download: bool, servers: list[str] | None, supply: str
              ) -> tuple[dict, dict, dict]:
    try:
        pdb = str(symbols.ensure_pdb("ntdll.dll", cache_dir, allow_download,
                                     servers, pdb_info=info))
        dbghelp = symbols._dbghelp()
        rvas = dbghelp.resolve(pdb, list(SYMBOLS), image_size)
        if rvas.pop("symbol_source") != "pdb":
            raise symbols.SymbolError(f"{info.store_rel} did not load")
        layouts = {name: dbghelp.type_layout(pdb, name, image_size, max_depth=1)
                   for name in TYPES}
    except symbols.SymbolError as exc:
        raise HeapError("symbols_unavailable", f"ntdll PDB unavailable: {exc}",
                        supply) from None
    missing = [name for name in SYMBOLS if name not in rvas and name not in _OPTIONAL]
    fields: dict[str, dict[str, int]] = {}
    for name, members in TYPES.items():
        found = {m["name"]: m["offset"]
                 for m in layouts[name].get("members", ()) if "offset" in m}
        missing += [f"{name}.{m}" for m in members.split() if m not in found]
        fields[name] = found
    if missing:
        raise HeapError(
            "unsupported_build",
            f"this ntdll build ({info.guid}{info.age}) lacks "
            f"{', '.join(missing[:5])}: its heap layout is not supported",
            "use action='regions' for the region an address lies in")
    return fields, {name: int(layouts[name]["size"]) for name in TYPES}, rvas
