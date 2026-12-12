"""MDMP (usermode minidump) parser — header + ExceptionStream + the
module list + the memory-list streams for stack reads.

Stream numbering follows ``MINIDUMP_STREAM_TYPE`` from
``minidumpapiset.h``::

    ThreadListStream    = 3
    ModuleListStream    = 4
    MemoryListStream    = 5
    ExceptionStream     = 6
    SystemInfoStream    = 7
    ThreadExListStream  = 8
    Memory64ListStream  = 9

``MemoryListStream`` is 5, not 4. The parser read 4 as the memory list
until 2026-12-11, which meant two things: a ``MiniDumpNormal`` dump (what
WER LocalDumps writes with ``DumpType=1``, and ``MiniDumpWriteDump``'s
default) carries its stack bytes in stream 5 and so was never read at
all, and the 108-byte ``MINIDUMP_MODULE`` records in stream 4 were
misparsed as 16-byte ``MINIDUMP_MEMORY_DESCRIPTOR`` records — producing
ranges of ``(BaseOfImage, SizeOfImage, CheckSum)`` whose "file offset"
was a checksum. Those bogus ranges were appended before the stream-9
ranges and ``read_va`` returns the first match, so a VA inside a module
range read garbage instead of falling through. Only full dumps (stream
9) ever worked.
"""

from __future__ import annotations

import struct
from typing import Any

from .bugcheck import NTSTATUS_NAMES
from .context import _decode_context64, _mdmp_exception
from .header import _u32, _u64
from .phys import _stack_qwords

_MDMP_MODULE_LIST_STREAM = 4
_MDMP_MEMORY_LIST_STREAM = 5
_MDMP_EXCEPTION_STREAM = 6
_MDMP_MEMORY64_LIST_STREAM = 9

# MINIDUMP_MODULE is 108 bytes: BaseOfImage(8) SizeOfImage(4) CheckSum(4)
# TimeDateStamp(4) ModuleNameRva(4) VersionInfo(VS_FIXEDFILEINFO, 54)
# CvRecord(8) MiscRecord(8) Reserved0(8) Reserved1(8).
_MDMP_MODULE_SIZE = 108
_MOD_BASE = 0x00
_MOD_SIZE = 0x08
_MOD_CHECKSUM = 0x0C
_MOD_TIMESTAMP = 0x10
_MOD_NAME_RVA = 0x14

#: Sanity cap on the module count a dump may claim, so a hostile or
#: truncated header cannot drive a huge loop. Real processes sit well
#: under 1000 loaded modules.
_MAX_MODULES = 4096

#: Sanity cap on a MINIDUMP_STRING byte length (UTF-16, so 2 bytes per
#: char). A module path past this is treated as corrupt.
_MAX_NAME_BYTES = 4096


def _read_mdmp_string(fh, rva: int, size: int) -> str:
    """Read a ``MINIDUMP_STRING`` at *rva*: u32 byte length, then UTF-16LE.

    Returns ``""`` for an absent, out-of-range or implausible record —
    a module with an unreadable name is still a usable range, so this
    never raises.
    """
    if not rva or rva + 4 > size:
        return ""
    try:
        fh.seek(rva)
        nbytes = _u32(fh.read(4), 0)
    except (struct.error, OSError, ValueError):
        return ""
    if nbytes <= 0 or nbytes > _MAX_NAME_BYTES or rva + 4 + nbytes > size:
        return ""
    try:
        raw = fh.read(nbytes)
    except OSError:
        return ""
    # errors='replace' over 'strict': a mangled name must not lose the row.
    return raw.decode("utf-16-le", errors="replace").rstrip("\x00")


def _parse_modules(fh, rva: int, dsize: int, size: int) -> list[dict[str, Any]]:
    """Decode ``MINIDUMP_MODULE_LIST`` into
    ``[{name, base, size, timestamp, checksum}]``, in dump order.

    Entries with a zero base or zero size are dropped: they cannot
    contain an address, so keeping them would only add noise to
    attribution.
    """
    if dsize < 4:
        return []
    try:
        fh.seek(rva)
        blob = fh.read(min(dsize, 4 + _MAX_MODULES * _MDMP_MODULE_SIZE))
    except OSError:
        return []
    if len(blob) < 4:
        return []
    count = min(_u32(blob, 0), _MAX_MODULES)
    out: list[dict[str, Any]] = []
    for i in range(count):
        off = 4 + i * _MDMP_MODULE_SIZE
        if off + _MDMP_MODULE_SIZE > len(blob):
            break
        base = _u64(blob, off + _MOD_BASE)
        msize = _u32(blob, off + _MOD_SIZE)
        if not base or not msize:
            continue
        out.append({
            "name": _read_mdmp_string(
                fh, _u32(blob, off + _MOD_NAME_RVA), size),
            "base": base,
            "size": msize,
            "timestamp": _u32(blob, off + _MOD_TIMESTAMP),
            "checksum": _u32(blob, off + _MOD_CHECKSUM),
        })
    return out


def attribute_va(va: int, modules: list[dict[str, Any]]) -> dict[str, Any]:
    """Attribute *va* to a loaded module out of :func:`_parse_modules`.

    Returns ``{module, module_base, rva, in_module, note}``. When no
    module contains *va* — the case that matters for injected shellcode —
    ``in_module`` is False, ``module`` is ``"<private>"`` and the note
    says the address is in private committed memory. Saying that plainly
    is the answer; a silent ``None`` reads as "lookup failed".
    """
    if not va:
        return {"module": None, "module_base": None, "rva": None,
                "in_module": False, "note": "no faulting address in the dump"}
    for m in modules:
        base = m["base"]
        if base <= va < base + m["size"]:
            return {"module": m["name"] or "<unnamed>",
                    "module_base": base,
                    "rva": va - base,
                    "in_module": True,
                    "note": None}
    return {"module": "<private>", "module_base": None, "rva": None,
            "in_module": False,
            "note": ("address is in private committed memory, not a loaded "
                     "module (injected code, a JIT page or a heap "
                     "trampoline)")}


def _parse_mdmp(fh, size: int, path: str) -> dict[str, Any]:
    fh.seek(0)
    hdr = fh.read(32)
    if len(hdr) < 32:
        return {"ok": False, "kind": "bad_dump",
                "error": f"{path}: truncated MINIDUMP_HEADER"}
    _sig, _ver, nstreams, dir_rva, _cksum, _tstamp, _flags = \
        struct.unpack("<IIIIIIQ", hdr)
    if nstreams > 4096 or dir_rva >= size:
        return {"ok": False, "kind": "bad_dump",
                "error": f"{path}: implausible stream directory "
                         f"(nstreams={nstreams}, rva=0x{dir_rva:x})"}
    fh.seek(dir_rva)
    streams: dict[int, tuple[int, int]] = {}
    for _ in range(nstreams):
        entry = fh.read(12)
        if len(entry) < 12:
            break
        stype, dsize, rva = struct.unpack("<III", entry)
        if rva + dsize <= size:
            streams.setdefault(stype, (rva, dsize))

    exc = None
    context = None
    if _MDMP_EXCEPTION_STREAM in streams:
        rva, dsize = streams[_MDMP_EXCEPTION_STREAM]
        fh.seek(rva)
        exc = _mdmp_exception(fh.read(dsize))
        if exc is not None:
            ctx_rva = exc.pop("context_rva", 0)
            ctx_size = exc.pop("context_size", 0)
            if ctx_rva and ctx_size and ctx_rva + ctx_size <= size:
                fh.seek(ctx_rva)
                context = _decode_context64(fh.read(ctx_size))

    # Loaded-module list — the faulting-module/RVA attribution source.
    modules: list[dict[str, Any]] = []
    if _MDMP_MODULE_LIST_STREAM in streams:
        rva, dsize = streams[_MDMP_MODULE_LIST_STREAM]
        modules = _parse_modules(fh, rva, dsize, size)

    # VA -> file ranges from the memory-list streams (for stack reads).
    ranges: list[tuple[int, int, int]] = []  # (va, size, file_off)
    if _MDMP_MEMORY_LIST_STREAM in streams:
        rva, dsize = streams[_MDMP_MEMORY_LIST_STREAM]
        fh.seek(rva)
        blob = fh.read(dsize)
        if len(blob) >= 4:
            count = _u32(blob, 0)
            off = 4
            for _i in range(count):
                if off + 16 > len(blob):
                    break
                va = _u64(blob, off)
                dsz = _u32(blob, off + 8)
                drva = _u32(blob, off + 12)
                ranges.append((va, dsz, drva))
                off += 16
    if _MDMP_MEMORY64_LIST_STREAM in streams:
        rva, dsize = streams[_MDMP_MEMORY64_LIST_STREAM]
        fh.seek(rva)
        blob = fh.read(dsize)
        if len(blob) >= 16:
            count = _u64(blob, 0)
            base_rva = _u64(blob, 8)
            off = 16
            cur = base_rva
            for _i in range(count):
                if off + 16 > len(blob):
                    break
                va = _u64(blob, off)
                dsz = _u64(blob, off + 8)
                ranges.append((va, dsz, cur))
                cur += dsz
                off += 16

    def read_va(va: int, n: int) -> bytes | None:
        for base, rsz, roff in ranges:
            if base <= va and va + n <= base + rsz:
                fh.seek(roff + (va - base))
                data = fh.read(n)
                return data if len(data) == n else None
        return None

    stack = _stack_qwords(read_va, (context or {}).get("rsp") or 0)

    code = (exc or {}).get("code") or 0
    params = ((exc or {}).get("parameters") or [])[:4]
    params += [0] * (4 - len(params))
    faulting_va = (exc or {}).get("address")
    out: dict[str, Any] = {
        "ok": True,
        "format": "mdmp",
        "bugcheck": {"code": code,
                     "name": NTSTATUS_NAMES.get(code, "0x%08x" % code)},
        "params": params,
        "context": context,
        "exception": exc,
        "dtb": None,
        "kd_data_block": None,
        "faulting_va": faulting_va,
        "faulting": attribute_va(faulting_va or 0, modules),
        "modules": modules,
        "modules_total": len(modules),
        "stack_qwords": stack,
        "note": "usermode minidump: exception record stands in for "
                "the bugcheck fields",
    }
    return out
