"""Item 2 — usermode crash capture.

2a (regression): ``MemoryListStream`` is stream **5**, not 4. Stream 4 is
``ModuleListStream``. The parser read 4 as the memory list, so:

* a ``MiniDumpNormal`` dump (WER LocalDumps ``DumpType=1``, and
  ``MiniDumpWriteDump``'s default) carries its stack in stream 5 and was
  never read at all — ``stack_qwords`` came back empty; and
* the 108-byte ``MINIDUMP_MODULE`` records in stream 4 were decoded as
  16-byte memory descriptors, producing ``(BaseOfImage, SizeOfImage,
  CheckSum)`` ranges whose "file offset" was a checksum. Those landed in
  ``ranges`` *before* the real stream-9 ranges and ``read_va`` returns the
  first match, so a VA inside a module range read garbage.

Both assertions below fail against the pre-fix parser.

2c: ``ModuleListStream`` decode + faulting module/RVA attribution,
including the injected-shellcode case where the faulting address is in
private committed memory and belongs to no module at all.
"""
from __future__ import annotations

import struct

from pry.minidump.mdmp import _parse_modules, _read_mdmp_string, attribute_va
from pry.minidump.parse import parse_dump

# MINIDUMP_STREAM_TYPE
_THREAD_LIST = 3
_MODULE_LIST = 4
_MEMORY_LIST = 5
_EXCEPTION = 6
_MEMORY64_LIST = 9

_MODULE_SIZE = 108

_IMG_BASE = 0x7FFB_1000_0000
_IMG_SIZE = 0x20000
_IMG2_BASE = 0x7FFB_4000_0000
_IMG2_SIZE = 0x8000
#: Private committed page — in no module. Stands in for an injected blob.
_PRIVATE_VA = 0x1F2C_0000

_RSP = 0x0000_0045_1234_5000
_STACK = [0x1111_1111_1111_1111, 0x2222_2222_2222_2222,
          0x3333_3333_3333_3333, 0x4444_4444_4444_4444]


def _coerce_q(v) -> int:
    """``stack_qwords`` rows are ``{va, value}`` dicts; hex strings and
    bare ints both appear depending on the envelope's hex stamping."""
    if isinstance(v, str):
        return int(v, 16)
    return int(v)


def _qword_values(rows) -> list[int]:
    out = []
    for r in rows:
        out.append(_coerce_q(r["value"] if isinstance(r, dict) else r))
    return out


def _qword_va(row) -> int:
    return _coerce_q(row["va"]) if isinstance(row, dict) else 0


def _context64(rsp: int, rip: int) -> bytes:
    """Minimal x64 CONTEXT — offsets per ``minidump/offsets.py``."""
    buf = bytearray(1232)
    struct.pack_into("<I", buf, 0x30, 0x0010001F)   # ContextFlags, AMD64 set
    struct.pack_into("<I", buf, 0x34, 0x00001F80)   # MxCsr
    for i, seg in enumerate((0x33, 0x2B, 0x2B, 0x53, 0x2B, 0x2B)):
        struct.pack_into("<H", buf, 0x38 + i * 2, seg)
    struct.pack_into("<I", buf, 0x44, 0x00000246)   # EFlags
    gprs = [0] * 16
    gprs[4] = rsp                                    # rsp is gpr slot 4
    for i, v in enumerate(gprs):
        struct.pack_into("<Q", buf, 0x78 + i * 8, v)
    struct.pack_into("<Q", buf, 0xF8, rip)
    return bytes(buf)


def _mdmp_string(text: str) -> bytes:
    """MINIDUMP_STRING: u32 byte length, then UTF-16LE (NUL-terminated)."""
    raw = (text + "\x00").encode("utf-16-le")
    return struct.pack("<I", len(raw)) + raw


def _build_mdmp(path, *, exc_code: int = 0xC0000005,
                exc_addr: int = _PRIVATE_VA,
                memory_list: bool = True,
                memory64: bool = False,
                modules: bool = True) -> str:
    """Write a minimal MDMP.

    ``memory_list=True`` puts the stack bytes in stream 5 — the shape the
    pre-fix parser could not read. ``modules=True`` adds a stream-4
    module list, which the pre-fix parser would decode as memory ranges
    covering the module VAs.
    """
    blobs: list[tuple[int, bytes]] = []

    if modules:
        mods = bytearray(struct.pack("<I", 2))
        for base, size, name_slot in ((_IMG_BASE, _IMG_SIZE, 0),
                                      (_IMG2_BASE, _IMG2_SIZE, 1)):
            m = bytearray(_MODULE_SIZE)
            struct.pack_into("<Q", m, 0x00, base)
            struct.pack_into("<I", m, 0x08, size)
            struct.pack_into("<I", m, 0x0C, 0xDEAD0000 + name_slot)
            struct.pack_into("<I", m, 0x10, 0x6500_0000 + name_slot)
            # ModuleNameRva patched after layout; slot index parked here.
            struct.pack_into("<I", m, 0x14, name_slot)
            mods += m
        blobs.append((_MODULE_LIST, bytes(mods)))

    stack_bytes = b"".join(struct.pack("<Q", q) for q in _STACK)

    exc = bytearray(4 + 4 + 152 + 8 + 4)
    struct.pack_into("<I", exc, 0x00, 0x1234)        # ThreadId
    struct.pack_into("<I", exc, 0x08, exc_code)      # ExceptionCode
    struct.pack_into("<Q", exc, 0x18, exc_addr)      # ExceptionAddress
    struct.pack_into("<I", exc, 0x20, 2)             # NumberParameters
    struct.pack_into("<Q", exc, 0x28, 0x1)
    struct.pack_into("<Q", exc, 0x30, 0x0)
    blobs.append((_EXCEPTION, bytes(exc)))
    blobs.append((_THREAD_LIST, struct.pack("<I", 0)))

    names = [_mdmp_string(r"C:\Windows\System32\ntdll.dll"),
             _mdmp_string(r"C:\Windows\System32\kernel32.dll")]

    # ---- layout ----
    nstreams = len(blobs) + (1 if memory_list else 0) + \
        (1 if memory64 else 0)
    dir_rva = 32
    cur = dir_rva + nstreams * 12

    placed: list[tuple[int, int, bytes]] = []
    for stype, blob in blobs:
        placed.append((stype, cur, blob))
        cur += len(blob)

    ctx_rva = cur
    ctx = _context64(_RSP, exc_addr)
    cur += len(ctx)

    name_rvas = []
    for nb in names:
        name_rvas.append(cur)
        cur += len(nb)

    stack_rva = cur
    cur += len(stack_bytes)

    mem_entries: list[tuple[int, bytes]] = []
    if memory_list:
        ml = bytearray(struct.pack("<I", 1))
        ml += struct.pack("<QII", _RSP, len(stack_bytes), stack_rva)
        mem_entries.append((_MEMORY_LIST, bytes(ml)))
    if memory64:
        # Memory64List's descriptors are (va, size) and the data is one
        # packed run starting at BaseRva.
        m64 = bytearray(struct.pack("<QQ", 1, stack_rva))
        m64 += struct.pack("<QQ", _RSP, len(stack_bytes))
        mem_entries.append((_MEMORY64_LIST, bytes(m64)))
    for stype, blob in mem_entries:
        placed.append((stype, cur, blob))
        cur += len(blob)

    buf = bytearray(cur)
    struct.pack_into("<IIIIIIQ", buf, 0,
                     int.from_bytes(b"MDMP", "little"), 0xA793,
                     nstreams, dir_rva, 0, 0, 0)
    for i, (stype, rva, blob) in enumerate(placed):
        struct.pack_into("<III", buf, dir_rva + i * 12,
                         stype, len(blob), rva)
        buf[rva:rva + len(blob)] = blob

    buf[ctx_rva:ctx_rva + len(ctx)] = ctx
    for nb, nrva in zip(names, name_rvas):
        buf[nrva:nrva + len(nb)] = nb
    buf[stack_rva:stack_rva + len(stack_bytes)] = stack_bytes

    # Patch the exception's MINIDUMP_LOCATION_DESCRIPTOR (ThreadContext).
    exc_rva = next(r for s, r, _ in placed if s == _EXCEPTION)
    struct.pack_into("<I", buf, exc_rva + 8 + 152, len(ctx))
    struct.pack_into("<I", buf, exc_rva + 8 + 152 + 4, ctx_rva)

    # Patch each module's ModuleNameRva from its parked slot index.
    if modules:
        mod_rva = next(r for s, r, _ in placed if s == _MODULE_LIST)
        for i in range(2):
            off = mod_rva + 4 + i * _MODULE_SIZE + 0x14
            struct.pack_into("<I", buf, off, name_rvas[i])

    path.write_bytes(bytes(buf))
    return str(path)


# --------------------------------------------------------------- 2a ----

def test_memory_list_stream_is_read(tmp_path):
    """Stack bytes in stream 5 are read.

    Pre-fix the parser looked for the memory list at stream 4, so this
    dump's ``stack_qwords`` came back empty.
    """
    p = _build_mdmp(tmp_path / "normal.dmp", memory_list=True, memory64=False)
    out = parse_dump(p)
    assert out["ok"] is True, out
    assert out["format"] == "mdmp"
    assert out["stack_qwords"], \
        "MemoryListStream (5) was not read — stack_qwords is empty"
    assert _qword_values(out["stack_qwords"])[:len(_STACK)] == _STACK
    # The rows are anchored at the context's rsp, so the range really
    # came from the descriptor we wrote, not from somewhere else.
    assert _qword_va(out["stack_qwords"][0]) == _RSP


def test_module_list_is_not_mistaken_for_memory_ranges(tmp_path):
    """A module list must not create VA->file ranges.

    Pre-fix, stream 4's 108-byte module records were decoded as 16-byte
    memory descriptors, yielding a range at ``_IMG_BASE`` whose file
    offset was the module checksum. A read inside a module VA then
    returned bytes from an arbitrary file offset instead of failing.
    """
    p = _build_mdmp(tmp_path / "both.dmp", memory_list=True, modules=True)
    out = parse_dump(p)
    assert out["ok"] is True, out
    # The real stack range still resolves...
    assert out["stack_qwords"]
    # ...and the module list shows up as modules, not as memory.
    assert out["modules_total"] == 2
    bases = {m["base"] for m in out["modules"]}
    assert bases == {_IMG_BASE, _IMG2_BASE}


# --------------------------------------------------------------- 2c ----

def test_module_list_decode(tmp_path):
    p = _build_mdmp(tmp_path / "mods.dmp")
    out = parse_dump(p)
    mods = out["modules"]
    assert len(mods) == 2
    assert mods[0]["base"] == _IMG_BASE
    assert mods[0]["size"] == _IMG_SIZE
    assert mods[0]["name"].endswith("ntdll.dll")
    assert mods[1]["name"].endswith("kernel32.dll")
    assert mods[0]["timestamp"] == 0x65000000


def test_attribute_va_inside_module():
    mods = [{"name": "ntdll.dll", "base": _IMG_BASE, "size": _IMG_SIZE,
             "timestamp": 0, "checksum": 0}]
    got = attribute_va(_IMG_BASE + 0x1234, mods)
    assert got["in_module"] is True
    assert got["module"] == "ntdll.dll"
    assert got["module_base"] == _IMG_BASE
    assert got["rva"] == 0x1234
    assert got["note"] is None


def test_attribute_va_private_memory_says_so():
    """The injected-shellcode case: no module owns the address.

    ``in_module=False`` with ``module='<private>'`` and a note. A bare
    ``None`` would read as "lookup failed", which is what cost the
    reported session its time.
    """
    mods = [{"name": "ntdll.dll", "base": _IMG_BASE, "size": _IMG_SIZE,
             "timestamp": 0, "checksum": 0}]
    got = attribute_va(_PRIVATE_VA, mods)
    assert got["in_module"] is False
    assert got["module"] == "<private>"
    assert got["rva"] is None
    assert "private committed memory" in got["note"]


def test_attribute_va_boundaries():
    mods = [{"name": "m", "base": 0x1000, "size": 0x100,
             "timestamp": 0, "checksum": 0}]
    assert attribute_va(0x1000, mods)["in_module"] is True       # first byte
    assert attribute_va(0x10FF, mods)["in_module"] is True       # last byte
    assert attribute_va(0x1100, mods)["in_module"] is False      # one past
    assert attribute_va(0x0FFF, mods)["in_module"] is False      # one before


def test_attribute_va_zero():
    got = attribute_va(0, [])
    assert got["in_module"] is False
    assert got["module"] is None
    assert "no faulting address" in got["note"]


def test_faulting_wired_into_parse(tmp_path):
    p = _build_mdmp(tmp_path / "fault.dmp", exc_code=0xC0000005,
                    exc_addr=_PRIVATE_VA)
    out = parse_dump(p)
    assert out["faulting_va"] == _PRIVATE_VA
    assert out["faulting"]["in_module"] is False
    assert out["faulting"]["module"] == "<private>"
    assert out["bugcheck"]["name"] in ("STATUS_ACCESS_VIOLATION",
                                       "0xc0000005")


def test_faulting_in_module_wired_into_parse(tmp_path):
    p = _build_mdmp(tmp_path / "fault2.dmp",
                    exc_addr=_IMG_BASE + 0x41)
    out = parse_dump(p)
    assert out["faulting"]["in_module"] is True
    assert out["faulting"]["rva"] == 0x41
    assert out["faulting"]["module"].endswith("ntdll.dll")


# ------------------------------------------------- hardening ----

def test_module_list_count_is_capped(tmp_path):
    """A hostile NumberOfModules must not drive a huge loop."""
    import io
    blob = struct.pack("<I", 0xFFFFFFFF) + bytes(_MODULE_SIZE)
    fh = io.BytesIO(blob)
    mods = _parse_modules(fh, 0, len(blob), len(blob))
    assert mods == []          # the single record has base 0 -> dropped


def test_zero_base_or_size_modules_dropped(tmp_path):
    import io
    mods_blob = bytearray(struct.pack("<I", 2))
    m = bytearray(_MODULE_SIZE)          # base 0, size 0
    mods_blob += m
    m2 = bytearray(_MODULE_SIZE)
    struct.pack_into("<Q", m2, 0x00, 0x7000)
    struct.pack_into("<I", m2, 0x08, 0)  # size 0
    mods_blob += m2
    fh = io.BytesIO(bytes(mods_blob))
    assert _parse_modules(fh, 0, len(mods_blob), len(mods_blob)) == []


def test_mdmp_string_bad_input_is_empty():
    import io
    fh = io.BytesIO(b"\x00" * 8)
    assert _read_mdmp_string(fh, 0, 8) == ""      # zero length
    assert _read_mdmp_string(fh, 0, 0) == ""      # out of range
    assert _read_mdmp_string(fh, 999, 8) == ""    # past EOF
    big = struct.pack("<I", 0x7FFFFFFF)
    fh2 = io.BytesIO(big)
    assert _read_mdmp_string(fh2, 0, len(big)) == ""  # implausible length


def test_memory64_still_works(tmp_path):
    """Full dumps (stream 9) kept working — guard the path that did."""
    p = _build_mdmp(tmp_path / "full.dmp", memory_list=False, memory64=True)
    out = parse_dump(p)
    assert out["ok"] is True, out
    assert out["stack_qwords"]
