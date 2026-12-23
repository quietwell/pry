"""What the engine recovers, field by field and in order, on small images
built here: jump tables, IAT calls, overlapping blocks, bad bytes, section
edges, 32-bit code, a truncating budget and seeded instruction soup.

The golden rows were taken from the engine that decoded 1 KiB per basic
block through ``CsInsn`` objects, so a faster decode path has to reproduce
it. A row changes only when the engine is meant to recover something else. The second half holds that path to capstone's own objects.
"""

from __future__ import annotations

import hashlib
import json
import random
import struct

import pytest
from _pebuild import build
from _pefixture import IMAGE_BASE, RDATA_RVA, TEXT_RVA, build_pe

from pry.analysis import engine, pe

TEXT = IMAGE_BASE + TEXT_RVA
RDATA = IMAGE_BASE + RDATA_RVA


# ---------------------------------------------------------------- fixtures --

def _d32(next_va: int, target: int) -> bytes:
    """The 32-bit displacement from the end of an instruction to *target*."""
    return struct.pack("<i", target - next_va)


class _Code:
    """Bytes laid out from *va*, for displacements that need the position."""

    def __init__(self, va: int) -> None:
        self.va = va
        self.buf = bytearray()

    def put(self, text: str) -> None:
        self.buf += bytes.fromhex(text)

    def rel(self, opcode: str, target: int) -> None:
        self.put(opcode)
        self.buf += _d32(self.va + len(self.buf) + 4, target)

    def to(self, offset: int) -> None:
        assert len(self.buf) <= offset, (len(self.buf), offset)
        self.buf += b"\xcc" * (offset - len(self.buf))


def _view(data: bytes) -> engine.ImageView:
    return engine.ImageView(pe.parse(data, layout="file"))


def _offset_switch(c: _Code) -> None:
    """The x64 offset-table switch: cmp/ja, table load, add, jmp rax."""
    c.put("4883f902")                       # cmp rcx, 2
    c.put("7717")                           # ja ret
    c.rel("488d15", RDATA)                  # lea rdx, [table]
    c.put("4863048a")                       # movsxd rax, [rdx+rcx*4]
    c.rel("488d0d", TEXT)                   # lea rcx, [text]
    c.put("4801c8")                         # add rax, rcx
    c.put("ffe0")                           # jmp rax
    c.put("c3")


def _switch_x64():
    c = _Code(TEXT)
    _offset_switch(c)
    for n, off in enumerate((0x20, 0x28, 0x30)):
        c.to(off)
        c.put(f"b8{n:02x}000000c3")         # mov eax, n; ret
    c.to(0x38)
    _offset_switch(c)                       # the same table again
    c.to(0x60)
    c.put("4883f901")                       # cmp rcx, 1
    c.rel("488d05", RDATA + 0x20)           # lea rax, [table2]
    c.put("ff24c8")                         # jmp qword [rax+rcx*8]
    table = struct.pack("<iii", 0x20, 0x28, 0x30)  # offsets from TEXT
    table2 = struct.pack("<QQ", TEXT + 0x20, TEXT + 0x28)
    data = build_pe(code=bytes(c.buf), strings=[(0, table), (0x20, table2)])
    return _view(data), {"seeds": [TEXT, TEXT + 0x38, TEXT + 0x60]}


def _switch_x86():
    def code(lay):
        c = _Code(lay.text_va)

        def absolute(opcode: str, va: int) -> None:
            c.put(opcode)
            c.buf.extend(struct.pack("<I", va))

        c.put("558bec")                     # push ebp; mov ebp, esp
        c.put("8b4d08")                     # mov ecx, [ebp+8]
        c.put("83f902")                     # cmp ecx, 2
        c.put("7718")                       # ja ret
        absolute("ff248d", lay.data_va)     # jmp dword [ecx*4+table]
        for n, off in enumerate((0x12, 0x18, 0x1E)):
            c.to(off)
            c.put(f"b8{n:02x}000000c3")
        c.to(0x24)
        absolute("ff15", lay.iat["kernel32.dll!Sleep"])   # call dword [iat]
        absolute("8b0d", lay.data_va + 16)  # mov ecx, [data+16]
        c.put("e802000000")                 # call +2
        c.put("e2fe")                       # loop self
        absolute("ff25", lay.iat["kernel32.dll!ExitProcess"])
        c.to(0x40)
        c.put("83f902" "7707")              # cmp ecx, 2; ja ret
        absolute("ff248d", lay.data_va)
        c.put("c3")
        return bytes(c.buf)

    text_va = 0x10000000 + 0x1000
    table = struct.pack("<III", text_va + 0x12, text_va + 0x18, text_va + 0x1E)
    built = build(machine="x86", code=code, data=table + bytes(32),
                  imports={"kernel32.dll": ["Sleep", "ExitProcess"]},
                  exports={"start": 0, "calls": 0x24, "guarded": 0x40})
    return _view(built.data), {}


def _iat_x64():
    imports = {"ntoskrnl.exe": ["ExAllocatePoolWithTag", "IoCompleteRequest"]}
    probe = pe.parse(build_pe(imports=imports), layout="file")
    slot0, slot1 = (IMAGE_BASE + e["thunk_rva"]
                    for e in probe.imports[0]["entries"])
    c = _Code(TEXT)
    c.rel("ff15", slot0)                    # call [slot0]
    c.rel("ff15", RDATA)                    # call [not a slot]
    c.put("ffd0")                           # call rax
    c.rel("488b05", RDATA + 8)              # mov rax, [rdata+8]
    c.rel("488905", RDATA + 16)             # mov [rdata+16], rax
    c.put("488b0510100000")                 # the same bytes twice: two
    c.put("488b0510100000")                 # different targets
    c.put("e800000000e800000000")           # likewise
    c.rel("e8", TEXT + 0x50)                # call thunk
    c.rel("e8", TEXT + 0x60)
    c.put("c3")
    c.to(0x50)
    c.rel("ff25", slot1)                    # jmp [slot1]
    c.to(0x60)
    c.rel("ff25", RDATA + 24)               # jmp [not a slot]
    return (_view(build_pe(code=bytes(c.buf), imports=imports)),
            {"seeds": [TEXT, TEXT + 0x50, TEXT + 0x60]})


def _overlap_x64():
    c = _Code(TEXT)
    c.put("b801000000")                     # 00 mov eax, 1
    c.put("83c002")                         # 05 add eax, 2
    c.put("83f80a")                         # 08 cmp eax, 10
    c.put("72f8")                           # 0b jb 05
    c.rel("e8", TEXT + 0x20)                # 0d call f2
    c.put("c3")
    c.to(0x20)
    c.put("31c0")                           # f2: xor eax, eax
    c.put("7402")                           #     jz +2
    c.put("ebe2")                           #     jmp 08, into the entry
    c.put("eb00")                           #     jmp next
    c.put("c3")
    return _view(build_pe(code=bytes(c.buf), pdata=[
        (TEXT_RVA, TEXT_RVA + 0x13), (TEXT_RVA + 0x20, TEXT_RVA + 0x2A)])), {}


def _bad_bytes_x64():
    c = _Code(TEXT)
    for off in (0x20, 0x30, 0x40):
        c.rel("e8", TEXT + off)
    c.rel("e9", TEXT + 0x100000)            # jmp out of the image
    c.to(0x20)
    c.put("b801000000" "06" "c3")           # 0x06 does not decode in x64
    c.to(0x30)
    c.put("74020f0bcc")                     # jz +2; ud2; int3
    c.to(0x40)
    c.put("ffff")                           # nothing decodes at all
    return (_view(build_pe(code=bytes(c.buf))),
            {"seeds": [TEXT, TEXT + 0x20, TEXT + 0x30, TEXT + 0x40]})


def _section_end_x64():
    c = _Code(TEXT)
    c.to(0x1F0)
    c.put("31c090909090 9090")
    c.put("48b81122334455 66")              # mov rax, imm64: 2 bytes short,
    assert len(c.buf) == 0x200              # the rest is .rdata in the file
    return (_view(build_pe(code=bytes(c.buf), entry_rva=TEXT_RVA + 0x1F0,
                           strings=[(0, b"\x77\x88\xc3")])), {})


def _split_view() -> engine.ImageView:
    """Two exec sections, adjacent in memory but not in the file."""
    code = bytearray(b"\xcc" * 0x200)
    code[0x1F8:] = b"\x90" * 8
    raw = bytearray(build_pe(code=bytes(code), entry_rva=TEXT_RVA + 0x1F8))
    struct.pack_into("<H", raw, 0x80 + 6, 2)            # two sections
    second = 0x80 + 24 + 0xF0 + 40
    struct.pack_into("<I", raw, second + 12, TEXT_RVA + 0x200)
    struct.pack_into("<I", raw, second + 20, 0x600)     # raw offset
    struct.pack_into("<I", raw, second + 36, 0x60000020)
    raw[0x400:0x406] = bytes.fromhex("b8aa000000c3")    # follows .text
    raw[0x600:0x606] = bytes.fromhex("b8bb000000c3")    # the section itself
    return _view(bytes(raw))


def _split_low_first():
    return _split_view(), {"seeds": [TEXT + 0x1F8, TEXT + 0x200]}


def _split_high_first():
    return _split_view(), {"seeds": [TEXT + 0x200, TEXT + 0x1F8]}


def _long_run():
    """A straight run far longer than one read window, plus a jump into it."""
    code = bytearray(b"\x74\x00")                       # jz next
    code += b"\x0f\x84" + _d32(8, 8 + 103 * 10)            # jz middle
    for i in range(160):
        code += b"\x48\xb8" + struct.pack("<Q", i * 0x0101010101)
    code += b"\xc3"
    code += b"\x90\x90\xb8\x01\x00"                     # cut off at the end
    return (engine.wrap_blob(bytearray(code), 0x10000),
            {"seeds": [0x10000, 0x10000 + len(code) - 5]})


def _soup(rng: random.Random, size: int, x64: bool, text_va: int,
          data_va: int) -> bytes:
    """Random but plausible code: branches into itself, constants, tables,
    data references and the odd byte of noise."""
    out = bytearray()

    def rel8() -> int:
        return rng.randrange(-60, 60) & 0xFF

    def near() -> int:
        return text_va + rng.randrange(size)

    def data_ref() -> bytes:
        """disp32 (x64) or absolute address (x86) of some data or code."""
        target = (data_va + rng.randrange(0, 0x200, 8)) if rng.random() < 0.7 \
            else near()
        if x64:
            return _d32(text_va + len(out) + 7, target)
        return struct.pack("<I", target)

    def put(text: str, tail: bytes = b"") -> None:
        out.extend(bytes.fromhex(text) + tail)

    def call_or_jmp(op: str) -> None:
        put(op, _d32(text_va + len(out) + 5, near()))

    wide = "48" if x64 else ""
    straight = [
        lambda: put("90"), lambda: put("31c0"), lambda: put("55"),
        lambda: put("5d"), lambda: put("ffd0"), lambda: put("0f05"),
        lambda: put(wide + "89e5"), lambda: put(wide + "01d0"),
        lambda: put(wide + "83f9", bytes([rng.randrange(8)])),
        lambda: put("b8", struct.pack("<I", rng.randrange(1 << 20))),
        lambda: put(wide + rng.choice(["8b05", "8b0d", "8b15"]), data_ref()),
        lambda: put("ff15", data_ref()[:4]),
        lambda: put(wide + "63048a"), lambda: call_or_jmp("e8"),
    ]
    if x64:
        straight += [
            lambda: put("488d15", _d32(text_va + len(out) + 7, data_va)),
            lambda: put("488d0d", _d32(text_va + len(out) + 7, text_va)),
            lambda: put("48b8", struct.pack("<Q", near())),
        ]
    turns = [
        lambda: put("c3"), lambda: put("cc"), lambda: put("ffe0"),
        lambda: put(rng.choice(["74", "75", "77", "72", "e2", "eb"]),
                    bytes([rel8()])),
        lambda: call_or_jmp("e9"), lambda: put("ff25", data_ref()[:4]),
        lambda: put("ff248d", struct.pack("<I", data_va & 0xFFFFFFFF)),
        lambda: put("ff24c8"), lambda: out.extend(rng.randbytes(1)),
        lambda: put("4863048a4801c8ffe0" if x64 else "ffe1"),
    ]
    while len(out) < size:
        rng.choice(turns if rng.random() < 0.2 else straight)()
    return bytes(out)


def _soup_view(x64: bool, seed: int):
    size = 0x1800

    def code(lay):
        return _soup(random.Random(seed), size, x64, lay.text_va, lay.data_va)

    # Table entries are absolute VAs for x86 and offsets for x64.
    data_rng = random.Random(seed + 1)
    bias = 0 if x64 else 0x10000000 + 0x1000
    data = b"".join(struct.pack("<I", bias + data_rng.randrange(size))
                    for _ in range(128))
    built = build(machine="x64" if x64 else "x86", code=code, text_pages=2,
                  data=data,
                  imports={"ntoskrnl.exe": ["ExAllocatePool", "ExFreePool"]},
                  exports={f"e{i}": i * 0x100 for i in range(8)})
    view = _view(built.data)
    seeds = [built.layout.text_va + i for i in range(0, size, 48)]
    return view, seeds


def _soup_x64():
    view, seeds = _soup_view(True, 11)
    return view, {"seeds": seeds}


def _soup_x86():
    view, seeds = _soup_view(False, 23)
    return view, {"seeds": seeds}


def _soup_budget():
    view, seeds = _soup_view(True, 11)
    return view, {"seeds": seeds, "budget": 700}


FIXTURES = {
    "switch_x64": _switch_x64, "switch_x86": _switch_x86,
    "iat_x64": _iat_x64, "overlap_x64": _overlap_x64,
    "bad_bytes_x64": _bad_bytes_x64, "section_end_x64": _section_end_x64,
    "split_low_first": _split_low_first,
    "split_high_first": _split_high_first, "long_run": _long_run,
    "soup_x64": _soup_x64, "soup_x86": _soup_x86,
    "soup_budget": _soup_budget,
}


def _analyze(name: str) -> tuple[engine.Engine, engine.Analysis]:
    view, how = FIXTURES[name]()
    eng = engine.Engine(view,
                        budget=how.get("budget", engine.ANALYSIS_BUDGET))
    return eng, eng.analyze(how.get("seeds"))


def _fingerprint(a: engine.Analysis) -> tuple[int, int, int, bool, str]:
    """(functions, blocks, instructions decoded, truncated, digest of every
    field in the order the analysis holds it)."""
    doc = [
        [[va, f.name,
          [[start, b.end,
            [[i.addr, i.size, i.mnemonic, i.op_str, list(i.ops),
              sorted(i.groups)] for i in b.insns],
            b.edges] for start, b in f.blocks.items()],
          sorted(map(str, f.calls)), sorted(f.xrefs_in)]
         for va, f in a.functions.items()],
        list(a.xrefs_to.items()), list(a.xrefs_from.items()),
        a.indirect_calls, a.data_refs, a.insns_decoded, a.truncated]
    digest = hashlib.sha256(json.dumps(doc).encode()).hexdigest()[:20]
    return (len(a.functions), sum(len(f.blocks) for f in a.functions.values()),
            a.insns_decoded, a.truncated, digest)


# ------------------------------------------------------------ golden rows --

GOLDEN: dict[str, tuple[int, int, int, bool, str]] = {
    "switch_x64": (3, 13, 31, False, "52a332e9400fe6ad788d"),
    "switch_x86": (4, 15, 29, False, "0e4d8714420cb5ee1163"),
    "iat_x64": (3, 3, 14, False, "34c66984ac60957a6847"),
    "overlap_x64": (2, 10, 21, False, "d4a42fb54afe36c99adb"),
    "bad_bytes_x64": (4, 6, 8, False, "7c0dcdd2299a3439db37"),
    "section_end_x64": (1, 1, 8, False, "4c05c1f825fd4ca5efcf"),
    "split_low_first": (2, 2, 10, False, "abb84de9f5d0ad5c79f9"),
    "split_high_first": (2, 2, 10, False, "abb84de9f5d0ad5c79f9"),
    "long_run": (2, 5, 223, False, "39c36d6fc13ed209e33b"),
    "soup_x64": (166, 226, 1303, False, "96af555413cd0c271205"),
    "soup_x86": (164, 232, 1237, False, "2551527a5543e6a2187b"),
    "soup_budget": (69, 106, 703, True, "1d967e4c537b2fc8d181"),
}


@pytest.mark.parametrize("name", list(FIXTURES))
def test_recovery_matches_the_golden_result(name):
    _eng, analysis = _analyze(name)
    assert _fingerprint(analysis) == GOLDEN[name]


def test_fixtures_exercise_what_they_claim():
    _e, a = _analyze("switch_x64")
    edges = [e for f in a.functions.values() for b in f.blocks.values()
             for e in b.edges]
    assert (TEXT + 0x28, "jump") in edges                  # offset table
    assert any(k == "jump_indirect" for _t, k in edges)    # memory jmp
    _e, a = _analyze("switch_x86")
    edges = [e for f in a.functions.values() for b in f.blocks.values()
             for e in b.edges]
    assert (0x10001018, "jump") in edges                   # absolute table
    assert ("kernel32.dll!Sleep", "call") in edges
    assert ("kernel32.dll!ExitProcess", "tail_call") in edges
    _e, a = _analyze("iat_x64")
    assert "ntoskrnl.exe!ExAllocatePoolWithTag" in a.xrefs_to
    assert "ntoskrnl.exe!IoCompleteRequest" in a.xrefs_to
    assert len(a.indirect_calls) == 2 and len(a.data_refs) >= 4
    _e, a = _analyze("section_end_x64")
    last = a.functions[TEXT + 0x1F0].blocks[TEXT + 0x1F0]
    assert last.insns[-1].op_str == "rax, 0x8877665544332211"
    assert last.end == TEXT + 0x202
    for name in ("split_low_first", "split_high_first"):
        _e, a = _analyze(name)
        high = a.functions[TEXT + 0x200].blocks[TEXT + 0x200]
        assert high.insns[0].op_str == "eax, 0xbb"
        assert a.functions[TEXT + 0x1F8].end == TEXT + 0x200    # high's start
    # with no start known there, falling through reads the bytes that follow
    # in the file
    low = engine.Engine(_split_view()).recover_function(TEXT + 0x1F8)
    assert low.blocks[TEXT + 0x1F8].insns[-2].op_str == "eax, 0xaa"
    _e, a = _analyze("long_run")
    assert max(len(b.insns) for f in a.functions.values()
               for b in f.blocks.values()) > 150
    assert _analyze("soup_budget")[1].truncated


# ------------------------------------------- the decode path of the engine --

def test_an_address_is_decoded_once_and_shared():
    _e, a = _analyze("overlap_x64")
    entry = a.functions[TEXT]
    other = a.functions[TEXT + 0x20]
    assert other.blocks[TEXT + 8].insns[0] is entry.blocks[TEXT + 5].insns[1]


def test_shared_operands_cannot_be_changed_in_place():
    _e, a = _analyze("iat_x64")
    ins = a.functions[TEXT].blocks[TEXT].insns[0]
    with pytest.raises(AttributeError):
        ins.ops.append({})
    with pytest.raises(AttributeError):
        ins.groups.add("x")
    assert not hasattr(ins, "__dict__")


def test_an_engine_keeps_no_decode_state():
    eng, _a = _analyze("soup_x64")
    assert not eng._tables and eng._read is None
    view, _how = _switch_x64()
    one = engine.Engine(view)
    one.recover_function(TEXT)
    assert not one._tables and one._read is None


# -------------------------------------------- the reader against capstone --

def _rows(insns) -> list[tuple]:
    return [(i.addr, i.size, i.mnemonic, i.op_str, list(i.ops),
             set(i.groups), i.writes) for i in insns]


def _read(reader, data: bytes, addr: int, count: int) -> list:
    table: dict = {}
    reader(data, addr, count, table)
    return list(table.values())


@pytest.mark.parametrize("bits", [64, 32])
def test_reader_matches_capstone_on_random_bytes(bits):
    from pry.analysis import _csfast
    dec = engine._Decoder(bits)
    reader = _csfast.open_reader(dec)
    assert isinstance(reader, _csfast._FastReader), \
        "the struct reader failed its self-test on this capstone"
    rng = random.Random(bits)
    seen = 0
    for trial in range(400):
        data = bytearray(rng.randbytes(256))
        if trial % 2:           # crowd the stream with prefixes and escapes
            for i in range(0, len(data), 4):
                data[i] = rng.choice(b"\x0f\x48\x66\x67\xf2\xf3\xc4\xc5\x62")
        base = 0x1000 if trial % 4 < 2 else 0x7FF612340000
        pos = 0
        while pos < len(data):
            chunk = bytes(data[pos:])
            want = dec.decode(chunk, base + pos, 64)
            assert _rows(_read(reader, chunk, base + pos, 64)) == _rows(want)
            seen += len(want)
            pos = want[-1].end - base if want else pos + 1
    assert seen > 20_000


@pytest.mark.parametrize("bits", [64, 32])
def test_reader_never_reuses_address_dependent_text(bits):
    """Identical bytes share text and operands, except where the address is
    part of them: every opcode, read at two addresses by one reader."""
    from pry.analysis import _csfast
    dec = engine._Decoder(bits)
    reader = _csfast.open_reader(dec)
    tail = bytes.fromhex("11223344556677089a9bacbd")
    for prefix in (b"", b"\x66", b"\xf2", b"\x48", b"\x0f", b"\x3e",
                   b"\x66\x0f"):
        for op in range(256):
            for modrm in (0x05, 0x40, 0xC0, 0xF8):
                code = prefix + bytes((op, modrm)) + tail
                for addr in (0x401000, 0x7FF612345670):
                    assert _rows(_read(reader, code, addr, 1)) == \
                        _rows(dec.decode(code, addr, 1)), code.hex()


def test_reader_stops_before_an_address_it_holds():
    from pry.analysis import _csfast
    reader = _csfast.open_reader(engine._Decoder(64))
    table: dict = {}
    reader(b"\x90\xc3", 0x1001, 8, table)
    held = table[0x1001]
    reader(b"\x90\x90\xc3", 0x1000, 8, table)
    assert sorted(table) == [0x1000, 0x1001, 0x1002]
    assert table[0x1001] is held


def _break_layout(csfast, monkeypatch):
    def boom(self, dec):
        raise AttributeError("no such field in this capstone")
    monkeypatch.setattr(csfast._FastReader, "__init__", boom)


def _break_values(csfast, monkeypatch):
    real = csfast._FastReader.__call__

    def wrong(self, data, addr, count, table):
        real(self, data, addr, count, table)
        for ins in table.values():
            ins.size += 1
    monkeypatch.setattr(csfast._FastReader, "__call__", wrong)


@pytest.mark.parametrize("how", [_break_layout, _break_values])
def test_a_failing_self_test_falls_back_with_the_same_result(how,
                                                             monkeypatch,
                                                             caplog):
    from pry.analysis import _csfast
    monkeypatch.setattr(_csfast, "_fast_ok", None)
    how(_csfast, monkeypatch)
    reader = _csfast.open_reader(engine._Decoder(64))
    assert not isinstance(reader, _csfast._FastReader)
    assert "self-test" in caplog.text
    for name in ("switch_x64", "switch_x86", "split_low_first", "soup_x64"):
        _e, a = _analyze(name)
        assert _fingerprint(a) == GOLDEN[name], name
