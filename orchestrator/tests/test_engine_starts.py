"""Which addresses are functions, and on what evidence: what the file names,
what the code and its exception tables lead to, and whose address is taken."""

from __future__ import annotations

import struct

import pytest
from _pebuild import TEXT_RVA, asm, build

from pry.analysis import engine, pe

pytest.importorskip("keystone")

BASES = {"x86": 0x10000000, "x64": 0x180000000}
DATA_RVA = 0x3000
TEXT = BASES["x86"] + TEXT_RVA
DATA = BASES["x86"] + DATA_RVA
TEXT64 = BASES["x64"] + TEXT_RVA
DATA64 = BASES["x64"] + DATA_RVA
# data directory indices
EXCEPTION, RELOC, TLS, LOADCFG = 3, 5, 9, 10


def _words(*values: int, width: int = 4) -> bytes:
    return b"".join(v.to_bytes(width, "little") for v in values)


def _relocations(machine: str, slots: list[int]) -> bytes:
    """A .reloc directory that patches the words at the VAs *slots*."""
    kind = 10 if machine == "x64" else 3
    pages: dict[int, list[int]] = {}
    for va in slots:
        rva = va - BASES[machine]
        pages.setdefault(rva & ~0xFFF, []).append(kind << 12 | rva & 0xFFF)
    out = bytearray()
    for page, entries in sorted(pages.items()):
        entries += [0] * (len(entries) & 1)
        out += struct.pack("<II", page, 8 + 2 * len(entries))
        out += struct.pack(f"<{len(entries)}H", *entries)
    return bytes(out)


def _image(code: dict[int, str | bytes], *, machine: str = "x86",
           data: dict[int, bytes] | None = None, relocs: list[int] = (),
           directories: dict[int, tuple[int, int]] | None = None,
           exports: dict[str, int] | None = None) -> bytes:
    """*code* (assembly or bytes) at offsets into .text, int3 between;
    *data* at offsets into .data; *relocs* the VAs of the words the loader
    patches; *directories* index -> (offset into .data, size)."""
    text = bytearray(b"\xcc" * 0x400)
    for at, source in sorted(code.items()):
        raw = source if isinstance(source, bytes) \
            else asm(source, machine, BASES[machine] + TEXT_RVA + at)
        assert raw and text[at:at + len(raw)] == b"\xcc" * len(raw), source
        text[at:at + len(raw)] = raw
    blob = bytearray(max([0x800] + [at + len(raw)
                                    for at, raw in (data or {}).items()]))
    for at, raw in (data or {}).items():
        blob[at:at + len(raw)] = raw
    directories = dict(directories or {})
    if relocs:
        raw = _relocations(machine, list(relocs))
        directories[RELOC] = (len(blob), len(raw))
        blob += raw
    built = build(machine=machine, code=bytes(text), data=bytes(blob),
                  exports=exports)
    out = bytearray(built.data)
    table = 0x80 + 24 + (112 if machine == "x64" else 96)
    for index, (at, size) in directories.items():
        struct.pack_into("<II", out, table + index * 8, DATA_RVA + at, size)
    return bytes(out)


def _view(data: bytes) -> engine.ImageView:
    return engine.ImageView(pe.parse(data, layout="file"))


def _analyze(data: bytes, **kw) -> engine.Analysis:
    return engine.analyze_image(_view(data), **kw)


# --------------------------------------------------------------- the tables --

def _load_config(*, seh: tuple[int, int] = (0, 0),
                 guard: tuple[int, int] = (0, 0), flags: int = 0) -> bytes:
    """A 32-bit load config: (table VA, count) of each table."""
    out = bytearray(0x5C)
    struct.pack_into("<I", out, 0, len(out))
    struct.pack_into("<II", out, 0x40, *seh)
    struct.pack_into("<II", out, 0x50, *guard)
    struct.pack_into("<I", out, 0x58, flags)
    return bytes(out)


def _tls(callbacks_va: int) -> bytes:
    return _words(0, 0, 0, callbacks_va, 0, 0)


def test_the_tables_are_read_as_rvas():
    img = pe.parse(_image(
        {0: "ret"},
        data={0: _load_config(seh=(DATA + 0x100, 2), guard=(DATA + 0x120, 2),
                              flags=1 << 28),
              0x100: _words(0x1010, 0x1020),
              0x120: _words(0x1030) + b"\0" + _words(0x1040) + b"\0",
              0x140: _tls(DATA + 0x160),
              0x160: _words(TEXT + 0x50, TEXT + 0x60, 0, TEXT + 0x70)},
        relocs=[DATA + 0x160, DATA + 0x164],
        directories={LOADCFG: (0, 0x5C), TLS: (0x140, 24)}), layout="file")
    base = BASES["x86"]
    assert img.safe_seh_handlers(base) == [0x1010, 0x1020]
    assert img.guard_functions(base) == [0x1030, 0x1040]
    assert img.tls_callbacks(base) == [0x1050, 0x1060]
    assert img.relocations() == [DATA_RVA + 0x160, DATA_RVA + 0x164]


@pytest.mark.parametrize("count", [0xFFFFFFFF, 1 << 24])
def test_a_table_count_past_the_file_stops_with_the_file(count):
    data = _image({0: "ret"}, data={0: _load_config(
        seh=(DATA + 0x100, count), guard=(0x10, count))},
        directories={LOADCFG: (0, 0x5C)})
    img = pe.parse(data, layout="file")
    assert len(img.safe_seh_handlers(BASES["x86"])) <= len(data) // 4
    assert img.guard_functions(BASES["x86"]) == []      # below the image


def test_callbacks_and_relocations_of_a_corrupt_image_end():
    data = _image({0: "ret"}, data={0: _tls(DATA + 0x100),
                                    0x100: _words(*[TEXT] * 600),
                                    0xC00: _words(0, 7)},
                  directories={TLS: (0, 24), RELOC: (0xC00, 0xFFFFFFFF)})
    img = pe.parse(data, layout="file")
    assert len(img.tls_callbacks(BASES["x86"])) == pe.MAX_TLS_CALLBACKS
    assert img.relocations() == []


def test_an_export_without_a_name_can_be_forwarded_too():
    data = bytearray(_image({0: "ret"}, exports={"f": 0}))
    img = pe.parse(bytes(data), layout="file")
    at, _size = img.directories[0]
    raw = img.rva_to_off(at)
    struct.pack_into("<I", data, 0x80 + 24 + 96 + 4, 0x800)     # its size
    head = list(struct.unpack_from("<IIHHIIIIIII", data, raw))
    head[7] = 0                         # no names: f is ordinal 1 only
    struct.pack_into("<IIHHIIIIIII", data, raw, *head)
    slot = img.rva_to_off(head[8])
    struct.pack_into("<I", data, slot, head[4])     # the dll's name string
    img = pe.parse(bytes(data), layout="file")
    assert [(e["name"], e["forwarder"]) for e in img.exports] \
        == [(None, img.exports_dll_name)]


def test_the_load_config_goes_by_its_own_size():
    """x86 linkers leave 0x40 in the data directory; the loader reads on."""
    img = pe.parse(_image(
        {0: "ret"}, data={0: _load_config(seh=(DATA + 0x100, 1)),
                          0x100: _words(0x1010)},
        directories={LOADCFG: (0, 0x40)}), layout="file")
    assert img.safe_seh_handlers(BASES["x86"]) == [0x1010]


# ------------------------------------------------------ followed by the code --

def _found(a: engine.Analysis, text: int = TEXT) -> dict[int, str]:
    """{offset into .text: origin} of every function."""
    return {va - text: fn.origin for va, fn in a.functions.items()}


def _addresses(fn: engine.Function) -> set[int]:
    return {i.addr for b in fn.blocks.values() for i in b.insns}


@pytest.mark.parametrize("machine", ["x86", "x64"])
def test_a_call_target_is_a_function(machine):
    text = BASES[machine] + TEXT_RVA
    a = _analyze(_image(
        {0: f"call {text + 0x20}; ret", 0x20: f"call {text + 0x40}; ret",
         0x40: "ret"}, machine=machine, exports={"f": 0}))
    assert _found(a, text) == {0: "export", 0x20: "call", 0x40: "call"}
    assert a.functions[text + 0x20].xrefs_in == {text}
    assert a.functions[text].name == "f"


def test_a_call_to_the_next_instruction_only_reads_eip():
    a = _analyze(_image({0: f"call {TEXT + 5}; pop eax; ret"},
                        exports={"f": 0}))
    assert _found(a) == {0: "export"}


def test_a_call_that_never_returns_does_not_swallow_the_next_function():
    # f calls g and ends there; h follows with no padding
    a = _analyze(_image(
        {0: f"call {TEXT + 0x40}", 5: f"call {TEXT + 0x60}; ret",
         0x40: "ret", 0x60: "ret"}, exports={"f": 0, "h": 5}))
    f = a.functions[TEXT]
    assert _addresses(f) == {TEXT}
    assert f.calls == {TEXT + 0x40}
    assert a.functions[TEXT + 0x40].xrefs_in == {TEXT}
    assert a.functions[TEXT + 0x60].xrefs_in == {TEXT + 5}


def test_a_function_found_late_is_cut_out_of_the_one_that_ran_into_it():
    """f runs into g before the call to g is seen, in k."""
    a = _analyze(_image(
        {0: f"call {TEXT + 0x80}", 5: f"mov eax, dword ptr [{DATA}];"
            f"call {TEXT + 0x60}; ret",
         0x40: f"call {TEXT + 5}; ret", 0x60: "ret",
         0x80: f"call {TEXT + 0x40}; ret"}, exports={"f": 0}))
    assert _found(a) == {0: "export", 5: "call", 0x40: "call",
                         0x60: "call", 0x80: "call"}
    f, g = a.functions[TEXT], a.functions[TEXT + 5]
    assert _addresses(f) == {TEXT}
    assert f.calls == {TEXT + 0x80}
    assert f.size == 5
    g_call = TEXT + 10
    assert g_call in _addresses(g)
    assert a.functions[TEXT + 0x60].xrefs_in == {g_call}
    assert a.xrefs_to[DATA] == [{"from": TEXT + 5, "kind": "data"}]
    assert a.data_refs == [{"from": TEXT + 5, "to": DATA}]
    assert a.insns_decoded == sum(len(b.insns) for fn in a.functions.values()
                                  for b in fn.blocks.values())


def _chained(source: dict[int, str], ranges: list[tuple[int, int]],
             data: dict[int, bytes] | None = None, **kw) -> bytes:
    """PE64 with a .pdata range per (start, end); every one after the first is
    chained to the first."""
    parent = struct.pack("<III", TEXT_RVA + ranges[0][0],
                         TEXT_RVA + ranges[0][1], DATA_RVA + 0x100)
    table = b"".join(struct.pack(
        "<III", TEXT_RVA + s, TEXT_RVA + e,
        DATA_RVA + (0x100 if n == 0 else 0x110))
        for n, (s, e) in enumerate(ranges))
    return _image(source, machine="x64",
                  data={0: table, 0x100: b"\x01\0\0\0",
                        0x110: b"\x21\0\0\0" + parent, **(data or {})},
                  directories={EXCEPTION: (0, len(table))}, **kw)


def test_the_later_ranges_of_a_pdata_family_stay_part_of_it():
    a = _analyze(_chained(
        {0: f"test ecx, ecx; jz {TEXT64 + 0x20}; ret", 0x20: "ret"},
        [(0, 5), (0x20, 0x21)]))
    assert _found(a, TEXT64) == {0: "pdata", 0x20: "pdata"}
    assert TEXT64 + 0x20 in a.functions[TEXT64].blocks


def test_discovery_stops_at_the_budget():
    code = {i * 0x10: f"call {TEXT + (i + 1) * 0x10}; ret"
            for i in range(20)}
    data = _image({**code, 0x140: "ret"}, exports={"f": 0})
    assert len(_analyze(data).functions) == 21
    cut = _analyze(data, budget=10)
    assert cut.truncated
    assert len(cut.functions) == 5


def test_the_bytes_in_blocks_are_counted_once():
    a = _analyze(_image(
        {0: f"call {TEXT + 0x10}; ret",
         0x10: f"test eax, eax; jz {TEXT + 0x14}; ret"},
        exports={"f": 0, "g": 0x10}))
    assert a.code_bytes == 0x1000
    assert a.reached_bytes == 6 + 5


def test_one_function_is_recovered_without_discovery():
    view = _view(_image({0: f"call {TEXT + 0x20}; ret", 0x20: "ret"}))
    eng = engine.Engine(view)
    fn = eng.recover_function(TEXT)
    assert set(eng.result.functions) == {TEXT}
    assert (fn.origin, fn.calls) == ("seed", {TEXT + 0x20})
    assert eng.result.xrefs_to[TEXT + 0x20] == [{"from": TEXT, "kind": "call"}]


# -------------------------------------------------------- named by the file --

def test_the_tables_of_the_file_name_functions():
    a = _analyze(_image(
        {0: "ret", 0x10: "ret", 0x20: "ret", 0x30: "ret", 0x40: "ret"},
        data={0: _load_config(seh=(DATA + 0x100, 2), guard=(DATA + 0x120, 2)),
              0x100: _words(TEXT_RVA + 0x10, TEXT_RVA + 0x20),
              0x120: _words(TEXT_RVA + 0x20, TEXT_RVA + 0x30),
              0x140: _tls(DATA + 0x160), 0x160: _words(TEXT + 0x40, 0)},
        directories={LOADCFG: (0, 0x40), TLS: (0x140, 24)},
        exports={"f": 0}))
    assert _found(a) == {0: "export", 0x10: "seh", 0x20: "guard",
                         0x30: "guard", 0x40: "tls"}


def test_an_export_that_is_data_is_no_function():
    """32-bit system files keep their export directory and constants in .text:
    a forwarded export is a string there, others are tables and numbers."""
    img = pe.parse(_image(
        {0: "ret", 0x20: b"NTDLL.RtlAllocateHeap\0",
         0x40: _words(TEXT), 0x50: b"\0\0\x20\0", 0x60: "ret"},
        exports={"f": 0, "forwarded": 0x20, "table": 0x40, "number": 0x50,
                 "g": 0x60},
        relocs=[TEXT + 0x40]), layout="file")
    # as the parser says it when the string lies in the export directory
    next(e for e in img.exports if e["name"] == "forwarded")["forwarder"] = \
        "NTDLL.RtlAllocateHeap"
    view = engine.ImageView(img)
    assert _found(engine.analyze_image(view)) == {0: "export", 0x60: "export"}
    assert "forwarded" not in view.names.values()
    assert {"table", "number"} <= set(view.names.values())


def test_a_guard_count_past_its_table_names_nothing_else():
    a = _analyze(_image(
        {0: "ret", 0x10: "ret"},
        data={0: _load_config(guard=(DATA + 0x100, 0xFFFFFFFF)),
              0x100: _words(TEXT_RVA + 0x10)},
        directories={LOADCFG: (0, 0x5C)}, exports={"f": 0}))
    assert _found(a) == {0: "export", 0x10: "guard"}


# --------------------------------------------------------- exception tables --

def _scopes(header: bytes, level: int) -> bytes:
    """One __try with a filter at .text+0x40 and a handler at .text+0x50."""
    return header + _words(level, TEXT + 0x40, TEXT + 0x50)


@pytest.mark.parametrize("table", [
    _scopes(_words(0xFFFFFFFE, 0, 0xFFFFFFD8, 0), 0xFFFFFFFE),  # handler4
    _scopes(b"", 0xFFFFFFFF),                                   # handler3
])
def test_the_filters_and_handlers_of_a_try_are_part_of_the_function(table):
    a = _analyze(_image(
        {0: f"push {DATA + 0x100}; mov eax, dword ptr [ecx];"
            f"jmp {TEXT + 0x60}",
         0x40: "mov eax, 1; ret",
         0x50: f"call {TEXT + 0x80}; jmp {TEXT + 0x60}",
         0x60: "ret", 0x80: "ret"},
        data={0x100: table}, exports={"f": 0}))
    assert _found(a) == {0: "export", 0x80: "call"}
    assert {TEXT + 0x40, TEXT + 0x50} <= set(a.functions[TEXT].blocks)
    assert a.functions[TEXT + 0x80].xrefs_in == {TEXT + 0x50}


def test_a_switch_is_not_proven_past_a_handler_that_nothing_jumps_to():
    """The handler runs into the switch: nothing bounds the index there."""
    a = _analyze(_image(
        {0: f"push {DATA + 0x100}; cmp ecx, 1; ja {TEXT + 0x30};"
            f"jmp {TEXT + 0x20}",
         0x20: f"jmp dword ptr [ecx*4 + {DATA + 0x140}]",
         0x30: "ret", 0x34: "ret",
         0x40: "mov eax, 1; ret", 0x50: f"jmp {TEXT + 0x20}"},
        data={0x100: _scopes(b"", 0xFFFFFFFF),
              0x140: _words(TEXT + 0x30, TEXT + 0x34)},
        relocs=[DATA + 0x140, DATA + 0x144], exports={"f": 0}))
    assert not a.functions[TEXT].switches
    assert list(a.unresolved[TEXT].values()) == ["no_bound"]


def _funcinfo(at: int, unwind: int, catch: int) -> dict[int, bytes]:
    """A C++ FuncInfo at .data+*at* with one unwind action and one catch."""
    return {at: _words(0x19930522, 1, DATA + at + 0x40, 1, DATA + at + 0x60,
                       0, 0, 0, 1),
            at + 0x40: _words(0xFFFFFFFF, unwind),
            at + 0x60: _words(0, 0, 1, 1, DATA + at + 0x80),
            at + 0x80: _words(0, 0, 0, catch)}


@pytest.mark.parametrize("leave", ["ret", "pop ecx; ret"])
def test_the_funclets_of_a_funcinfo_are_functions_and_the_way_back_is_not(
        leave):
    a = _analyze(_image(
        {0: f"mov eax, {DATA + 0x200}; ret",
         0x20: "ret",                                   # after the try
         0x40: f"lea ecx, [ebp - 4]; jmp {TEXT + 0x100}",
         0x60: f"mov eax, {TEXT + 0x20}; {leave}",      # the catch
         0x100: "ret"},
        data=_funcinfo(0x200, TEXT + 0x40, TEXT + 0x60), exports={"f": 0}))
    assert _found(a) == {0: "export", 0x40: "unwind", 0x60: "catch",
                         0x100: "tail"}


# ------------------------------------------------------ jumps that leave it --

def test_the_target_of_a_stub_is_a_function():
    a = _analyze(_image({0: f"jmp {TEXT + 0x20}", 0x20: "ret"},
                        exports={"f": 0}))
    assert _found(a) == {0: "export", 0x20: "tail"}
    f = a.functions[TEXT]
    assert _addresses(f) == {TEXT}
    assert f.blocks[TEXT].edges == [(TEXT + 0x20, "tail_call")]
    assert a.functions[TEXT + 0x20].xrefs_in == {TEXT}


@pytest.mark.parametrize("target,before,exports,tail", [
    (0x40, b"\xcc", {"f": 0x20, "g": 0x30}, True),   # g lies between
    (0x10, b"\xc3", {"f": 0x20}, True),              # it lies before f
    (0x40, b"\xcc", {"f": 0x20}, False),             # maybe f's cold part
    (0x44, b"\xcc", {"f": 0x20, "g": 0x30}, False),  # not aligned
    (0x40, b"\x00", {"f": 0x20, "g": 0x30}, False),  # no end before it
])
def test_a_jump_leaves_the_function_only_where_it_cannot_be_part_of_it(
        target, before, exports, tail):
    code = {0x20: f"nop; jmp {TEXT + target}", 0x30: "ret",
            target - 1: before, target: b"\xc3"}
    a = _analyze(_image(code, exports=exports))
    assert (TEXT + target in a.functions) == tail
    assert (TEXT + target in a.functions[TEXT + 0x20].blocks) != tail


def test_a_jump_out_of_a_pdata_range_to_code_without_one_is_a_tail_call():
    a = _analyze(_chained({0: f"nop; jmp {TEXT64 + 0x24}", 0x24: "ret"},
                          [(0, 6)]))
    assert _found(a, TEXT64) == {0: "pdata", 0x24: "tail"}


def test_a_jump_to_the_next_instruction_goes_on_in_the_function():
    """The .pdata range ends at the epilogue: `jmp $+2; jmp rax` after it."""
    a = _analyze(_chained({0: b"\x90\xeb\x00\xff\xe0"}, [(0, 3)]))
    assert _found(a, TEXT64) == {0: "pdata"}
    assert TEXT64 + 3 in a.functions[TEXT64].blocks


def test_a_loop_entered_at_its_condition_is_one_function():
    """`jmp cond; body: ...; cond: ...; jnz body; ret`"""
    a = _analyze(_image({0: f"jmp {TEXT + 0x12}; nop",
                         3: b"\x90" * 0xF,
                         0x12: f"test ecx, ecx; jnz {TEXT + 3}; ret"},
                        exports={"f": 0}))
    assert _found(a) == {0: "export"}
    assert TEXT + 0x12 in a.functions[TEXT].blocks


# ----------------------------------------------------------- addresses taken --

def _pointed(code: dict, at: list[int], **kw) -> set[int]:
    """The offsets found through pointers to them in .data, plus the image's
    own relocations; f is exported at .text+0x80."""
    data = {0: _words(*(TEXT + off for off in at))}
    relocs = [DATA + 4 * n for n in range(len(at))] + kw.pop("relocs", [])
    a = _analyze(_image({0x80: "ret", **code}, data=data, relocs=relocs,
                        exports={"f": 0x80}, **kw))
    return {va for va, origin in _found(a).items() if origin == "pointer"}


@pytest.mark.parametrize("before,taken", [
    (b"\xcc", True), (b"\x90", True), (b"\xc3", True), (b"\xc2\x08\x00", True),
    (b"\xe9\x00\x00\x00\x00", True), (b"\xe8\x00\x00\x00\x00", True),
    (b"\xeb\x00", True), (b"\x8b\xc1", False), (b"\x00", False),
    (b"\x74\xcc", False), (b"\x75\x90", False),    # a branch, not padding
])
def test_a_pointer_counts_when_code_ends_before_its_target(before, taken):
    assert _pointed({0x40 - len(before): before, 0x40: "ret"},
                    [0x40]) == ({0x40} if taken else set())


def test_the_first_byte_of_a_section_needs_nothing_before_it():
    assert _pointed({0: "ret"}, [0]) == {0}


@pytest.mark.parametrize("body", [
    b"\x00\x00\xc3",            # zeros
    b"\xf4\xc3",                # hlt
    b"\x61\x00\x62\x00",        # text: popal, ...
    b"\x27\xc3",                # daa
    b"\xcc",                    # nothing but padding
    b"\x90" * 80 + b"\xc3",     # no end in sight
])
def test_data_in_the_text_section_is_no_function(body):
    assert _pointed({0xF0 - 1: b"\xcc", 0xF0: body}, [0xF0]) == set()


def test_what_a_pointer_leads_to_leads_on():
    assert _pointed({0x40: f"call {TEXT + 0x60}; push {TEXT + 0xA0}; ret",
                     0x60: "ret", 0xA0: "ret"}, [0x40],
                    relocs=[TEXT + 0x46]) == {0x40, 0xA0}


def test_a_pointer_into_a_recovered_block_is_no_function():
    assert _pointed({0x40: "nop; nop; ret"}, [0x40, 0x41]) == {0x40}


@pytest.mark.parametrize("before,taken", [(b"\xc3", True), (b"\x00", False)])
def test_an_address_in_an_instruction_is_taken(before, taken):
    a = _analyze(_image(
        {0: f"push {TEXT + 0x40}; ret", 0x3F: before, 0x40: "ret"},
        relocs=[TEXT + 1], exports={"f": 0}))
    assert (_found(a).get(0x40) == "pointer") == taken


@pytest.mark.parametrize("source,relocs", [
    (f"mov eax, dword ptr [{TEXT + 0x40}]; ret", [TEXT + 1]),   # an operand
    (f"cmp eax, {TEXT + 0x40}; ret", [DATA]),   # not relocated: a number
])
def test_a_number_or_a_memory_operand_is_no_pointer(source, relocs):
    a = _analyze(_image({0: source, 0x40: "ret"}, relocs=relocs,
                        exports={"f": 0}))
    assert set(_found(a)) == {0}


@pytest.mark.parametrize("before,taken", [
    (b"\xcc", True), (b"\xc3", False), (b"\xeb\xcc", False)])
def test_a_pointer_inside_the_text_section_counts_after_padding_only(
        before, taken):
    a = _analyze(_image(
        {0: "ret", 0x20: _words(TEXT + 0x40), 0x40 - len(before): before,
         0x40: "ret"},
        relocs=[TEXT + 0x20], exports={"f": 0}))
    assert (_found(a).get(0x40) == "pointer") == taken


def test_with_a_guard_table_only_data_after_padding_counts():
    a = _analyze(_image(
        {0: f"push {TEXT + 0x40}; ret", 0x3F: b"\xc3", 0x40: "ret",
         0x5F: b"\xc3", 0x60: "ret", 0x80: "ret", 0xA0: "ret"},
        data={0: _load_config(guard=(DATA + 0x100, 1)),
              0x100: _words(TEXT_RVA + 0xA0),
              0x200: _words(TEXT + 0x60, TEXT + 0x80)},
        relocs=[TEXT + 1, DATA + 0x200, DATA + 0x204],
        directories={LOADCFG: (0, 0x5C)}, exports={"f": 0}))
    assert _found(a) == {0: "export", 0x80: "pointer", 0xA0: "guard"}


def test_without_relocations_aligned_data_words_are_pointers():
    a = _analyze(_image(
        {0: "ret", 0x40: "ret", 0x50: "ret", 0x60: "ret",
         0x10: f"push {TEXT + 0x60}; ret"},
        data={0: _words(TEXT + 0x40), 9: _words(TEXT + 0x50)},
        exports={"f": 0, "g": 0x10}))
    assert _found(a) == {0: "export", 0x10: "export", 0x40: "pointer",
                         0x60: "pointer"}


def test_the_entries_of_an_unresolved_jump_table_are_no_functions():
    table = _words(TEXT + 0x20, TEXT + 0x30, 0, TEXT + 0x40)
    a = _analyze(_image(
        {0: f"mov eax, dword ptr [esp + 4]; jmp dword ptr [eax*4 + {DATA}]",
         0x20: "ret", 0x30: "ret", 0x40: "ret"},
        data={0: table}, relocs=[DATA, DATA + 4, DATA + 12],
        exports={"f": 0}))
    assert list(a.unresolved[TEXT].values()) == ["no_bound"]
    assert _found(a) == {0: "export", 0x40: "pointer"}


def test_an_address_loaded_by_lea_or_kept_in_data_is_taken_in_64_bit():
    a = _analyze(_image(
        {0: f"lea rcx, [rip + {0x40 - 7}]; ret", 0x40: "ret", 0x60: "ret"},
        machine="x64", data={0: _words(TEXT64 + 0x60, width=8)},
        relocs=[DATA64], exports={"f": 0}))
    assert _found(a, TEXT64) == {0: "export", 0x40: "pointer",
                                 0x60: "pointer"}


def test_a_handler_is_no_pointer_before_its_function_has_been_found():
    """The function that pushes the table is itself found through a pointer,
    after the handler's in address order."""
    a = _analyze(_image(
        {0: "ret", 0x3F: b"\xc3", 0x40: "mov eax, 1; ret",
         0x60: f"push {DATA + 0x100}; ret"},
        data={0: _words(TEXT + 0x60),
              0x100: _words(0xFFFFFFFF, 0, TEXT + 0x40)},
        relocs=[DATA, DATA + 0x108, TEXT + 0x61], exports={"f": 0}))
    assert _found(a) == {0: "export", 0x60: "pointer"}
    assert TEXT + 0x40 in a.functions[TEXT + 0x60].blocks


def test_a_call_names_a_function_that_a_pointer_found_first():
    a = _analyze(_image(
        {0: "ret", 0x3F: b"\xc3", 0x40: "ret",
         0x50: f"call {TEXT + 0x40}; ret"},
        data={0: _words(TEXT + 0x40, TEXT + 0x50)},
        relocs=[DATA, DATA + 4], exports={"f": 0}))
    assert _found(a) == {0: "export", 0x40: "call", 0x50: "pointer"}


def test_the_jumps_of_code_a_stub_ran_into_are_not_the_stubs():
    """f is a stub for the function at 0x40, whose own jump goes over g to an
    aligned, padded part of it: seen from the stub, g lies between."""
    a = _analyze(_image(
        {0: f"jmp {TEXT + 0x40}",
         0x20: "ret",
         0x40: f"nop; jmp {TEXT + 0x60}",
         0x60: "ret"},
        exports={"f": 0, "g": 0x20}))
    assert _found(a) == {0: "export", 0x20: "export", 0x40: "tail"}
    assert TEXT + 0x60 in a.functions[TEXT + 0x40].blocks


def test_a_pointer_to_a_table_is_no_function():
    assert _pointed({0x40: _words(TEXT + 0x80) + b"\xc3\xc3"}, [0x40],
                    relocs=[TEXT + 0x40]) == set()


@pytest.mark.parametrize("own", [f"call {TEXT + 0x30}", "nop"])
def test_a_jump_over_a_block_the_function_calls_stays_inside_it(own):
    """A __finally block lies inside its function, which calls it."""
    a = _analyze(_image(
        {0: f"call {TEXT + 0x30}; ret",
         0x20: f"{own}; jmp {TEXT + 0x40}", 0x30: "ret", 0x40: "ret"},
        exports={"f": 0, "g": 0x20}))
    assert (TEXT + 0x40 in a.functions) == (own == "nop")


@pytest.mark.parametrize("leave,tail", [
    ("pop ebp", True), ("leave", True), ("pop esi", False)])
def test_a_jump_right_after_the_frame_is_gone_is_a_tail_call(leave, tail):
    a = _analyze(_image(
        {0: f"push ebp; mov ebp, esp; {leave}; jmp {TEXT + 0x26}",
         0x26: "ret"}, exports={"f": 0}))
    assert _found(a) == ({0: "export", 0x26: "tail"} if tail
                         else {0: "export"})


def test_a_dispatch_moved_out_of_its_function_stays_part_of_it():
    """MSVC moves some switches out of line, without unwind data: the bound
    was checked before the jump there."""
    dispatch = 0x44
    a = _analyze(_chained(
        {0: f"cmp edx, 1; ja {TEXT64 + 0x14}; jmp {TEXT64 + dispatch}",
         0x10: "ret", 0x14: "ret", 0x18: "ret",
         dispatch: "movsxd rax, edx;"
                   f"lea r8, [rip - {TEXT_RVA + dispatch + 10}];"
                   f"mov eax, dword ptr [r8 + rax*4 + {DATA_RVA + 0x200}];"
                   "add rax, r8; jmp rax"},
        [(0, 0x20)], data={0x200: _words(TEXT_RVA + 0x10, TEXT_RVA + 0x18)}))
    assert _found(a, TEXT64) == {0: "pdata"}
    (switch,) = a.functions[TEXT64].switches
    assert switch.targets == (TEXT64 + 0x10, TEXT64 + 0x18)


def test_a_cold_chunk_that_jumps_back_stays_part_of_its_function():
    """It has no unwind data either, but it leads back into the range that
    jumped to it."""
    a = _analyze(_chained(
        {0: f"test ecx, ecx; jmp {TEXT64 + 0x44}", 0x10: "ret",
         0x44: f"call {TEXT64 + 0x60}; jmp {TEXT64 + 0x10}", 0x60: "ret"},
        [(0, 0x11)]))
    assert _found(a, TEXT64) == {0: "pdata", 0x60: "call"}
    assert TEXT64 + 0x44 in a.functions[TEXT64].blocks


def test_a_funcinfo_with_counts_no_compiler_writes_names_nothing():
    data = _funcinfo(0x200, TEXT + 0x40, TEXT + 0x60)
    data[0x200] = _words(0x19930522, 0xFFFFFFFF) + data[0x200][8:]
    a = _analyze(_image(
        {0: f"mov eax, {DATA + 0x200}; ret", 0x40: "ret", 0x60: "ret"},
        data=data, exports={"f": 0}))
    # (the map entries themselves are still pointers in data)
    assert set(_found(a).values()) == {"export", "pointer"}


def test_a_stub_that_leads_nowhere_does_not_hide_the_other_jumps():
    a = _analyze(_image(
        {0: b"\xe9\x00\x00\x00\x70",          # a stub out of the image
         0x10: "ret", 0x20: f"nop; jmp {TEXT + 0x10}"},
        exports={"f": 0, "g": 0x20}))
    assert _found(a)[0x10] == "tail"
