"""Switch tables: followed only when the code proves where the table is and how
long it is, and reported with the case values when those are proven too."""

from __future__ import annotations

import json
import struct

import _pefixture as fx
import pytest
from _pebuild import asm, build

from pry import analysis as _an
from pry.analysis import engine, pe, pseudo
from pry.mcp.tools import bin_engine

pytest.importorskip("keystone")

TEXT = fx.IMAGE_BASE + fx.TEXT_RVA
TABLE = fx.IMAGE_BASE + fx.RDATA_RVA
C0, C1, C2, DEFAULT = TEXT + 0x80, TEXT + 0x90, TEXT + 0xA0, TEXT + 0xB0
CASES = [C0, C1, C2]

# rdx = the image base, as MSVC sets it up
BASE = f"lea rdx, [rip - {fx.TEXT_RVA + 7}]"
# the load and jump through a table of image RVAs, index in rax
JUMP = (f"mov eax, dword ptr [rdx + rax*4 + {fx.RDATA_RVA}];"
        "add rax, rdx; jmp rax")


def _rvas(*targets: int) -> bytes:
    return b"".join(struct.pack("<I", t - fx.IMAGE_BASE if t else 0)
                    for t in targets)


def _image(source: str, *, tables: dict[int, bytes] | None = None,
           cases: dict[int, str] | None = None,
           functions: tuple = ((0, 0x100),)) -> bytes:
    """*source* at the start of .text, "ret" at the case and default labels,
    *tables* in .rdata, one .pdata range per (start, end) in *functions*."""
    code = bytearray(b"\xcc" * 0x100)
    chunks = {0x80: "ret", 0x90: "ret", 0xA0: "ret", 0xB0: "ret",
              **(cases or {}), 0: source}
    for at, text in sorted(chunks.items()):
        raw = asm(text, "x64", TEXT + at)
        assert raw and code[at:at + len(raw)] == b"\xcc" * len(raw), text
        code[at:at + len(raw)] = raw
    return fx.build_pe(
        code=bytes(code),
        pdata=[(fx.TEXT_RVA + s, fx.TEXT_RVA + e) for s, e in functions],
        strings=list((tables or {0: _rvas(*CASES)}).items()))


def _analyze(data: bytes) -> tuple[engine.ImageView, engine.Analysis]:
    view = engine.ImageView(pe.parse(data, layout="file"))
    return view, engine.analyze_image(view)


def _switch(data: bytes) -> engine.Switch:
    _view, a = _analyze(data)
    (switch,) = a.functions[TEXT].switches
    return switch


def _why(a: engine.Analysis, va: int = TEXT) -> list[str]:
    assert not a.functions[va].switches
    return list(a.unresolved.get(va, {}).values())


def _plain(before: str = "cmp ecx, 2", index: str = "mov eax, ecx") -> str:
    return f"{BASE}; {before}; ja {DEFAULT}; {index}; {JUMP}"


def test_a_checked_table_is_followed():
    view, a = _analyze(_image(_plain()))
    fn = a.functions[TEXT]
    (switch,) = fn.switches
    assert switch.targets == tuple(CASES)
    assert switch.default == DEFAULT
    assert (switch.first, switch.step) == (0, 1)
    assert (switch.table, switch.indexed) == (TABLE, None)
    (block,) = [b for b in fn.blocks.values()
                if b.insns[-1].addr == switch.jump]
    assert block.edges == [(c, "jump") for c in CASES]
    assert set(CASES) <= set(fn.blocks)
    assert not a.unresolved


@pytest.mark.parametrize("before,first,step", [
    ("cmp ecx, 2", 0, 1),
    ("sub ecx, 100; cmp ecx, 2", 100, 1),
    ("lea ecx, [rcx - 27]; cmp ecx, 2", 27, 1),
    ("add ecx, 5; cmp ecx, 2", -5, 1),
    ("dec ecx; cmp ecx, 2", 1, 1),
    ("shr ecx, 2; cmp ecx, 2", 0, 4),
    ("shr ecx, 4; sub ecx, 3; cmp ecx, 2", 48, 16),
    ("mov ecx, dword ptr [rcx + 8]; sub ecx, 0x222000; cmp ecx, 2",
     0x222000, 1),
    ("sub ecx, 0x80002000; cmp ecx, 2", 0x80002000, 1),
    # not proven: the arithmetic is not followed, or differs by path
    ("neg ecx; cmp ecx, 2", None, 1),
    ("sub ecx, r8d; cmp ecx, 2", None, 1),
    ("sub ecx, 5; mov dword ptr [rsp + 8], ecx;"
     "mov ecx, dword ptr [rsp + 8]; cmp ecx, 2", None, 1),
    ("test r8d, r8d; je one; sub ecx, 1; jmp done; one: sub ecx, 2;"
     "done: cmp ecx, 2", None, 1),
    ("movzx ecx, ah; cmp ecx, 2", None, 1),
    ("add ch, 1; cmp ecx, 2", None, 1),
])
def test_case_values_come_from_the_arithmetic_before_the_check(
        before, first, step):
    switch = _switch(_image(_plain(before)))
    assert switch.targets == tuple(CASES)
    assert (switch.first, switch.step) == (first, step)


@pytest.mark.parametrize("before,index", [
    ("cmp ah, 2", "movzx eax, ah"),
    ("cmp al, 2", "movzx eax, al"),
    ("cmp ecx, 2", "mov eax, ecx"),     # checked, then the same register
    ("mov eax, ecx; cmp ecx, 2", "nop"),    # copied, then the source checked
    ("mov eax, ecx; cmp eax, 2", "mov eax, ecx"),
])
def test_a_check_on_the_same_bits_counts(before, index):
    assert _switch(_image(_plain(before, index))).targets == tuple(CASES)


@pytest.mark.parametrize("before,index", [
    # ah is not al, either way round
    ("cmp al, 2", "movzx eax, ah"),
    ("cmp ah, 2", "movzx eax, al"),
    # the copy has lost the upper half: its check says nothing of the source's
    ("mov r8d, eax; cmp r8, 2", "nop"),
    ("movsxd rax, ecx; cmp rax, 2", "mov rax, rcx"),
    ("movzx ecx, r8b; movsxd rax, ecx; cmp rax, 2", "mov eax, r8d"),
    ("movzx eax, r8b; cdqe; cmp rax, 2", "mov eax, r8d"),
    # an address made from the cut copy is another address
    ("movzx eax, cl; cmp dword ptr [r8 + rax*4], 2",
     "mov eax, dword ptr [r8 + rcx*4]"),
])
def test_a_check_on_other_bits_does_not_count(before, index):
    _view, a = _analyze(_image(_plain(before, index)))
    assert _why(a) == ["no_bound"]


@pytest.mark.parametrize("source", [
    # masking ah bounds ah, not the byte the switch reads
    "and ah, 3; movzx eax, al",
    # a 16-bit destination leaves the upper half as it was
    f"movsx ax, cl; cmp eax, 2; ja {DEFAULT}",
])
def test_a_partial_register_write_bounds_nothing(source):
    _view, a = _analyze(_image(f"{BASE}; {source}; {JUMP}"))
    assert _why(a) == ["no_bound"]


def test_a_byte_read_into_part_of_a_register_is_no_index_table():
    source = _plain("cmp ecx, 4", (
        "mov eax, ecx;"
        f"movzx ax, byte ptr [rdx + rax + {fx.RDATA_RVA + 0x10}]"))
    _view, a = _analyze(_image(source, tables={0: _rvas(C0, C1, C2),
                                               0x10: bytes([0, 1, 2, 1, 0])}))
    assert _why(a) == ["no_bound"]


def test_a_two_level_switch_has_one_target_per_value():
    source = _plain("cmp ecx, 4", (
        "mov eax, ecx;"
        f"movzx eax, byte ptr [rdx + rax + {fx.RDATA_RVA + 0x10}]"))
    switch = _switch(_image(source, tables={0: _rvas(C0, C1, 0),
                                            0x10: bytes([0, 1, 2, 1, 0])}))
    assert switch.targets == (C0, C1, None, C1, C0)
    assert (switch.table, switch.indexed) == (TABLE, TABLE + 0x10)
    assert (switch.default, switch.first, switch.step) == (DEFAULT, 0, 1)


def test_a_table_of_offsets_from_itself():
    """clang and gcc: the entries are relative to the table."""
    source = (f"lea rdx, [rip + {TABLE - (TEXT + 7)}];"
              f"cmp ecx, 2; ja {DEFAULT}; mov eax, ecx;"
              "movsxd rax, dword ptr [rdx + rax*4]; add rax, rdx; jmp rax")
    offsets = struct.pack("<iii", *(c - TABLE for c in CASES))
    switch = _switch(_image(source, tables={0: offsets}))
    assert switch.targets == tuple(CASES)


@pytest.mark.parametrize("source,reason", [
    # no branch after the compare
    (f"{BASE}; cmp ecx, 2; mov eax, ecx; {JUMP}", "no_bound"),
    # one path does not check
    (f"{BASE}; test r8d, r8d; jne go; cmp ecx, 2; ja {DEFAULT};"
     f"go: mov eax, ecx; {JUMP}", "no_bound"),
    # the upper half of rcx is unknown, and test does not clear it
    (f"{BASE}; test ecx, ecx; cmp ecx, 2; ja {DEFAULT};"
     f"mov eax, dword ptr [rdx + rcx*4 + {fx.RDATA_RVA}];"
     "add rax, rdx; jmp rax", "no_bound"),
    # the same displacement from two places is two different variables
    (f"{BASE}; cmp dword ptr [rip + 0x1000], 2; ja {DEFAULT};"
     f"mov eax, dword ptr [rip + 0x1000]; {JUMP}", "no_bound"),
    # one of the ways in is the function's own entry, which checks nothing
    (f"top: {BASE}; test r8d, r8d; je check; mov eax, ecx; {JUMP};"
     f"check: cmp ecx, 2; ja {DEFAULT}; jmp top", "no_bound"),
    # the table's address is not one constant
    (f"cmp ecx, 2; ja {DEFAULT}; mov eax, ecx; {JUMP}", "base_unknown"),
    # a jump through a pointer is no table
    ("mov rax, qword ptr [rcx]; jmp rax", "not_a_table"),
])
def test_an_unproven_table_is_not_followed(source, reason):
    _view, a = _analyze(_image(source))
    assert _why(a) == [reason]
    assert not set(CASES) & set(a.functions[TEXT].blocks)


@pytest.mark.parametrize("table,reason", [
    (_rvas(C0, TEXT + 0xC0, C2), "entry_outside_function"),
    (_rvas(C0, TABLE, C2), "entry_not_code"),
])
def test_one_bad_entry_drops_the_whole_table(table, reason):
    data = _image(_plain(), tables={0: table},
                  functions=((0, 0xC0), (0xC0, 0x100)),
                  cases={0xC0: "ret"})
    _view, a = _analyze(data)
    assert _why(a) == [reason]
    assert C0 not in a.functions[TEXT].blocks


def test_a_bound_from_before_another_switch_does_not_count():
    second = (f"mov eax, ecx;"
              f"mov eax, dword ptr [rdx + rax*4 + {fx.RDATA_RVA + 0x20}];"
              "add rax, rdx; jmp rax")
    data = _image(_plain(), tables={0: _rvas(*CASES), 0x20: _rvas(*CASES)},
                  cases={0x80: second})
    _view, a = _analyze(data)
    (switch,) = a.functions[TEXT].switches
    assert switch.table == TABLE
    assert list(a.unresolved[TEXT].values()) == ["bound_behind_switch"]


@pytest.mark.parametrize("case,reason", [
    # comes back to the load with any value
    ("mov eax, r8d; jmp {load}", "bound_behind_switch"),
    # comes back with a wider range than the first proof saw
    ("mov eax, r8d; cmp eax, 3; ja {default}; jmp {load}", "unstable"),
])
def test_every_table_is_proven_again_on_the_finished_graph(case, reason):
    head = f"{BASE}; cmp ecx, 2; ja {DEFAULT}; mov eax, ecx"
    load = TEXT + len(asm(head, "x64", TEXT))
    data = _image(f"{head}; {JUMP}", tables={0: _rvas(*CASES, C2)},
                  cases={0x80: case.format(load=load, default=DEFAULT)})
    _view, a = _analyze(data)
    assert _why(a) == [reason]
    edges = [e for b in a.functions[TEXT].blocks.values() for e in b.edges]
    assert not [d for d, k in edges if d in CASES and k == "jump"
                and d != load]


def test_a_table_that_runs_into_another_is_dropped():
    """The second function's table starts inside the first one's."""
    other = TEXT + 0xC0
    second = (f"lea rdx, [rip - {fx.TEXT_RVA + 0xC0 + 7}];"
              f"cmp ecx, 1; ja {other + 0x30}; mov eax, ecx;"
              f"mov eax, dword ptr [rdx + rax*4 + {fx.RDATA_RVA + 4}];"
              "add rax, rdx; jmp rax")
    code = bytearray(b"\xcc" * 0x100)
    code[:] = b"\xcc" * 0x100
    cases = {0xC0: second, 0xF0: "ret", 0xF4: "ret", 0xF8: "ret"}
    data = _image(_plain(), tables={0: _rvas(C0, other + 0x34, other + 0x38)},
                  cases=cases, functions=((0, 0xC0), (0xC0, 0x100)))
    _view, a = _analyze(data)
    assert not a.functions[TEXT].switches
    assert list(a.unresolved[TEXT].values()) == ["entry_outside_function"]
    data = _image(_plain(), tables={0: _rvas(C0, C1, C2)},
                  cases={0xC0: second.replace("cmp ecx, 1", "cmp ecx, 0"),
                         0xF0: "ret"},
                  functions=((0, 0xC0), (0xC0, 0x100)))
    _view, a = _analyze(data)
    assert not a.functions[TEXT].switches, "the first table was read too far"
    assert list(a.unresolved[TEXT].values()) == ["tables_overlap"]


def _x86(relocated: int) -> bytes:
    """An x86 absolute table of three entries, the first *relocated* of them
    listed in .reloc."""
    def code(lay):
        source = (f"cmp ecx, 2; ja {lay.text_va + 0x40};"
                  f"jmp dword ptr [ecx*4 + {lay.data_va}]")
        out = bytearray(asm(source, "x86", lay.text_va))
        out += b"\xcc" * (0x20 - len(out))
        out += b"\xc3" * 0x30
        return bytes(out)

    base = 0x10000000
    text = base + 0x1000
    built = build(machine="x86", code=code, data=bytes(0x40),
                  exports={"f": 0})
    data_rva = built.layout.data_va - base
    table = struct.pack("<III", text + 0x20, text + 0x24, text + 0x28)
    slots = [0x3000 | n * 4 for n in range(relocated)]
    slots += [0] * (len(slots) % 2)
    reloc = struct.pack("<II", data_rva, 8 + 2 * len(slots))
    reloc += struct.pack(f"<{len(slots)}H", *slots)
    blob = bytearray(built.data)
    raw = next(s.raw_off for s in pe.parse(built.data, layout="file").sections
               if s.name == ".data")
    blob[raw:raw + len(table)] = table
    blob[raw + 0x20:raw + 0x20 + len(reloc)] = reloc
    struct.pack_into("<II", blob, 0x80 + 24 + 96 + 5 * 8, data_rva + 0x20,
                     len(reloc))
    return bytes(blob)


@pytest.mark.parametrize("relocated,reasons", [
    (3, []), (2, ["entry_not_relocated"])])
def test_an_x86_absolute_entry_has_to_be_relocated(relocated, reasons):
    _view, a = _analyze(_x86(relocated))
    fn = a.functions[0x10001000]
    assert len(fn.switches) == (not reasons)
    assert list(a.unresolved.get(fn.start, {}).values()) == reasons


def _no_mirrors(value):
    """Without the "<key>_int" twins the envelope strips again."""
    if isinstance(value, dict):
        return {k: _no_mirrors(v) for k, v in value.items()
                if not k.endswith("_int")}
    if isinstance(value, list):
        return [_no_mirrors(v) for v in value]
    return value


def _dispatch(action: str, data: bytes) -> dict:
    class _Cfg:
        def mcp_max_items(self):
            return 0

    class _Ctx:
        cfg = _Cfg()

    out = bin_engine.dispatch(
        _Ctx(), _an, action, data, pe.parse(data, layout="file"), 0,
        target="", func=hex(TEXT), compare_path="", reachability="",
        max_functions=0, max_instructions=0, limit=0, offset=0, fields=None,
        filter="", summary=False, verbosity="full")
    body = getattr(out, "structured_content", None) or out
    body = json.loads(body) if isinstance(body, str) else body
    return _no_mirrors(body.get("data", body))


def test_cfg_and_pseudo_name_the_cases():
    data = _image(_plain("sub ecx, 100; cmp ecx, 3"),
                  tables={0: _rvas(C0, C1, C0, C0)})
    cfg = _dispatch("cfg", data)
    (switch,) = cfg["switches"]
    assert switch["default"] == f"0x{DEFAULT:X}"
    assert switch["cases"] == [{"values": "100, 102..103", "to": f"0x{C0:X}"},
                               {"values": "101", "to": f"0x{C1:X}"}]
    assert "unresolved_jumps" not in cfg
    text = "\n".join(_dispatch("pseudo", data)["lines"])
    assert f"case 100, 102..103: goto loc_{C0:X};" in text
    assert f"default: goto loc_{DEFAULT:X};" in text


def test_cfg_and_pseudo_say_when_values_or_targets_are_unknown():
    data = _image(_plain("neg ecx; cmp ecx, 2"))
    (switch,) = _dispatch("cfg", data)["switches"]
    assert switch["cases"][0] == {"slots": "0", "to": f"0x{C0:X}"}
    assert "slot 0: goto" in "\n".join(_dispatch("pseudo", data)["lines"])

    data = _image(f"{BASE}; mov eax, ecx; {JUMP}")
    cfg = _dispatch("cfg", data)
    (jump,) = cfg["unresolved_jumps"]
    assert jump["reason"] == "no_bound" and "switches" not in cfg
    assert cfg["coverage"]["status"] == "partial"
    assert cfg["coverage"]["limits"] == ["switch_not_followed"]
    assert jump["jump"] in " ".join(cfg["warnings"])
    assert "not followed: no_bound" in "\n".join(
        _dispatch("pseudo", data)["lines"])


def test_a_jump_through_a_plain_pointer_does_not_make_cfg_partial():
    cfg = _dispatch("cfg", _image("jmp qword ptr [rcx + 8]"))
    assert cfg["unresolved_jumps"][0]["reason"] == "not_a_table"
    assert cfg.get("coverage", {}).get("status") != "partial"


def test_single_function_recovery_follows_the_table_too():
    view = engine.ImageView(pe.parse(_image(_plain()), layout="file"))
    fn = engine.Engine(view).recover_function(TEXT)
    assert [s.targets for s in fn.switches] == [tuple(CASES)]
    assert pseudo.pseudo(view, engine.Analysis(view), fn)["lines"]
