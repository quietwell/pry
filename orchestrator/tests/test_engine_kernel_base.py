"""The same code based in kernel space must analyze like it does at a low base.

The decoder reports branch targets and absolute displacements as signed
numbers, so at an address with the top bit set they read as negative: taken
branches vanished from kernel images, and x86 ones lost their IAT calls and
data references.
"""

from __future__ import annotations

import re
import struct

import pytest
from _pebuild import build

from pry.analysis import audit, engine, pe, pseudo
from pry.mcp.tools import bin_engine


def _rel32(next_va: int, target: int) -> bytes:
    return struct.pack("<i", target - next_va)


def _x64(lay) -> bytes:
    text = lay.text_va
    code = bytearray(b"\xcc" * 0x60)

    def put(at: int, raw: bytes) -> None:
        code[at:at + len(raw)] = raw

    def near(at: int, opcode: bytes, target: int) -> None:
        end = at + len(opcode) + 4
        put(at, opcode + _rel32(text + end, target))

    put(0x00, b"\x85\xc9")                          # test ecx, ecx
    put(0x02, b"\x74\x0c")                          # je 0x10
    near(0x04, b"\x0f\x85", text + 0x20)            # jne 0x20
    near(0x0a, b"\xe8", text + 0x40)                # call leaf
    put(0x0f, b"\xc3")
    near(0x10, b"\x48\x8d\x05", lay.data_va)        # lea rax, [data]
    put(0x17, b"\xe2\xf7")                          # loop 0x10
    near(0x19, b"\xe9", text + 0x40)                # tail jmp leaf
    near(0x20, b"\xff\x15", lay.iat["ntoskrnl.exe!ExFreePool"])
    put(0x26, b"\x75\xf8\xeb\x06")                  # jne 0x20; jmp 0x30
    near(0x30, b"\x48\x8b\x05", lay.data_va + 8)    # mov rax, [data+8]
    put(0x37, b"\xc3")
    put(0x40, b"\x31\xc0\xc3")                      # leaf
    return bytes(code)


def _x86(lay) -> bytes:
    text = lay.text_va
    code = bytearray(b"\xcc" * 0x60)

    def put(at: int, raw: bytes) -> None:
        code[at:at + len(raw)] = raw

    def absolute(at: int, opcode: bytes, va: int) -> None:
        put(at, opcode + struct.pack("<I", va))

    put(0x00, b"\x85\xc9")                          # test ecx, ecx
    put(0x02, b"\x74\x0c")                          # je 0x10
    put(0x04, b"\xe8" + _rel32(text + 9, text + 0x40))
    put(0x09, b"\xc3")
    absolute(0x10, b"\xff\x15", lay.iat["ntoskrnl.exe!ExFreePool"])
    absolute(0x16, b"\x8b\x0d", lay.data_va)        # mov ecx, [data]
    absolute(0x1c, b"\xa1", lay.data_va + 4)        # mov eax, [data+4]
    put(0x21, b"\x75\xed")                          # jne 0x10
    absolute(0x23, b"\xff\x25", lay.iat["ntoskrnl.exe!ExAllocatePool"])
    put(0x40, b"\x31\xc0\xc3")
    return bytes(code)


def _image(machine: str, image_base: int) -> bytes:
    return build(machine=machine, image_base=image_base,
                 code=_x64 if machine == "x64" else _x86, data=bytes(32),
                 imports={"ntoskrnl.exe": ["ExFreePool", "ExAllocatePool"]},
                 exports={"start": 0, "leaf": 0x40}).data


def _shape(data: bytes, base_va: int = 0) -> dict:
    """Everything the engine and its two listings say, as offsets from the
    image base."""
    view = engine.ImageView(pe.parse(data, layout="file"), base_va=base_va)
    a = engine.analyze_image(view)
    base = view.base_va

    def rel(v):
        return v - base if isinstance(v, int) else v

    def text(s: str) -> str:
        return re.sub(r"[0-9A-Fa-f]{8,}",
                      lambda m: f"+{int(m[0], 16) - base:X}"
                      if int(m[0], 16) >= base else m[0], s)

    functions = {}
    for va, fn in a.functions.items():
        listing = bin_engine._render_function(a, view, fn)["lines"]
        functions[rel(va)] = {
            "blocks": sorted((rel(b.start), rel(b.end),
                              [(rel(d), k) for d, k in b.edges])
                             for b in fn.blocks.values()),
            "calls": sorted(str(rel(c)) for c in fn.calls),
            "body_hash": engine.body_hash(fn),
            "disasm": [text(row.get("text") or row["label"])
                       for row in listing],
            "pseudo": [text(line) for line in
                       pseudo.pseudo(view, a, fn)["lines"]],
        }
    return {"functions": functions,
            "xrefs": {str(rel(k)): [(rel(r["from"]), r["kind"]) for r in v]
                      for k, v in a.xrefs_to.items()}}


BASES = [("x64", 0x140000000, 0xFFFFF80000000000),
         ("x86", 0x10000000, 0x80400000)]


@pytest.mark.parametrize("machine,low,high", BASES)
def test_a_kernel_base_analyzes_like_a_low_base(machine, low, high):
    want = _shape(_image(machine, low))
    start = want["functions"][0x1000]
    assert {s for s, _e, _x in start["blocks"]} >= {0x1000, 0x1010}
    assert "ntoskrnl.exe!ExFreePool" in want["xrefs"]
    assert any(k == "data" for rows in want["xrefs"].values()
               for _f, k in rows)
    assert _shape(_image(machine, high)) == want


def test_a_rebased_live_view_analyzes_like_the_file():
    """source='memory': the header keeps the preferred base, the view carries
    the kernel one."""
    data = _image("x64", 0x140000000)
    assert _shape(data, base_va=0xFFFFF80000000000) == _shape(data)


def test_headers_and_negative_rvas_are_not_code():
    img = pe.parse(_image("x64", 0x140000000), layout="file")
    assert img.is_exec_rva(0x1000)
    for rva in (-1, -0x1000, 0, 0x40, 0xFFF, 0x10_0000):
        assert not img.is_exec_rva(rva), rva


def _entry_image(machine: str, preferred: int, loaded: int) -> bytes:
    """The export f jumps to the entry point, which calls memcpy. The absolute
    operand is as the loader leaves it at *loaded*; the header keeps the
    *preferred* base."""
    def code(lay) -> bytes:
        out = bytearray(b"\xcc" * 0x40)
        slot = lay.iat["ntoskrnl.exe!memcpy"]
        operand = _rel32(lay.text_va + 0x26, slot) if machine == "x64" \
            else struct.pack("<I", slot - preferred + loaded)
        out[0x00:0x02] = b"\xeb\x1e"                    # f: jmp entry
        out[0x20:0x26] = b"\xff\x15" + operand          # entry: call memcpy
        out[0x26] = 0xC3
        return bytes(out)

    built = build(machine=machine, image_base=preferred, code=code,
                  imports={"ntoskrnl.exe": ["memcpy"]}, exports={"f": 0})
    data = bytearray(built.data)
    struct.pack_into("<I", data, 0x80 + 24 + 16, 0x1020)    # entry point
    return bytes(data)


def _from_entry(data: bytes, base_va: int) -> dict:
    view = engine.ImageView(pe.parse(data, layout="file"), base_va=base_va)
    a = engine.analyze_image(view)
    return {
        "functions": {va - base_va: sorted(b - base_va for b in fn.blocks)
                      for va, fn in a.functions.items()},
        "roots": sorted(va - base_va for va in a.roots()),
        "audit": [(f["site_va"] - base_va, f["function_va"] - base_va,
                   f["reachability"])
                  for f in audit.audit(a, view)["findings"]],
    }


@pytest.mark.parametrize("machine,low,high", BASES)
def test_the_entry_point_is_seeded_at_the_base_of_the_view(machine, low, high):
    """Neither image has .pdata: the entry is known from the header only."""
    want = _from_entry(_entry_image(machine, low, low), low)
    assert want["functions"] == {0x1000: [0x1000], 0x1020: [0x1020]}
    assert want["audit"] == [(0x1020, 0x1020, "confirmed_direct")]
    assert _from_entry(_entry_image(machine, low, high), high) == want
