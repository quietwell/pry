"""irp_surface / ioctl_surface on synthetic drivers: where the handlers are
found, which codes are listed, and what the answer says when it cannot."""

from __future__ import annotations

import re
import struct

import pytest

from _pebuild import TEXT_RVA, asm, build

from pry.analysis import driver, engine, pe

pytest.importorskip("capstone")
pytest.importorskip("keystone")

BASE = {"x64": 0x180000000, "x86": 0x10000000}
DEVICE_CONTROL, INTERNAL = 14, 15


def _assemble(chunks: dict[str, str], machine: str, iat: dict[str, int],
              ) -> tuple[bytes, dict[str, int]]:
    """Lay *chunks* out at 0x100-byte steps. ``{name}`` is the address of a
    chunk, ``[rip@name]`` a rip-relative operand reaching a chunk or an import
    (``dll!name``; ``base`` is the image), ``name:`` a label for a jump back.
    The first chunk is the entry point."""
    text = BASE[machine] + TEXT_RVA
    at = {name: text + i * 0x100 for i, name in enumerate(chunks)}
    at["base"] = BASE[machine]
    blob = bytearray(b"\xCC" * (0x100 * len(chunks)))
    for i, source in enumerate(chunks.values()):
        code = bytearray()
        for line in filter(None, (p.strip() for p in source.split(";"))):
            here = text + i * 0x100 + len(code)
            if line.endswith(":"):
                at[line[:-1]] = here
                continue
            line = re.sub(r"\{(\w+)\}", lambda m: hex(at[m[1]]), line)
            ref = re.search(r"\[rip@([\w.!]+)\]", line)
            if ref:
                goal = at.get(ref[1]) or iat[ref[1]]
                probe = line.replace(ref[0], "[rip + 0x1000]")
                size = len(asm(probe, machine, here))
                line = line.replace(ref[0], f"[rip + {goal - here - size}]")
            code += asm(line, machine, here)
        assert len(code) <= 0x100
        blob[i * 0x100:i * 0x100 + len(code)] = code
    return bytes(blob), at


def _driver(chunks: dict[str, str], machine: str = "x64",
            imports: dict[str, list[str]] | None = None,
            exports: tuple[str, ...] = (), cfg: bool = False):
    """``(view, analysis, {chunk: va})`` for a driver made of *chunks*."""
    seen: dict[str, int] = {}

    def code(layout) -> bytes:
        blob, at = _assemble(chunks, machine, {
            **layout.iat, "guard": layout.cfg_dispatch_slot})
        seen.update(at)
        return blob

    offsets = {name: list(chunks).index(name) * 0x100 for name in exports}
    data = bytearray(build(machine=machine, code=code, imports=imports,
                           exports=offsets, cfg=cfg).data)
    struct.pack_into("<I", data, 0x80 + 24 + 16, TEXT_RVA)  # entry point
    view = engine.ImageView(pe.parse(bytes(data), layout="file"))
    return view, engine.analyze_image(view), seen


def _slots(surface: dict) -> dict[int, tuple[int, str]]:
    return {r["slot"]: (r["handler_va"], r["confidence"])
            for r in surface["irp_dispatch"]}


def _codes(report: dict) -> dict[int, dict]:
    return {r["code"]: r for r in report["ioctl_codes"]}


def _limits(report: dict) -> list[str]:
    return report.get("coverage", {}).get("limits", [])


# -- finding the handlers ----------------------------------------------------

def test_stub_entry_leads_to_the_real_driver_entry() -> None:
    view, a, at = _driver({
        "entry": "mov rbx, rdx; mov rdi, rcx; call {init};"
                 "mov rdx, rbx; mov rcx, rdi; jmp {real}",
        "init": "ret",
        "real": "mov qword ptr [rsp+8], rcx; push rdi; sub rsp, 0x20;"
                "mov rbx, qword ptr [rsp+0x30]; lea rax, [rip@ioctl];"
                "mov qword ptr [rbx+0xE0], rax; lea rax, [rip@create];"
                "mov qword ptr [rbx+0x70], rax; add rsp, 0x20; pop rdi; ret",
        "ioctl": "ret",
        "create": "xor eax, eax; ret",
    })
    assert _slots(driver.driver_surface(view, a)) == {
        0: (at["create"], "proven"), DEVICE_CONTROL: (at["ioctl"], "proven")}


def test_driver_read_at_another_base() -> None:
    """A driver in memory is not where its header would like it to be."""
    chunks = {
        "entry": "jmp {real}",
        "real": "lea rax, [rip@handler]; mov [rcx + 0xE0], rax; ret",
        "handler": ("mov rax, [rdx + 0xB8]; cmp dword ptr [rax + 0x18],"
                    " 0x222004; je {hit}; ret"),
        "hit": "ret",
    }
    view, _analysis, at = _driver(chunks)
    moved = engine.ImageView(view.img, base_va=0xFFFFF80212340000)
    report = driver.ioctl_surface(moved, engine.analyze_image(moved))
    shift = moved.base_va - view.base_va
    (handler,) = report["handlers"]
    assert (handler["handler_va"], handler["confidence"]) \
        == (at["handler"] + shift, "proven")
    assert set(_codes(report)) == {0x222004}


def test_tail_jump_into_a_function_recovered_later() -> None:
    # the entry is recovered first and keeps the target's blocks; the jump
    # must still be followed as a call
    view, a, at = _driver({
        "entry": "jmp {real}",
        "real": "lea rax, [rip@ioctl]; mov qword ptr [rcx+0xE0], rax; ret",
        "ioctl": "ret",
    }, exports=("real",))
    assert _slots(driver.driver_surface(view, a)) == {
        DEVICE_CONTROL: (at["ioctl"], "proven")}


def test_driver_object_and_handler_through_register_copies() -> None:
    view, a, at = _driver({
        "entry": "mov rax, rcx; mov rsi, rax; lea rdx, [rip@ioctl];"
                 "mov rcx, rsi; call {set}; ret",
        "set": "mov rax, rcx; add rax, 0xE0; mov qword ptr [rax], rdx; ret",
        "ioctl": "ret",
    })
    assert _slots(driver.driver_surface(view, a)) == {
        DEVICE_CONTROL: (at["ioctl"], "proven")}


def test_driver_object_kept_in_a_global() -> None:
    view, a, at = _driver({
        "entry": "mov qword ptr [rip@slot], rcx; call {init}; ret",
        "init": "mov rax, qword ptr [rip@slot]; lea rcx, [rip@ioctl];"
                "mov qword ptr [rax+0xE8], rcx; ret",
        "ioctl": "ret",
        "slot": "int3",
    })
    assert _slots(driver.driver_surface(view, a)) == {
        INTERNAL: (at["ioctl"], "proven")}


@pytest.mark.parametrize("fill", [
    "lea rdi, [rbx+0x70]; lea rax, [rip@any]; mov ecx, 0x1c; rep stosq",
    "lea rax, [rbx+0x70]; lea rdx, [rip@any]; mov ecx, 0x1c; top:;"
    "mov qword ptr [rax], rdx; add rax, 8; sub ecx, 1; jne {top}",
    "lea rax, [rip@any]; xor ecx, ecx; top:;"
    "mov qword ptr [rbx+rcx*8+0x70], rax; inc ecx; cmp ecx, 0x1b;"
    "jbe {top}",
], ids=["rep_stos", "pointer_loop", "indexed_loop"])
def test_fill_then_one_slot_overridden(fill: str) -> None:
    view, a, at = _driver({
        "entry": "jmp {real}",
        "pad": "ret",
        "real": "mov rbx, rcx;" + fill + "; lea rax, [rip@ioctl];"
                "mov qword ptr [rbx+0xE0], rax; ret",
        "any": "xor eax, eax; ret",
        "ioctl": "ret",
    })
    got = _slots(driver.driver_surface(view, a))
    assert got.pop(DEVICE_CONTROL) == (at["ioctl"], "proven")
    assert got == {n: (at["any"], "proven") for n in range(28)
                   if n != DEVICE_CONTROL}


def test_rep_stos_leaves_rsi_alone() -> None:
    view, a, at = _driver({
        "entry": "mov rsi, rcx; lea rax, [rip@any]; lea rdi, [rsi+0x70];"
                 "mov ecx, 0x1c; rep stosq; lea rax, [rip@ioctl];"
                 "mov qword ptr [rsi+0xE0], rax; ret",
        "any": "ret",
        "ioctl": "ret",
    })
    assert _slots(driver.driver_surface(view, a))[DEVICE_CONTROL] \
        == (at["ioctl"], "proven")


def test_two_slots_stored_by_one_vector_move() -> None:
    view, a, at = _driver({
        "entry": "lea rax, [rip@both]; movq xmm0, rax;"
                 "punpcklqdq xmm0, xmm0;"
                 "movups xmmword ptr [rcx+0xE0], xmm0; ret",
        "both": "ret",
    })
    assert _slots(driver.driver_surface(view, a)) == {
        DEVICE_CONTROL: (at["both"], "proven"),
        INTERNAL: (at["both"], "proven")}


def test_x86_driver_fill_and_subtract_chain() -> None:
    view, a, at = _driver({
        "entry": "push ebp; mov ebp, esp; push dword ptr [ebp+0xC];"
                 "push dword ptr [ebp+8]; call {real}; pop ebp; ret 8",
        "real": "push ebp; mov ebp, esp; push edi; mov edx, dword ptr [ebp+8];"
                "push 0x1c; pop ecx; mov eax, {any}; lea edi, [edx+0x38];"
                "rep stosd; mov dword ptr [edx+0x70], {ioctl};"
                "pop edi; pop ebp; ret 8",
        "any": "ret 8",
        "ioctl": "push ebp; mov ebp, esp; mov eax, dword ptr [ebp+0xC];"
                 "mov ecx, dword ptr [eax+0x60];"
                 "mov eax, dword ptr [ecx+0xC]; sub eax, 0x222000;"
                 "je {done}; sub eax, 4; je {done}",
        "done": "pop ebp; ret 8",
    }, machine="x86")
    got = _slots(driver.driver_surface(view, a))
    assert got[DEVICE_CONTROL] == (at["ioctl"], "proven")
    assert got[0] == (at["any"], "proven") and len(got) == 28
    assert set(_codes(driver.ioctl_surface(view, a))) == {0x222000, 0x222004}


def test_store_outside_the_walk_is_heuristic() -> None:
    view, a, at = _driver({
        "entry": "ret",
        "setup": "lea rax, [rip@ioctl]; mov qword ptr [rcx+0xE0], rax;"
                 "lea rax, [rip@other]; mov qword ptr [rcx+0x70], rax; ret",
        "ioctl": "mov rax, qword ptr [rdx+0xB8];"
                 "cmp dword ptr [rax+0x18], 0x222003; je {other}; ret",
        "other": "ret",
    }, exports=("setup",))
    report = driver.ioctl_surface(view, a)
    assert [(h["handler_va"], h["confidence"]) for h in report["handlers"]] \
        == [(at["ioctl"], "heuristic")]
    assert set(_codes(report)) == {0x222003}
    assert _limits(report) == ["heuristic_handler"]
    assert _slots(driver.driver_surface(view, a))[0] == (at["other"],
                                                         "heuristic")


def test_heuristic_store_through_a_pointer_kept_in_a_static() -> None:
    view, a, at = _driver({
        "entry": "ret",
        "setup": "mov rax, qword ptr [rip@global]; lea rcx, [rip@ioctl];"
                 "mov qword ptr [rax+0xE0], rcx; ret",
        "ioctl": "mov rax, qword ptr [rdx+0xB8]; ret",
        "global": "int3",
    }, exports=("setup",))
    assert _slots(driver.driver_surface(view, a)) == {
        DEVICE_CONTROL: (at["ioctl"], "heuristic")}


def test_a_fastio_table_filled_at_run_time_is_not_read_from_the_file() -> None:
    """What the file holds there are no handler addresses."""
    view, a, _at = _driver({
        "entry": "lea rax, [rip@table]; mov qword ptr [rcx+0x50], rax;"
                 "lea rax, [rip@ioctl]; mov qword ptr [rcx+0xE0], rax; ret",
        "ioctl": "mov rax, qword ptr [rdx+0xB8];"
                 "cmp dword ptr [rax+0x18], 0x222003; je {out}; ret",
        "out": "ret",
        "table": "nop;" * 240 + "ret",
    })
    assert driver.driver_surface(view, a)["fastio"] == []
    report = driver.ioctl_surface(view, a)
    assert set(_codes(report)) == {0x222003}
    assert _limits(report) == ["fast_io_table_dynamic"]


def test_a_callback_with_more_than_two_parameters_is_no_dispatch_routine() -> None:
    """WMI callbacks take the IRP second as well, and more after it."""
    view, a, _at = _driver({
        "entry": "ret",
        "setup": "lea rax, [rip@wmi]; mov qword ptr [rcx+0xE0], rax; ret",
        "wmi": "mov rax, qword ptr [rdx+0xB8]; test r8d, r8d; je {out}; ret",
        "out": "ret",
    }, exports=("setup",))
    assert driver.driver_surface(view, a)["irp_dispatch"] == []


def test_discarded_entry_code_is_named() -> None:
    """A loaded driver has lost its INIT section: the answer from memory is
    not the answer from the file."""
    view, _a, _at = _driver({"entry": "nop; nop; nop; nop; ret", "other": "ret"})
    image = bytearray(view._data)
    at = view.img.rva_to_off(view.img.entry_rva)
    image[at:at + 0x100] = bytes(0x100)
    view = engine.ImageView(pe.parse(bytes(image), layout="file"))
    for report in (driver.ioctl_surface(view, engine.analyze_image(view)),
                   driver.driver_surface(view, engine.analyze_image(view))):
        assert "entry_discarded" in _limits(report)
        assert any("file" in w for w in report["warnings"])


def test_callback_table_is_not_a_dispatch_table() -> None:
    # +0xE0 of some other structure: the function never treats its second
    # argument as an IRP
    view, a, _at = _driver({
        "entry": "ret",
        "setup": "lea rax, [rip@cb]; mov qword ptr [rcx+0xE0], rax; ret",
        "cb": "mov eax, dword ptr [rcx]; cmp eax, 0x222003; je {done}; ret",
        "done": "ret",
    }, exports=("setup",))
    assert driver.ioctl_surface(view, a)["handlers"] == []


def test_store_into_a_stack_structure_is_not_a_handler() -> None:
    view, a, _at = _driver({
        "entry": "ret",
        "setup": "sub rsp, 0x100; lea rcx, [rsp+0x20]; lea rax, [rip@cb];"
                 "mov qword ptr [rcx+0xE0], rax; add rsp, 0x100; ret",
        "cb": "ret",
    }, exports=("setup",))
    report = driver.ioctl_surface(view, a)
    assert report["handlers"] == []
    assert _limits(report) == ["no_dispatch_handler"]
    assert "not evidence" in report["warnings"][0]


def test_framework_driver_is_named_and_not_guessed_at() -> None:
    view, a, _at = _driver({
        "entry": "call qword ptr [rip@WDFLDR.SYS!WdfVersionBind]; ret",
        "setup": "lea rax, [rip@cb]; mov qword ptr [rcx+0xE0], rax; ret",
        "cb": "ret",
    }, imports={"WDFLDR.SYS": ["WdfVersionBind"]}, exports=("setup",))
    for report in (driver.ioctl_surface(view, a),
                   driver.driver_surface(view, a)):
        assert _limits(report) == ["no_dispatch_handler"]
        assert report["warnings"][0].startswith("KMDF driver")
    assert driver.ioctl_surface(view, a)["handlers"] == []


# -- reading the codes -------------------------------------------------------

_ENTRY = {"entry": "lea rax, [rip@ioctl]; mov qword ptr [rcx+0xE0], rax; ret"}
_LOAD = "mov rax, qword ptr [rdx+0xB8]; mov ebx, dword ptr [rax+0x18];"


def test_compare_chain_and_the_function_it_passes_the_code_to() -> None:
    view, a, at = _driver({
        **_ENTRY,
        "ioctl": _LOAD +
        "cmp ebx, 0xC0000001; je {done}; cmp ebx, 0x222003; je {done};"
        "mov eax, ebx; sub eax, 0x222400; je {done}; sub eax, 4; je {done};"
        "cmp eax, 0x10000; ja {done};"
        "mov rcx, rdx; mov edx, ebx; call {helper}; ret",
        "helper": "cmp edx, 0x222800; je {done};"
                  "cmp r8d, 0x100000; je {done}; ret",
        "done": "ret",
    })
    report = driver.ioctl_surface(view, a)
    codes = _codes(report)
    # not the NTSTATUS, the range limit or the size the helper checks
    assert sorted(codes) == [0x222003, 0x222400, 0x222404, 0x222800]
    row = codes[0x222404]
    assert (row["via"], row["target"]) == ("compare", at["done"])
    assert row["handler_va"] == at["ioctl"]
    assert row["device_type"] == 0x22 and len(row["sites"]) == 1
    assert report["handlers"][0]["codes"] == 4
    assert "coverage" not in report


def test_jump_table_from_the_engine() -> None:
    # sub eax,0x222000 / cmp eax,3 / ja default / jmp through an RVA table;
    # chunks are 0x100 apart from RVA 0x1000
    view, a, at = _driver({
        **_ENTRY,
        "ioctl": "mov rax, qword ptr [rdx+0xB8];"
                 "mov eax, dword ptr [rax+0x18]; sub eax, 0x222000;"
                 "cmp eax, 3; ja {default}; lea rdx, [rip@base];"
                 "mov ecx, dword ptr [rdx+rax*4+0x1200]; add rcx, rdx;"
                 "jmp rcx",
        "table": ".long 0x1300; .long 0x1400; .long 0x1500; .long 0x1300",
        "one": "ret",
        "default": "ret",
        "two": "ret",
    })
    report = driver.ioctl_surface(view, a)
    codes = _codes(report)
    assert sorted(codes) == [0x222000, 0x222002, 0x222003]
    assert (codes[0x222002]["via"], codes[0x222002]["target"]) \
        == ("switch", at["two"])
    assert "coverage" not in report


def test_compare_against_a_constant_in_a_register() -> None:
    view, a, _at = _driver({
        **_ENTRY,
        "ioctl": _LOAD + "mov ecx, 0x8007A810; cmp ebx, ecx; je {done}; ret",
        "done": "ret",
    })
    assert sorted(_codes(driver.ioctl_surface(view, a))) == [0x8007A810]


def test_type_tag_of_the_device_extension_is_not_a_code() -> None:
    view, a, _at = _driver({
        **_ENTRY,
        "ioctl": "mov rax, qword ptr [rcx+0x40];"
                 "cmp dword ptr [rax], 0xC1FDF009; jne {done};"
                 "cmp dword ptr [rip@global], 0x555555; jne {done};"
                 "mov rax, qword ptr [rsp+0x20]; mov ecx, dword ptr [rax+4];"
                 "cmp ecx, 0xC5C00C5C; je {done};"
                 "cmp dword ptr [rax+4], 0xC5C00C5C; je {done};"
                 + _LOAD + "cmp ebx, 0x222003; je {done}; ret",
        "done": "ret",
        "global": "int3",
    })
    assert sorted(_codes(driver.ioctl_surface(view, a))) == [0x222003]


def test_magic_and_buffer_length_are_not_codes() -> None:
    # InputBufferLength, then FileObject->FsContext->magic
    view, a, _at = _driver({
        **_ENTRY,
        "ioctl": "mov rbx, qword ptr [rdx+0xB8];"
                 "cmp dword ptr [rbx+0x10], 0x10000; je {done};"
                 "mov rax, qword ptr [rbx+0x30];"
                 "mov r8, qword ptr [rax+0x18]; mov eax, dword ptr [r8+0x20];"
                 "cmp eax, 0x19070707; je {done};"
                 + _LOAD + "cmp ebx, 0x222003; je {done}; ret",
        "done": "ret",
    })
    assert sorted(_codes(driver.ioctl_surface(view, a))) == [0x222003]


def test_one_routine_for_both_slots_lists_each_code_once() -> None:
    view, a, _at = _driver({
        "entry": "lea rax, [rip@ioctl]; mov qword ptr [rcx+0xE0], rax;"
                 "mov qword ptr [rcx+0xE8], rax; ret",
        "ioctl": _LOAD + "cmp ebx, 0x222003; je {done}; ret",
        "done": "ret",
    })
    report = driver.ioctl_surface(view, a)
    assert [h["codes"] for h in report["handlers"]] == [1, 1]
    assert [r["code"] for r in report["ioctl_codes"]] == [0x222003]


def test_switch_slots_except_the_default() -> None:
    view, a, at = _driver({
        **_ENTRY,
        "ioctl": "ret",
        "case0": "ret",
        "case1": "ret",
        "default": "ret",
    })
    fn = engine.Engine(view).recover_function(at["ioctl"])
    fn.switches = [engine.Switch(
        jump=at["ioctl"], default=at["default"], first=0x222000, step=4,
        table=0, indexed=None,
        targets=(at["case0"], at["default"], None, at["case1"]))]
    a.functions[fn.start] = fn
    report = driver.ioctl_surface(view, a)
    codes = _codes(report)
    assert sorted(codes) == [0x222000, 0x22200C]
    assert (codes[0x22200C]["via"], codes[0x22200C]["target"]) \
        == ("switch", at["case1"])


def test_switch_default_outside_the_table_skips_the_majority_block() -> None:
    view, a, at = _driver({
        **_ENTRY,
        "ioctl": "ret",
        "case0": "ret",
        "common": "ret",
        "default": "ret",
    })
    fn = engine.Engine(view).recover_function(at["ioctl"])
    fn.switches = [engine.Switch(
        jump=at["ioctl"], default=at["default"], first=0x222000, step=1,
        table=0, indexed=None,
        targets=(at["case0"],) + (at["common"],) * 3)]
    a.functions[fn.start] = fn
    assert sorted(_codes(driver.ioctl_surface(view, a))) == [0x222000]


def test_switch_without_case_values_is_reported() -> None:
    view, a, at = _driver({**_ENTRY, "ioctl": "ret", "case0": "ret"})
    fn = engine.Engine(view).recover_function(at["ioctl"])
    fn.switches = [engine.Switch(
        jump=at["ioctl"], default=None, first=None, step=1, table=0,
        indexed=None, targets=(at["case0"],))]
    a.functions[fn.start] = fn
    report = driver.ioctl_surface(view, a)
    assert _limits(report) == ["switch_values_unknown"]


def test_unresolved_jump_makes_the_answer_partial() -> None:
    view, a, _at = _driver({
        **_ENTRY,
        "ioctl": _LOAD + "cmp ebx, 0x222003; je {done}; jmp rcx",
        "done": "ret",
    })
    report = driver.ioctl_surface(view, a)
    assert sorted(_codes(report)) == [0x222003]
    assert _limits(report) == ["unresolved_jump"]
    assert "indirect jump" in report["warnings"][0]


def test_request_passed_through_a_pointer() -> None:
    view, a, _at = _driver({
        **_ENTRY,
        "ioctl": "sub rsp, 0x28; mov rax, qword ptr [rip@table];"
                 "mov rcx, rdx; call rax; add rsp, 0x28; ret",
        "table": "int3",
    })
    report = driver.ioctl_surface(view, a)
    assert report["ioctl_codes"] == []
    assert _limits(report) == ["indirect_call"]


def test_call_through_the_control_flow_guard_thunk() -> None:
    # reported where the request is handed over, not inside the thunk
    view, a, at = _driver({
        **_ENTRY,
        "ioctl": "sub rsp, 0x28; mov rax, qword ptr [rip@table];"
                 "mov rcx, rdx; call {thunk}; add rsp, 0x28; ret",
        "thunk": "jmp qword ptr [rip@guard]",
        "table": "int3",
    }, cfg=True)
    report = driver.ioctl_surface(view, a)
    assert _limits(report) == ["indirect_call"]
    call = at["ioctl"] + 14     # sub, mov, mov
    assert f"0x{call:X}" in report["warnings"][0]


def test_dumped_driver_without_import_names() -> None:
    # INIT is gone, so the call through the bound IAT has no name; what it
    # holds is outside the image and is no dispatch table
    view, a, _at = _driver({
        **_ENTRY,
        "ioctl": _LOAD + "cmp ebx, 0x222003; je {done}; mov rcx, rdx;"
                 "call qword ptr [rip@slot]; ret",
        "done": "ret",
        "slot": ".quad 0xfffff80012345678",
    })
    report = driver.ioctl_surface(view, a)
    assert sorted(_codes(report)) == [0x222003]
    assert "coverage" not in report


def test_fast_io_device_control_is_reported_as_unread() -> None:
    view, a, at = _driver({
        "entry": "lea rax, [rip@ioctl]; mov qword ptr [rcx+0xE0], rax;"
                 "lea rax, [rip@fast]; mov qword ptr [rcx+0x50], rax; ret",
        "ioctl": _LOAD + "cmp ebx, 0x222003; je {done}; ret",
        "done": "ret",
        # a short table, whose size is too small as in ipnat.sys
        "fast": ".quad 0x50;" + ".quad 0;" * 9 + ".quad {done}",
    })
    report = driver.ioctl_surface(view, a)
    assert sorted(_codes(report)) == [0x222003]
    assert _limits(report) == ["fast_io_device_control"]
    assert hex(at["done"]) in report["warnings"][0].lower()


def test_forwarding_handler_is_not_a_bare_empty_list() -> None:
    view, a, _at = _driver({
        **_ENTRY,
        "ioctl": "mov rcx, qword ptr [rcx+0x40];"
                 "jmp qword ptr [rip@ntoskrnl.exe!IofCallDriver]",
    }, imports={"ntoskrnl.exe": ["IofCallDriver"]})
    report = driver.ioctl_surface(view, a)
    assert report["handlers"][0]["codes"] == 0
    assert _limits(report) == ["no_codes_found"]
    assert "forward" in report["warnings"][0]


def test_primitive_call_sites_name_the_calling_functions() -> None:
    view, a, at = _driver({
        "entry": "call {map}; call qword ptr [rip@ntoskrnl.exe!MmMapIoSpace];"
                 "ret",
        "map": "call qword ptr [rip@ntoskrnl.exe!MmMapIoSpace]; ret",
    }, imports={"ntoskrnl.exe": ["MmMapIoSpace"]}, exports=("map",))
    [row] = driver.driver_surface(view, a)["kernel_primitives"]
    assert row["functions"] == [f"0x{at['entry']:X}", f"0x{at['map']:X}"]
    assert len(row["call_sites"]) == 2


@pytest.mark.parametrize("caller,expected", [
    ("entry", "confirmed_direct"),
    ("handler", "confirmed_indirect"),      # only an IRP leads there
    ("nobody", "unresolved"),
])
def test_how_a_primitive_is_reached(caller, expected) -> None:
    use = "call qword ptr [rip@ntoskrnl.exe!MmMapIoSpace]; ret"
    view, _a, at = _driver({
        "entry": "lea rax, [rip@handler]; mov [rcx + 0xE0], rax;"
                 + (use if caller == "entry" else "ret"),
        "handler": "call {below}; ret",
        "below": use if caller == "handler" else "ret",
        "nobody": use if caller == "nobody" else "ret",
    }, imports={"ntoskrnl.exe": ["MmMapIoSpace"]})
    # .pdata would name them all, as it does in a real x64 driver
    a = engine.analyze_image(view, seeds=[
        at[name] for name in ("entry", "handler", "below", "nobody")])
    [row] = driver.driver_surface(view, a)["kernel_primitives"]
    assert len(row["call_sites"]) == 1
    assert row["reachability"] == expected
