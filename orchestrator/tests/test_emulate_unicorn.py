"""The bare-CPU (unicorn) engine: what a run says happened has to be what
happened. No target, no speakeasy.
"""
from __future__ import annotations

import subprocess
import sys

import pytest

from pry import codegen as cg
from pry import emulate as em

pytestmark = pytest.mark.skipif(
    not (cg.unicorn_available() and cg.keystone_available()
         and cg.capstone_available()),
    reason="codegen extra not installed (pip install pry[codegen])",
)

B64, B86 = 0x140001000, 0x401000
BASE = {"x64": B64, "x86": B86}
AX = {"x64": "rax", "x86": "eax"}
SP = {"x64": "rsp", "x86": "esp"}
STACK_LOW = 0x7FFF_00000000 - 0x10000
ARCHS = pytest.mark.parametrize("arch", ["x64", "x86"])


@pytest.fixture(autouse=True)
def _sessions():
    yield
    for sid in list(em.EMU_SESSIONS):
        em.close_session(sid)


def asm(code: str, arch: str = "x64", at: int = 0) -> bytes:
    return cg.assemble(code, arch, address=at or BASE[arch])[0]


def load(code: str | bytes, arch: str = "x64"):
    engine = em.create_session(arch=arch, engine="unicorn").engine
    engine.load_shellcode(
        asm(code, arch) if isinstance(code, str) else code, 0)
    return engine


def ran_ok(out: dict) -> None:
    assert out["halt_reason"] == "ok", out
    assert "warnings" not in out and "errors" not in out, out


def asked_for(out: dict, reason: str) -> None:
    assert out["halt_reason"] == reason, out
    assert "warnings" not in out and "errors" not in out, out


def stopped(out: dict, reason: str) -> None:
    assert out["halt_reason"] == reason, out
    assert out["warnings"] == [
        f"the emulated code did not run to completion: {reason}"], out


# --- the end of the code --------------------------------------------------


@ARCHS
def test_returning_ends_the_run(arch) -> None:
    eng = load(f"mov {AX[arch]}, 5; ret", arch)
    out = eng.run()
    ran_ok(out)
    assert eng.read_regs()[AX[arch]] == 5
    assert isinstance(out["end_ip"], int)
    assert "api_calls" not in out


@ARCHS
def test_code_longer_than_64k_is_not_cut(arch) -> None:
    eng = load(b"\x90" * 0x12000 + asm(f"mov {AX[arch]}, 7; ret", arch), arch)
    ran_ok(eng.run(max_ins=0x20000))
    assert eng.read_regs()[AX[arch]] == 7


@ARCHS
def test_loading_again_puts_stack_and_sentinel_back(arch) -> None:
    eng = load("ret", arch)
    sp = eng.read_regs()[SP[arch]]
    eng.write_regs({SP[arch]: sp - 0x200})
    eng.mem_write(sp, b"\xaa" * 8)
    eng.load_shellcode(asm("ret", arch), 0)
    assert eng.read_regs()[SP[arch]] == sp
    ran_ok(eng.run())


def test_loading_again_maps_a_stack_that_was_unmapped() -> None:
    eng = load("ret")
    eng.mem_unmap(STACK_LOW, 0x10000)
    eng.load_shellcode(asm("push rax; pop rax; ret"), 0)
    ran_ok(eng.run())


def test_a_longer_second_load_gets_the_pages_it_needs() -> None:
    eng = load("ret")
    eng.load_shellcode(b"\x90" * 0x1800 + b"\xc3", 0)
    ran_ok(eng.run())


@ARCHS
def test_returning_to_an_unmapped_address_is_a_failure(arch) -> None:
    eng = load("push 0x41414141; ret", arch)
    out = eng.run()
    stopped(out, "invalid_fetch: 0x41414141")
    assert out["errors"] == [{"type": "invalid_fetch", "pc": BASE[arch] + 5,
                              "address": 0x41414141}]
    assert out["end_ip"] == 0x41414141
    assert eng.read_regs()[SP[arch]]


def test_a_moved_stack_pointer_returns_elsewhere() -> None:
    eng = load("ret")
    eng.write_regs({"rsp": eng.read_regs()["rsp"] - 0x100})  # zeroes there
    stopped(eng.run(), "invalid_fetch: 0x0")


def test_code_without_a_ret_runs_off_the_page() -> None:
    eng = load(b"\x90" * 0x1000)
    out = eng.run()
    stopped(out, f"invalid_fetch: {B64 + 0x1000:#x}")
    assert out["errors"][0]["pc"] == B64 + 0xFFF


# --- limits ---------------------------------------------------------------


@ARCHS
def test_used_up_limits_are_not_ok(arch) -> None:
    eng = load(b"\xeb\xfe", arch)                             # jmp $
    stopped(eng.run(max_ins=20), "instruction_limit")
    stopped(eng.run(timeout_s=0.2), "time_limit")
    stopped(eng.run(max_ins=20), "instruction_limit")


def test_default_time_limit_is_reported(monkeypatch) -> None:
    monkeypatch.setattr(em._UnicornEngine, "DEFAULT_RUN_TIMEOUT_S", 0.2)
    eng = load(b"\xeb\xfe")
    out = eng.run()
    stopped(out, "time_limit")
    assert out["limits_defaulted"] == {"timeout_s": 0.2}
    stopped(eng.step(10**12), "time_limit")     # a step cannot hang either


@ARCHS
def test_step_says_stepped_until_the_code_ends(arch) -> None:
    eng = load("nop; nop; nop; ret", arch)
    out = eng.step(2)
    asked_for(out, "stepped")
    assert out["end_ip"] == BASE[arch] + 2
    ran_ok(eng.step(10))                        # more than is left


@pytest.mark.parametrize("call", [lambda e: e.step(1),
                                  lambda e: e.run(max_ins=1)])
def test_a_limit_used_up_on_the_final_ret_is_ok(call) -> None:
    ran_ok(call(load("ret")))


def test_limit_reached_exactly_at_the_end_is_ok() -> None:
    ran_ok(load("nop; nop; ret").run(max_ins=3))


@ARCHS
def test_until(arch) -> None:
    at = BASE[arch] + 2
    out = load("nop; nop; nop; ret", arch).run(until=at)
    asked_for(out, "until_reached")
    assert out["end_ip"] == at
    asked_for(load("nop; nop; nop; ret", arch).run(until=at, max_ins=2),
              "until_reached")


def test_until_need_not_be_mapped() -> None:
    asked_for(load("push 0x41414141; ret").run(until=0x41414141),
              "until_reached")


def test_until_is_honoured_after_an_earlier_run() -> None:
    eng = load("nop; nop; nop; ret")
    ran_ok(eng.run())
    asked_for(eng.run(until=B64 + 2), "until_reached")
    ran_ok(eng.run())
    asked_for(eng.run(until=B64 + 1), "until_reached")


def test_run_that_stands_at_until_goes_on_to_the_next_arrival() -> None:
    # mov ecx, 3; top: inc eax; dec ecx; jnz top; ret
    eng = load(asm("mov ecx, 3") + b"\xff\xc0\xff\xc9\x75\xfa\xc3")
    top = B64 + 5
    for eax in (0, 1, 2):
        out = eng.run(until=top)
        asked_for(out, "until_reached")
        assert out["end_ip"] == top
        assert eng.read_regs()["rax"] == eax
    ran_ok(eng.run(until=top))
    assert eng.read_regs()["rax"] == 3


def test_leaving_until_counts_against_max_ins() -> None:
    eng = load("nop; nop; nop; ret")
    asked_for(eng.run(until=B64 + 1), "until_reached")
    out = eng.run(until=B64 + 1, max_ins=1)
    stopped(out, "instruction_limit")
    assert out["end_ip"] == B64 + 2


@ARCHS
def test_hlt_is_not_the_end(arch) -> None:
    eng = load("nop; hlt; mov eax, 1; ret", arch)
    stopped(eng.run(), "halted")
    ran_ok(eng.run())                           # goes on behind the hlt
    assert eng.read_regs()[AX[arch]] == 1


def test_hlt_as_the_last_counted_instruction() -> None:
    stopped(load("nop; hlt; ret").run(max_ins=2), "halted")


def test_limit_behind_an_instruction_that_ends_like_a_hlt() -> None:
    stopped(load("mov eax, 0xf4000000; ret").run(max_ins=1),
            "instruction_limit")


def test_negative_limits_are_refused() -> None:
    eng = load("ret")
    for call in (lambda: eng.step(-1), lambda: eng.run(max_ins=-1),
                 lambda: eng.run(timeout_s=-1)):
        with pytest.raises(ValueError):
            call()


# --- what unicorn keeps translated ----------------------------------------


def test_step_after_a_run_is_still_one_instruction() -> None:
    eng = load("nop; nop; nop; ret")
    ran_ok(eng.run())
    asked_for(eng.step(1), "stepped")


def test_newly_loaded_code_is_what_runs() -> None:
    eng = load("mov eax, 1; ret")
    ran_ok(eng.run())
    eng.load_shellcode(asm("mov eax, 2; ret"), 0)
    ran_ok(eng.run())
    assert eng.read_regs()["rax"] == 2


def test_a_hook_added_after_a_run_fires() -> None:
    eng = load("nop; ret")
    ran_ok(eng.run())
    eng.add_hook({"kind": "addr", "address": B64})
    assert eng.run()["events"] == [{"kind": "addr_hook", "address": B64}]


# --- failures -------------------------------------------------------------


@ARCHS
@pytest.mark.parametrize("kind,code", [
    ("invalid_read", "mov eax, dword ptr [0x10]"),
    ("invalid_write", "mov dword ptr [0x10], eax"),
])
def test_unmapped_access(arch, kind, code) -> None:
    out = load("nop; " + code, arch).run()
    stopped(out, kind)
    assert out["errors"] == [{"type": kind, "pc": BASE[arch] + 1,
                              "address": 0x10}]


@pytest.mark.parametrize("prot,code,kind,reason", [
    ("r", "mov byte ptr [rbx], 1",
     "invalid_protect_write", "invalid_protect_write"),
    ("w", "mov al, byte ptr [rbx]",
     "invalid_protect_read", "invalid_protect_read"),
    ("rw", "jmp rbx",
     "invalid_protect_fetch", "invalid_protect_fetch: 0x2000"),
])
def test_forbidden_access(prot, code, kind, reason) -> None:
    eng = load(code)
    eng.mem_map(0x2000, 0x1000, prot)
    eng.write_regs({"rbx": 0x2000})
    out = eng.run()
    stopped(out, reason)
    assert out["errors"] == [{"type": kind, "pc": B64, "address": 0x2000}]


@pytest.mark.parametrize("code,kind,reason,pc", [
    ("nop; ud2", "invalid_instruction", "invalid_instruction", 1),
    ("nop; int3; nop", "unhandled_interrupt", "unhandled_interrupt", 1),
    ("nop; int 0x29; nop", "unhandled_interrupt", "unhandled_interrupt", 1),
    ("xor edx, edx; div edx; nop",
     "unhandled_interrupt", "unhandled_interrupt", 2),
    ("nop; syscall; nop",
     "unhandled_interrupt", "unhandled_interrupt: syscall", 1),
])
def test_cpu_faults(code, kind, reason, pc) -> None:
    out = load(code).run()
    stopped(out, reason)
    assert out["errors"] == [{"type": kind, "pc": B64 + pc}]


def test_a_failed_run_goes_on_at_rip_once_repaired() -> None:
    eng = load("mov dword ptr [0x2000], 5; ret")
    stopped(eng.run(), "invalid_write")
    assert eng.read_regs()["rip"] == B64
    eng.mem_map(0x2000, 0x1000)
    ran_ok(eng.run())
    assert eng.mem_read(0x2000, 1) == b"\x05"


def test_stack_overflow_is_an_invalid_write_below_the_stack() -> None:
    out = load(f"call {B64:#x}").run(max_ins=100_000)
    stopped(out, "invalid_write")
    assert out["errors"][0]["address"] < STACK_LOW


# --- going on, and starting over ------------------------------------------


@ARCHS
def test_after_the_end_the_next_run_starts_at_the_entry(arch) -> None:
    eng = load("inc dword ptr [0x2000]; ret", arch)
    eng.mem_map(0x2000, 0x1000)
    for n, call in enumerate((eng.run, eng.run, lambda: eng.step(5)), 1):
        out = call()
        ran_ok(out)
        assert out["start_ip"] == BASE[arch]
        assert eng.mem_read(0x2000, 1)[0] == n


def test_rip_set_after_the_end_wins() -> None:
    eng = load("ret; mov eax, 9; ret")
    ran_ok(eng.run())
    eng.write_regs({"rip": B64 + 1})
    out = eng.run()
    ran_ok(out)
    assert out["start_ip"] == B64 + 1 and eng.read_regs()["rax"] == 9


def test_rsp_set_after_the_end_wins() -> None:
    eng = load("ret")
    ran_ok(eng.run())
    eng.mem_map(0x2000, 0x1000)
    eng.mem_write(0x2800, (0x41414141).to_bytes(8, "little"))
    eng.write_regs({"rsp": 0x2800})
    stopped(eng.run(), "invalid_fetch: 0x41414141")


# --- address hooks --------------------------------------------------------


def hook(eng, address: int, action: str = "log", **extra) -> str:
    return eng.add_hook({"kind": "addr", "address": address,
                         "action": action, **extra})


def called_function(arch: str, body: str = "mov eax, 1; ret"):
    """``call f; ret; f: <body>`` and the address of f."""
    f = BASE[arch] + 6
    return load(f"call {f:#x}; ret; {body}", arch), f


@ARCHS
@pytest.mark.parametrize("value", [0x1234, "0x1234", -1])
def test_return_hook_gives_the_value_back(arch, value) -> None:
    eng, f = called_function(arch)
    hook(eng, f, "return", return_value=value)
    out = eng.run()
    ran_ok(out)
    width = 64 if arch == "x64" else 32
    want = int(value, 0) if isinstance(value, str) else value
    assert eng.read_regs()[AX[arch]] == want % (1 << width)
    assert out["events"] == [{"kind": "addr_hook", "address": f}]


@ARCHS
def test_return_hook_on_the_entry(arch) -> None:
    eng = load("ud2", arch)
    hook(eng, BASE[arch], "return", return_value=3)
    ran_ok(eng.run())
    assert eng.read_regs()[AX[arch]] == 3
    ran_ok(eng.run(until=0x999000))


@ARCHS
def test_return_hook_in_a_loop(arch) -> None:
    # mov ecx, 3; top: call f; dec ecx; jnz top; ret; f: ud2
    f = BASE[arch] + 5 + 5 + len(asm("dec ecx", arch)) + 2 + 1
    eng = load(asm("mov ecx, 3", arch)
               + asm(f"call {f:#x}", arch, at=BASE[arch] + 5)
               + asm("dec ecx", arch)
               + bytes([0x75, 0x100 - (5 + len(asm("dec ecx", arch)) + 2)])
               + b"\xc3\x0f\x0b", arch)
    hook(eng, f, "return", return_value=8)
    out = eng.run()
    ran_ok(out)
    assert out["events"] == [{"kind": "addr_hook", "address": f}] * 3


def test_x86_return_hook_takes_the_arguments_off_the_stack() -> None:
    f = B86 + 10
    eng = load(f"push 2; push 1; call {f:#x}; ret; mov eax, 5; ret 8", "x86")
    hook(eng, f, "return", return_value=7)
    ran_ok(eng.run())
    assert eng.read_regs()["eax"] == 7


def test_return_hook_without_a_readable_stack() -> None:
    eng = load("ret")
    hook(eng, B64, "return")
    eng.write_regs({"rsp": 0x999000})
    out = eng.run()
    stopped(out, "invalid_read")
    assert out["errors"] == [{"type": "invalid_read", "pc": B64,
                              "address": 0x999000}]


@ARCHS
def test_skip_hook(arch) -> None:
    eng = load("mov eax, 1; mov eax, 2; ret", arch)
    hook(eng, BASE[arch] + 5, "skip")
    ran_ok(eng.run())
    assert eng.read_regs()[AX[arch]] == 1
    asked_for(eng.run(until=BASE[arch] + 5), "until_reached")


def test_skip_hook_on_an_instruction_unicorn_cannot_size() -> None:
    eng = load("ud2; mov eax, 3; ret")
    hook(eng, B64, "skip")
    ran_ok(eng.run())
    assert eng.read_regs()["rax"] == 3


def test_skip_hook_is_one_step() -> None:
    eng = load("mov eax, 1; ret")
    hook(eng, B64, "skip")
    out = eng.step(1)
    asked_for(out, "stepped")
    assert out["end_ip"] == B64 + 5 and eng.read_regs()["rax"] == 0


def test_two_hooks_on_one_address_and_removing_them() -> None:
    eng, f = called_function("x64")
    first = hook(eng, f, "return", return_value=10)
    second = hook(eng, f, "return", return_value=20)
    hook(eng, f)
    out = eng.run()
    ran_ok(out)                                 # returned once, not twice
    assert eng.read_regs()["rax"] == 10
    assert len(out["events"]) == 3
    assert eng.remove_hook(first) and not eng.remove_hook(first)
    ran_ok(eng.run())
    assert eng.read_regs()["rax"] == 20
    assert eng.remove_hook(second)
    out = eng.run()
    ran_ok(out)
    assert eng.read_regs()["rax"] == 1
    assert len(out["events"]) == 1


def test_events_belong_to_one_run_and_are_capped() -> None:
    eng = load(b"\xeb\xfe")
    hook(eng, B64)
    out = eng.run(max_ins=em.EVENTS_CAP + 50)
    assert len(out["events"]) == em.EVENTS_CAP
    assert out["events_total"] == em.EVENTS_CAP + 50 and out["truncated"]
    out = eng.run(max_ins=3)
    assert len(out["events"]) == 3
    assert "events_total" not in out and "truncated" not in out


@pytest.mark.parametrize("spec", [
    {"kind": "addr", "address": B64, "action": "break"},
    {"kind": "addr", "address": B64, "on": "post"},
    {"kind": "addr"},
    {"kind": "addr", "address": ""},
])
def test_a_hook_that_would_not_do_what_was_asked_is_refused(spec) -> None:
    with pytest.raises(ValueError):
        load("ret").add_hook(spec)


# --- memory ---------------------------------------------------------------


def test_unmapping_part_of_a_region() -> None:
    eng = load("ret")
    eng.mem_map(0x10000, 0x3000, "rw")
    eng.mem_write(0x10000, b"a" * 0x3000)
    eng.mem_unmap(0x11000, 0x1000)
    snap = eng.snapshot()
    eng.restore(snap)
    assert eng.mem_read(0x10FFF, 1) == b"a" == eng.mem_read(0x12000, 1)
    with pytest.raises(Exception, match="UNMAPPED"):
        eng.mem_read(0x11000, 1)


def test_unmapping_over_a_hole_is_refused_and_changes_nothing() -> None:
    eng = load("ret")
    eng.mem_map(0x10000, 0x1000)
    with pytest.raises(ValueError, match="nothing was unmapped"):
        eng.mem_unmap(0x10000, 0x2000)
    assert eng.mem_read(0x10000, 1) == b"\0"


def test_unaligned_addresses_say_so() -> None:
    eng = load("ret")
    for call in (eng.mem_map, eng.mem_unmap):
        with pytest.raises(ValueError, match="page-aligned"):
            call(0x10010, 0x1000)


# --- snapshots ------------------------------------------------------------


def test_restore_puts_the_machine_back() -> None:
    from unicorn import x86_const as x86

    eng = load("ret")
    eng.mem_map(0x10000, 0x1000, "r")
    eng.mem_write(0x10000, b"keep")
    eng.mem_map(0x20000, 0x1000, "rw")
    eng.write_regs({"xmm0": 0x1122, "gs_base": 0x20000, "rbx": 5})
    regions = list(eng._eng.mem_regions())
    snap = eng.snapshot()
    for _ in range(2):                          # a snapshot is not used up
        eng.mem_unmap(0x10000, 0x1000)
        eng.mem_map(0x30000, 0x1000)
        eng.mem_write(0x20000, b"dirt")
        eng.write_regs({"xmm0": 1, "gs_base": 0, "rbx": 0})
        eng.restore(snap)
        assert list(eng._eng.mem_regions()) == regions
        assert eng.mem_read(0x10000, 4) == b"keep"
        assert eng.mem_read(0x20000, 4) == bytes(4)
        assert eng._eng.reg_read(x86.UC_X86_REG_XMM0) == 0x1122
        assert eng._eng.reg_read(x86.UC_X86_REG_GS_BASE) == 0x20000
        assert eng.read_regs()["rbx"] == 5


def test_restore_brings_back_where_the_code_was() -> None:
    eng = load("inc eax; inc eax; ret")
    eng.step(1)
    middle = eng.snapshot()
    ran_ok(eng.run())
    ended = eng.snapshot()
    eng.restore(middle)
    out = eng.run()
    assert out["start_ip"] == B64 + 2 and eng.read_regs()["rax"] == 2
    eng.step(1)
    eng.restore(ended)
    assert eng.run()["start_ip"] == B64


# --- registers ------------------------------------------------------------


@pytest.mark.parametrize("name", ["rax", "rip", "rsp", "r8", "rflags",
                                  "gs_base", "nonsense", "invalid"])
def test_a_register_x86_lacks_writes_nothing(name) -> None:
    eng = load("ret", "x86")
    with pytest.raises(ValueError, match=name):
        eng.write_regs({"ecx": 5, name: 1})
    assert eng.read_regs()["ecx"] == 0


def test_an_unknown_register_writes_nothing() -> None:
    eng = load("ret")
    with pytest.raises(ValueError, match="gs_base_low"):
        eng.write_regs({"rcx": 5, "gs_base_low": 1})
    assert eng.read_regs()["rcx"] == 0


# --- kernel addresses -----------------------------------------------------


def test_code_and_data_at_kernel_addresses() -> None:
    at, data = 0xFFFFF805_00001000, 0xFFFFF806_00000000
    eng = em.create_session(engine="unicorn").engine
    eng.load_shellcode(
        asm(f"mov rbx, {data:#x}; mov rax, qword ptr [rbx]; ret", at=at), at)
    hook(eng, at + 10)
    out = eng.run()
    stopped(out, "invalid_read")
    assert out["errors"] == [{"type": "invalid_read", "pc": at + 10,
                              "address": data}]
    assert out["events"] == [{"kind": "addr_hook", "address": at + 10}]
    eng.mem_map(data, 0x1000)
    eng.mem_write(data, b"\x2a")
    ran_ok(eng.run())
    assert eng.read_regs()["rax"] == 0x2A


# --- the session ----------------------------------------------------------


def test_summary_says_what_the_engine_holds() -> None:
    s = em.create_session(arch="x86", engine="unicorn")
    assert s.summary()["arch"] == "x86" and s.summary()["loaded"] == ""
    assert "mode" not in s.summary()
    s.engine.load_shellcode(b"\xc3", 0)
    assert s.summary()["loaded"] == "shellcode"
    s.engine.arch = "x64"                       # the engine knows, not create
    assert s.summary()["arch"] == s.arch == "x64"


@pytest.mark.parametrize("gone", [{"mode": "pe"}, {"flavor": "latest"}])
def test_create_has_no_mode_or_flavor(gone) -> None:
    from pry.sdk import EmuApi

    for create in (em.create_session, EmuApi().create):
        with pytest.raises(TypeError):
            create(engine="unicorn", **gone)
    assert EmuApi().create(engine="unicorn").engine.kind == "unicorn"


def test_load_pe_names_the_engine_that_can() -> None:
    with pytest.raises(cg.CodegenUnavailable, match="speakeasy"):
        em.create_session(engine="unicorn").engine.load_pe("x.exe")


# ------------------------------------------------------------ threads ----

_LIVES = """
import os, sys, threading, time
from pry.codegen import _load_unicorn
unicorn = _load_unicorn()
end = time.monotonic() + 4

def lives():
    while time.monotonic() < end:
        cpu = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_64)
        cpu.mem_map(0x10000, 0x10000)
        cpu.mem_write(0x10000, b"\\x90" * 64)
        if threading.current_thread().name == "runs":
            cpu.emu_start(0x10000, 0x10040)
        del cpu

threads = [threading.Thread(target=lives, name="runs" if n % 2 else "idle")
           for n in range(8)]
for thread in threads:
    thread.start()
for thread in threads:
    thread.join()
print("survived", flush=True)
os._exit(0)
"""


def test_cpus_of_several_threads_do_not_crash_the_process() -> None:
    """Chats emulate at the same time, and Unicorn's own state is not made
    for that: without the lock in codegen.py this dies within seconds."""
    done = subprocess.run([sys.executable, "-c", _LIVES], timeout=60,
                          capture_output=True, text=True)
    assert "survived" in done.stdout, (hex(done.returncode & 0xFFFFFFFF),
                                       done.stderr[-800:])


def test_a_cpu_dropped_while_another_runs_is_freed_afterwards() -> None:
    uc = cg._load_unicorn()
    mem = uc.Uc(uc.UC_ARCH_X86, uc.UC_MODE_64)
    mem.mem_map(0x10000, 0x1000)
    mem.mem_write(0x10000, b"\x90" * 16)
    other = [uc.Uc(uc.UC_ARCH_X86, uc.UC_MODE_64)]

    def drop(*_args) -> None:
        other.clear()

    mem.hook_add(uc.UC_HOOK_CODE, drop, begin=0x10004, end=0x10004)
    mem.emu_start(0x10000, 0x10010)
    assert not other
    assert mem.reg_read(uc.x86_const.UC_X86_REG_RIP) == 0x10010
