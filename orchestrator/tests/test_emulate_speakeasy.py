"""The Windows emulator behind ``emulate_manage``: what a run did, how it
ended, and what it only pretended to do. Small programs and drivers built
here, plus three of the machine's own files."""
from __future__ import annotations

import struct
import threading
from pathlib import Path

import pytest

import _pebuild
from pry.codegen import CodegenUnavailable, assemble
from pry.emulate import speakeasy_engine as se

pytest.importorskip("speakeasy")
pytest.importorskip("keystone")

BOTH = pytest.mark.parametrize("arch", ["x64", "x86"])
STOPPED = "the emulated code did not run to completion: "


@pytest.fixture()
def engine():
    made = []

    def make(arch: str = "x64") -> se._SpeakeasyEngine:
        made.append(se._SpeakeasyEngine(arch))
        return made[-1]

    yield make
    for one in made:
        one.close()


def code(source: str, arch: str, at: int = 0) -> bytes:
    return assemble(source, arch, address=at)[0]


def reg(name: str, arch: str) -> str:
    return ("r" if arch == "x64" else "e") + name


def image(source: str, imports: dict | None = None, machine: str = "x64",
          driver: bool = False) -> bytes:
    """A program or driver whose entry point is *source*; ``{Name}`` is the
    import slot of that function."""
    def body(lay):
        text = source
        for key, va in lay.iat.items():
            text = text.replace("{" + key.split("!")[1] + "}", hex(va))
        return _pebuild.asm(text, machine, lay.text_va)

    built = _pebuild.build(
        machine=machine, code=body, imports=imports or {}, dll=False,
        image_base=0x140000000 if machine == "x64" else 0x400000)
    img = bytearray(built.data)
    optional = struct.unpack_from("<I", img, 0x3C)[0] + 24
    struct.pack_into("<I", img, optional + 16, _pebuild.TEXT_RVA)
    if driver:
        struct.pack_into("<H", img, optional + 68, 1)     # native subsystem
    return bytes(img)


def load(engine, tmp_path: Path, data: bytes, name: str = "t.exe", **kw):
    (tmp_path / name).write_bytes(data)
    guest = engine("x64")
    guest.load_pe(str(tmp_path / name), **kw)
    return guest


# ------------------------------------------------------------ running ----

@BOTH
def test_code_that_returns_is_ok_and_starts_again(engine, arch):
    guest = engine(arch)
    entry = guest.load_shellcode(code("inc eax; mov ecx, eax; ret", arch), 0)
    guest.write_regs({"eax": 6})
    for expected in ("0x7", "0x8"):
        out = guest.run()
        assert out["halt_reason"] == "ok", out
        assert out["start_ip"] == entry
        assert out["return_value"] == expected
        assert "warnings" not in out and "errors" not in out


@BOTH
def test_step_walks_through_the_code(engine, arch):
    guest = engine(arch)
    entry = guest.load_shellcode(
        code("mov eax, 1; mov eax, 2; mov eax, 3; ret", arch), 0)
    for n in (1, 2):
        out = guest.step()
        assert out["halt_reason"] == "stepped", out
        assert out["end_ip"] == entry + 5 * n
        assert guest.read_regs()[reg("ax", arch)] == n
        assert "warnings" not in out
    assert guest.step(5)["halt_reason"] == "ok"
    assert guest.read_regs()[reg("ax", arch)] == 3


@BOTH
def test_until_stops_at_every_arrival(engine, arch):
    guest = engine(arch)
    guest.load_shellcode(
        code("xor ecx, ecx; again: inc ecx; cmp ecx, 3; jne again; ret",
             arch), 0)
    seen = []
    for _ in range(4):
        out = guest.run(until=guest.entry + 2)
        seen.append((out["halt_reason"], guest.read_regs()[reg("cx", arch)]))
    assert seen == [("until_reached", 0), ("until_reached", 1),
                    ("until_reached", 2), ("ok", 3)]


@BOTH
@pytest.mark.parametrize("limit, reason", [
    ({"max_ins": 1000}, "instruction_limit"),
    ({"timeout_s": 0.3}, "time_limit")])
def test_a_limit_pauses_the_run(engine, arch, limit, reason):
    guest = engine(arch)
    guest.load_shellcode(
        code("push 5; mov ecx, 0x7fffffff; again: dec ecx; jne again; "
             f"pop {reg('ax', arch)}; ret", arch), 0)
    out = guest.run(**limit)
    assert out["halt_reason"] == reason, out
    assert out["warnings"] == [STOPPED + reason + "; run again to go on"]
    first = guest.read_regs()[reg("cx", arch)]
    guest.run(max_ins=1000)
    assert guest.read_regs()[reg("cx", arch)] == first - 500
    guest.write_regs({reg("cx", arch): 1})
    out = guest.run()
    assert (out["halt_reason"], out["return_value"]) == ("ok", "0x5"), out


@BOTH
def test_a_fault_is_explained_and_can_be_repaired(engine, arch):
    guest = engine(arch)
    guest.load_shellcode(code("mov eax, dword ptr [0x50000]; ret", arch), 0)
    out = guest.run()
    assert out["halt_reason"] == "invalid_read"
    row = out["errors"][0]
    assert (row["type"], row["address"], row["pc"]) == (
        "invalid_read", "0x50000", hex(guest.entry))
    assert out["warnings"] == [STOPPED + "invalid_read"]
    guest.mem_map(0x50000, 0x1000)
    guest.mem_write(0x50000, b"\x2a\0\0\0")
    out = guest.run()
    assert (out["halt_reason"], out["return_value"]) == ("ok", "0x2a"), out
    assert "where the last run failed" in out["warnings"][0]


@BOTH
def test_registers_set_before_a_run_reach_the_code(engine, arch):
    guest = engine(arch)
    guest.load_shellcode(
        code("mov eax, 1; ret; mov eax, ecx; ret", arch), 0)
    ip = reg("ip", arch)
    guest.write_regs({ip: guest.entry + 6, reg("cx", arch): "0x1234"})
    assert guest.read_regs()[ip] == guest.entry + 6
    assert guest.run()["return_value"] == "0x1234"
    assert guest.run()["return_value"] == "0x1"
    with pytest.raises(Exception, match="nope"):
        guest.write_regs({"nope": 1})


@BOTH
def test_shellcode_loads_where_it_is_told_to(engine, arch):
    guest = engine(arch)
    assert guest.load_shellcode(
        code("jmp 0x2000a", arch, 0x20010), 0x20010) == 0x20010
    guest.mem_write(0x2000A, code("mov eax, 9; ret", arch))
    assert guest.run()["return_value"] == "0x9"
    # Stays loaded when the next load cannot be done.
    taken = guest._se.emu.get_mod_by_name("kernel32").base
    with pytest.raises(ValueError, match="already in use"):
        guest.load_shellcode(b"\xc3", taken)
    assert guest.run()["return_value"] == "0x9"


def test_a_program_that_runs_again_says_that_memory_was_kept(engine, tmp_path):
    guest = load(engine, tmp_path, image("xor eax, eax; ret"))
    assert "warnings" not in guest.run()
    assert "load_pe again" in guest.run()["warnings"][0]


# ------------------------------------------------------------- limits ----

def test_a_guest_cannot_take_the_hosts_memory(engine, tmp_path):
    guest = load(engine, tmp_path, image(
        "sub rsp, 0x28; xor ecx, ecx; mov rdx, 0x100000000; mov r8d, 0x3000; "
        "mov r9d, 4; call qword ptr [{VirtualAlloc}]; add rsp, 0x28; ret",
        {"kernel32.dll": ["VirtualAlloc"]}))
    out = guest.run()
    assert (out["halt_reason"], out["exit_code"]) == ("ok", 0), out
    assert "asked for 4096 MB" in out["warnings"][0]


def test_memory_the_guest_frees_can_be_used_again(engine, tmp_path,
                                                  monkeypatch):
    monkeypatch.setattr(se, "MEMORY_LIMIT", 40 << 20)
    guest = load(engine, tmp_path, image(
        "sub rsp, 0x28; mov ebx, 20; again: xor ecx, ecx; mov edx, 0x800000; "
        "mov r8d, 0x3000; mov r9d, 4; call qword ptr [{VirtualAlloc}]; "
        "mov rcx, rax; xor edx, edx; mov r8d, 0x8000; "
        "call qword ptr [{VirtualFree}]; dec ebx; jne again; "
        "add rsp, 0x28; ret", {"kernel32.dll": ["VirtualAlloc", "VirtualFree"]}))
    out = guest.run()
    assert out["halt_reason"] == "ok" and "warnings" not in out, out


def test_the_guest_does_not_see_the_files_of_the_host(engine, tmp_path):
    (tmp_path / "secret.txt").write_text("x")
    guest = load(engine, tmp_path, image("ret"))
    assert str(tmp_path) not in repr(guest._se.config.filesystem)


# ---------------------------------------------------------- API calls ----

CALL = {"x64": "sub rsp, 0x28; {push} call qword ptr [{{{api}}}]; "
               "add rsp, 0x28; {after} ret",
        "x86": "{push} call dword ptr [{{{api}}}]; {after} ret"}


def calls(api: str, args: tuple[int, ...], arch: str, after: str = "") -> str:
    if arch == "x64":
        push = "".join(f"mov {r}, {hex(a)}; "
                       for r, a in zip(("rcx", "rdx", "r8", "r9"), args))
    else:
        push = "".join(f"push {hex(a)}; " for a in reversed(args))
    return CALL[arch].format(push=push, api=api, after=after)


@BOTH
def test_a_program_reports_its_calls_and_exit_code(engine, tmp_path, arch):
    guest = load(engine, tmp_path, image(
        calls("ExitProcess", (0x2A,), arch),
        {"kernel32.dll": ["ExitProcess"]}, arch))
    assert guest.arch == arch
    out = guest.run()
    assert (out["halt_reason"], out["exit_code"]) == ("ok", 0x2A), out
    assert len(out["api_calls"]) == 1
    assert "kernel32.ExitProcess(0x2a)" in out["api_calls"][0]
    assert guest.api_log == out["api_calls"]


@BOTH
@pytest.mark.parametrize("name", ["exit", "_exit", "_o_exit", "_o__exit"])
def test_the_exit_code_of_the_c_runtime(engine, tmp_path, name, arch):
    out = load(engine, tmp_path, image(
        calls(name, (3,), arch), {"msvcrt.dll": [name]}, arch)).run()
    assert (out["halt_reason"], out["exit_code"]) == ("ok", 3), out


def test_the_command_line_reaches_the_program(engine, tmp_path):
    guest = load(engine, tmp_path, image(
        calls("GetCommandLineA", (), "x64"),
        {"kernel32.dll": ["GetCommandLineA"]}), cmdline="t.exe --alpha")
    out = guest.run()
    assert guest.mem_read(out["exit_code"], 14) == b"t.exe --alpha\0"


@BOTH
def test_a_made_up_answer_is_named(engine, tmp_path, arch):
    guest = load(engine, tmp_path, image(
        calls("SetThreadUILanguage", (0,), arch, "mov eax, 3;"),
        {"kernel32.dll": ["SetThreadUILanguage"]}, arch))
    out = guest.run()
    assert (out["halt_reason"], out["exit_code"]) == ("ok", 3), out
    assert out["faked_apis"] == ["kernel32.SetThreadUILanguage"]
    assert out["api_calls"][0].endswith("[faked]")
    assert "made-up" in out["warnings"][0]


@BOTH
def test_a_printf_like_api_without_handler_does_not_end_the_run(
        engine, tmp_path, arch):
    after = "mov eax, 3;" if arch == "x64" else "add esp, 0x14; mov eax, 3;"
    guest = load(engine, tmp_path, image(
        calls("TraceMessage", (1, 2, 3, 4)[:4] if arch == "x64"
              else (1, 2, 3, 4, 0), arch, after),
        {"advapi32.dll": ["TraceMessage"]}, arch))
    out = guest.run()
    assert (out["halt_reason"], out["exit_code"]) == ("ok", 3), out
    assert out["faked_apis"] == ["advapi32.TraceMessage"]


def test_long_runs_show_both_ends_of_the_calls(engine, tmp_path):
    guest = load(engine, tmp_path, image(
        "sub rsp, 0x28; mov ebx, 300; again: mov ecx, ebx; "
        "call qword ptr [{Sleep}]; dec ebx; jne again; "
        "add rsp, 0x28; ret", {"kernel32.dll": ["Sleep"]}))
    out = guest.run()
    assert out["api_calls_total"] == 300 and out["truncated"] is True
    assert len(out["api_calls"]) == se.API_HEAD + se.API_TAIL + 1
    assert "200 calls left out" in out["api_calls"][se.API_HEAD]
    assert "(0x12c)" in out["api_calls"][0]
    assert "(0x1)" in out["api_calls"][-1]
    assert len(guest.api_log) == 300


# -------------------------------------------------------------- hooks ----

@BOTH
@pytest.mark.parametrize("api, known", [
    ("GetCurrentProcessId", True), ("SetThreadUILanguage", False)])
def test_api_hooks(engine, tmp_path, arch, api, known):
    args = () if known else (0,)
    guest = load(engine, tmp_path, image(
        calls(api, args, arch), {"kernel32.dll": [api]}, arch))
    plain = guest.run()["exit_code"]
    log = guest.add_hook({"kind": "api", "api": f"KERNEL32.dll!{api}"})
    out = guest.run()
    assert out["halt_reason"] == "ok" and out["exit_code"] == plain, out
    assert [e["api"] for e in out["events"]] == [f"kernel32.{api}"]
    answer = guest.add_hook({"kind": "api", "api": "kernel32!*",
                             "action": "return", "return_value": "0x77"})
    out = guest.run()
    assert (out["halt_reason"], out["exit_code"]) == ("ok", 0x77), out
    assert "faked_apis" not in out
    assert guest.remove_hook(answer) and guest.remove_hook(log)
    assert not guest.remove_hook(log)
    out = guest.run()
    assert out["exit_code"] == plain and out["events"] == []


def test_a_hook_matches_the_api_under_its_other_names(engine, tmp_path):
    api = "GetCurrentProcessId"
    guest = load(engine, tmp_path, image(
        calls(api, (), "x64"),
        {"api-ms-win-core-processthreads-l1-1-0.dll": [api]}))
    guest.add_hook({"kind": "api", "api": f"kernel32!{api}",
                    "action": "return", "return_value": 5})
    assert guest.run()["exit_code"] == 5


@BOTH
def test_address_hooks(engine, arch):
    call = ("push 1; push 2; call 0x20020; ret" if arch == "x86"
            else "call 0x20020; ret")
    guest = engine(arch)
    skip = guest.add_hook({"kind": "addr", "address": "0x20020",
                           "action": "skip"})
    guest.load_shellcode(
        code(call, arch, 0x20000).ljust(0x20, b"\x90")
        + code("mov eax, 1; " + ("ret 8" if arch == "x86" else "ret"), arch),
        0x20000)
    guest.write_regs({"eax": 4})
    out = guest.run()
    assert (out["halt_reason"], out["return_value"]) == ("ok", "0x4"), out
    assert out["events"] == [{"kind": "addr_hook", "address": 0x20020}]
    assert guest.remove_hook(skip)
    guest.add_hook({"kind": "addr", "address": 0x20020, "action": "return",
                    "return_value": 0x99})
    out = guest.run()
    assert (out["halt_reason"], out["return_value"]) == ("ok", "0x99"), out


def test_events_of_a_loop_are_counted_not_listed(engine):
    guest = engine()
    guest.load_shellcode(code("mov ecx, 1000; again: dec ecx; jne again; ret",
                              "x64"), 0)
    guest.add_hook({"kind": "addr", "address": guest.entry + 5})
    out = guest.run()
    assert out["events_total"] == 1000 and len(out["events"]) == 200


# ----------------------------------------------- sessions side by side ----

def test_hooks_of_sessions_running_at_once_stay_apart(engine):
    """Mixed up, one is freed while the CPU still calls it: a native crash
    of the whole process. Here nothing runs, so it only shows."""
    from speakeasy.common import HOOK_CODE
    guests = [engine("x64") for _ in range(4)]
    for guest in guests:
        guest.load_shellcode(b"\xc3", 0)
    start, added = threading.Barrier(len(guests)), {}

    def add(guest):
        cpu = guest._se.emu.emu_eng
        before = set(cpu._callbacks)
        start.wait()
        new = [cpu.hook_add(cb=lambda *_: None, htype=HOOK_CODE,
                            begin=n, end=n) for n in range(1, 3001)]
        added[guest] = set(cpu._callbacks) - before == set(new) and (
            len(set(new)) == len(new))

    threads = [threading.Thread(target=add, args=(g,)) for g in guests]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert list(added.values()) == [True] * len(guests)


# --------------------------------------------------------------- DLLs ----

def test_the_exports_of_a_dll(engine, tmp_path):
    """One of them hangs; the others still get their turn."""
    routines = {"First": "mov eax, 1; ret", "Hangs": "l: jmp l",
                "Last": "mov eax, 3; ret"}
    body, offsets = b"", {}
    for name, source in routines.items():
        offsets[name] = len(body)
        body += code(source, "x64").ljust(16, b"\xcc")
    guest = load(engine, tmp_path, _pebuild.build(
        code=body, exports=offsets, dll=True).data, name="t.dll")
    out = guest.run(all_entries=True, timeout_s=1)
    assert out["halt_reason"] == "time_limit", out
    assert {r["entry"]: r.get("return_value") for r in out["entries"]} == {
        "export First": "0x1", "export Hangs": None, "export Last": "0x3"}


def test_entries_that_got_no_turn_are_counted_and_run_next(engine, tmp_path):
    body = b"".join(code("l: jmp l", "x64").ljust(16, b"\xcc")
                    for _ in range(8))
    guest = load(engine, tmp_path, _pebuild.build(
        code=body, exports={f"E{n}": n * 16 for n in range(8)},
        dll=True).data, name="t.dll")
    out = guest.run(all_entries=True, timeout_s=0.5)
    waiting = out["entries_waiting"]
    assert waiting and len(out["entries"]) + waiting == 8, out
    seen = [r["entry"] for r in out["entries"]]
    for _ in range(4):
        out = guest.run(all_entries=True, timeout_s=0.5)
        seen += [r["entry"] for r in out["entries"]]
        if "entries_waiting" not in out:
            break
    assert set(seen) == {f"export E{n}" for n in range(8)}


# ------------------------------------------------------------ drivers ----

DRIVER = """
    push rbx; sub rsp, 0x60; mov rbx, rcx
    lea rax, [rip + add_device]; mov rdx, [rbx + 0x30]; mov [rdx + 8], rax
    lea rax, [rip + dispatch]; mov [rbx + 0x70], rax; mov [rbx + 0x80], rax
    lea rax, [rip + unload]; mov [rbx + 0x68], rax
    lea rax, [rsp + 0x58]; mov [rsp + 0x30], rax
    mov byte ptr [rsp + 0x28], 0; mov dword ptr [rsp + 0x20], 0
    mov rcx, rbx; mov edx, 0x10; xor r8d, r8d; mov r9d, 0x22
    call qword ptr [{IoCreateDevice}]
    add rsp, 0x60; pop rbx; ret
add_device: ret
dispatch: mov rax, [rdx + 0xb8]; mov rax, [rax + 0x30]
    movzx eax, word ptr [rax]; ret
unload: push rbx; sub rsp, 0x20; mov rbx, rcx
next: mov rcx, [rbx + 8]; test rcx, rcx; je done
    call qword ptr [{IoDeleteDevice}]; jmp next
done: add rsp, 0x20; pop rbx; ret
"""


def test_a_driver_shows_its_devices_and_handlers(engine, tmp_path):
    source = "; ".join(line.strip() for line in DRIVER.strip().splitlines())
    guest = load(engine, tmp_path, image(source.replace(":;", ":"), {
        "ntoskrnl.exe": ["IoCreateDevice", "IoDeleteDevice"]}, driver=True),
        name="d.sys", cmdline="ignored")
    assert "no command line" in guest.load_notes[0]
    out = guest.run()
    assert (out["halt_reason"], out["return_value"]) == ("ok", "0x0"), out
    assert len(out["driver"]["devices"]) == 1
    assert list(out["driver"]["irp_handlers"].values()) == ["CREATE, CLOSE"]
    assert out["driver"]["unload"].startswith("0x1400010")

    guest = load(engine, tmp_path, (tmp_path / "d.sys").read_bytes(), "d.sys")
    out = guest.run(all_entries=True)
    assert out["halt_reason"] == "ok", out
    # The handler returns the type of the request's file object: 5.
    assert [(r["entry"], r["return_value"]) for r in out["entries"][:3]] == [
        ("driver_entry", "0x0"), ("irp IRP_MJ_CREATE", "0x5"),
        ("irp IRP_MJ_CLOSE", "0x5")], out["entries"]
    assert out["entries"][3]["entry"] == "driver_unload"


@pytest.mark.parametrize("source, imports, check", [
    # An unknown kernel routine succeeds.
    (calls("PryNoSuchRoutine", (1,), "x64"), ["PryNoSuchRoutine"],
     lambda g, r: r == 0),
    # The driver's path, then the same as ANSI.
    ("sub rsp, 0x68; lea rdx, [rsp + 0x30]; "
     "call qword ptr [{IoQueryFullDriverPath}]; lea rcx, [rsp + 0x40]; "
     "lea rdx, [rsp + 0x30]; mov r8d, 1; "
     "call qword ptr [{RtlUnicodeStringToAnsiString}]; "
     "mov rax, [rsp + 0x48]; add rsp, 0x68; ret",
     ["IoQueryFullDriverPath", "RtlUnicodeStringToAnsiString"],
     lambda g, r: g.mem_read(r, 35) == b"\\SystemRoot\\System32\\drivers\\d.sys\0"),
    # A driver object extension is found again.
    ("push rbx; sub rsp, 0x30; mov rbx, rcx; mov edx, 7; mov r8d, 0x20; "
     "lea r9, [rsp + 0x28]; call qword ptr [{IoAllocateDriverObjectExtension}]; "
     "mov rcx, rbx; mov edx, 7; call qword ptr [{IoGetDriverObjectExtension}]; "
     "sub rax, [rsp + 0x28]; add rsp, 0x30; pop rbx; ret",
     ["IoAllocateDriverObjectExtension", "IoGetDriverObjectExtension"],
     lambda g, r: r == 0),
    # A registry value that is not there: the default of the table, and no
    # path is fine. The table is built on the stack: {0, DIRECT, name,
    # context, REG_DWORD, default, 4}, then zeros.
    ("sub rsp, 0xa8; lea rdi, [rsp + 0x30]; xor eax, eax; mov ecx, 0xe; "
     "rep stosq; mov dword ptr [rsp + 0x28], 0x1234; "
     "mov dword ptr [rsp + 0x38], 0x20; lea rax, [rsp + 0x98]; "
     "mov [rsp + 0x48], rax; mov dword ptr [rsp + 0x50], 4; "
     "lea rax, [rsp + 0x28]; mov [rsp + 0x58], rax; "
     "mov dword ptr [rsp + 0x60], 4; mov ecx, 0xc0000000; xor edx, edx; "
     "lea r8, [rsp + 0x30]; xor r9d, r9d; mov qword ptr [rsp + 0x20], 0; "
     "call qword ptr [{RtlQueryRegistryValuesEx}]; "
     "mov eax, [rsp + 0x98]; add rsp, 0xa8; ret",
     ["RtlQueryRegistryValuesEx"], lambda g, r: r == 0x1234),
    # SeExports->SeAliasAdminsSid is S-1-5-32-544.
    ("mov rax, qword ptr [{SeExports}]; mov rax, [rax]; mov rax, [rax + 0x110]; "
     "ret", ["SeExports"],
     lambda g, r: g.mem_read(r, 16) == bytes.fromhex(
         "01020000000000052000000020020000")),
], ids=["unknown", "path", "extension", "registry", "SeExports"])
def test_kernel_routines_drivers_start_with(engine, tmp_path, source, imports,
                                            check):
    guest = load(engine, tmp_path, image(
        source, {"ntoskrnl.exe": imports}, driver=True), name="d.sys")
    out = guest.run()
    assert out["halt_reason"] == "ok", out
    assert check(guest, int(out["return_value"], 16)), out
    assert ("faked_apis" in out) == (imports == ["PryNoSuchRoutine"])


# --------------------------------------------------------- real files ----

@pytest.mark.parametrize("path, arch", [
    (r"C:\Windows\System32\hostname.exe", "x64"),
    (r"C:\Windows\SysWOW64\hostname.exe", "x86")])
def test_a_windows_program_runs_to_its_end(engine, path, arch):
    if not Path(path).is_file():
        pytest.skip("not on this machine")
    guest = engine()
    guest.load_pe(path)
    out = guest.run(timeout_s=30)
    assert (guest.arch, out["halt_reason"], out["exit_code"]) == (
        arch, "ok", 0), out


def test_the_null_device_answers_like_the_null_device(engine):
    path = Path(r"C:\Windows\System32\drivers\null.sys")
    if not path.is_file():
        pytest.skip("not on this machine")
    guest = engine()
    guest.load_pe(str(path))
    out = guest.run(all_entries=True, timeout_s=30)
    results = {r["entry"]: r.get("return_value") for r in out["entries"]}
    assert out["driver"]["devices"] == ["\\Device\\Null"], out
    assert results["irp IRP_MJ_READ"] == "0xc0000011"     # end of file
    assert results["irp IRP_MJ_WRITE"] == "0x0"


# ------------------------------------------------------------- set-up ----

def test_another_speakeasy_version_is_refused(monkeypatch):
    monkeypatch.setattr(se, "version", lambda _name: "2.0.0b6")
    with pytest.raises(CodegenUnavailable, match="2.2.0 is needed, 2.0.0b6"):
        se._SpeakeasyEngine("x64")


def test_nothing_runs_before_a_load(engine):
    with pytest.raises(RuntimeError, match="nothing is loaded"):
        engine().run()
