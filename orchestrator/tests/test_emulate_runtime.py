"""The real C and C++ runtime in the emulator: whose code answers a call,
what the answer says about it, and that C++ exceptions are caught."""
from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from pry.emulate import speakeasy_engine as se
from pry.emulate import speakeasy_runtime as rt
from test_emulate_speakeasy import (  # noqa: F401  (engine is a fixture)
    BOTH, calls, engine, image, load)

pytest.importorskip("speakeasy")
pytest.importorskip("keystone")

pytestmark = pytest.mark.skipif(
    not (os.name == "nt" and (rt.system_folder("x86") or Path()).is_dir()),
    reason="needs the DLLs of a 64-bit Windows")

STRING = "?Initialize@WSTRING@@QEAAEXZ"         # a class of ulib.dll


def run(engine, tmp_path, source, imports, arch="x64", **kw):
    guest = load(engine, tmp_path, image(source, imports, arch))
    return guest, guest.run(timeout_s=30, **kw)


# --------------------------------------------------- whose code runs ----

@BOTH
@pytest.mark.parametrize("dll", [
    "msvcrt.dll", "ucrtbase.dll", "api-ms-win-crt-utility-l1-1-0.dll"])
def test_a_runtime_function_without_handler_is_the_real_one(
        engine, tmp_path, arch, dll):
    clean = "" if arch == "x64" else "add esp, 4;"
    guest, out = run(engine, tmp_path, calls(
        "labs", (0xFFFFFFFB,), arch, clean), {dll: ["labs"]}, arch)
    assert (out["halt_reason"], out["exit_code"]) == ("ok", 5), out
    assert out["real_dlls"] == ["msvcrt" if dll == "msvcrt.dll"
                                else "ucrtbase"]
    assert "faked_apis" not in out


def test_speakeasy_keeps_the_functions_it_has(engine, tmp_path):
    guest, out = run(engine, tmp_path, calls("strlen", (0,), "x64"),
                     {"msvcrt.dll": ["strlen"]})
    assert "real_dlls" not in out and "msvcrt.strlen" in out["api_calls"][0]


def test_a_dll_of_classes_is_real_as_a_whole(engine, tmp_path):
    """Also its plain functions, and whatever comes first in the table."""
    guest = load(engine, tmp_path, image("ret", {
        "ulib.dll": ["Get_Standard_Output_Stream", STRING]}))
    assert "ulib" in guest._runtime.names()
    assert ("ulib", "Get_Standard_Output_Stream") in \
        guest._runtime.functions.values()


def test_other_dlls_stay_names(engine, tmp_path):
    _, out = run(engine, tmp_path, calls("CmFree", (0,), "x64"),
                 {"cmutil.dll": ["CmFree"]})
    assert out["faked_apis"] == ["cmutil.CmFree"] and "real_dlls" not in out


def test_without_the_dlls_the_answer_is_made_up(engine, tmp_path,
                                                monkeypatch):
    monkeypatch.setattr(rt, "system_folder", lambda arch: None)
    _, out = run(engine, tmp_path, calls("labs", (5,), "x64"),
                 {"ucrtbase.dll": ["labs"]})
    assert out["halt_reason"] == "ok" and "real_dlls" not in out
    assert out["faked_apis"] == ["msvcrt.labs"]


def test_a_runtime_next_to_the_program(engine, tmp_path, monkeypatch):
    shutil.copy(rt.system_folder("x64") / "ucrtbase.dll", tmp_path)
    monkeypatch.setattr(rt, "system_folder", lambda arch: None)
    _, out = run(engine, tmp_path, calls("labs", (5,), "x64"),
                 {"ucrtbase.dll": ["labs"]})
    assert out["exit_code"] == 5 and out["real_dlls"] == ["ucrtbase"]


@pytest.mark.parametrize("content", [b"", b"MZ" + bytes(200), None])
def test_a_broken_dll_is_no_dll(engine, tmp_path, monkeypatch, content):
    if content is None:                             # for the other CPU
        content = (rt.system_folder("x86") / "ucrtbase.dll").read_bytes()
    (tmp_path / "ucrtbase.dll").write_bytes(content)
    monkeypatch.setattr(rt, "system_folder", lambda arch: None)
    _, out = run(engine, tmp_path, calls("labs", (5,), "x64"),
                 {"ucrtbase.dll": ["labs"]})
    assert out["halt_reason"] == "ok" and "real_dlls" not in out


def test_a_name_is_not_a_path(tmp_path):
    (tmp_path / "msvcp.dll").write_bytes(b"")
    for name in ("..\\msvcp", "msvcp/../msvcp", "msvcp:x", ""):
        assert rt._find(lambda path, _: path, name, [tmp_path]) is None
    assert rt._find(lambda path, _: path, "msvcp", [tmp_path])


# ------------------------------------------- GetProcAddress, by name ----

LOOK_UP = {
    "x64": "sub rsp, 0x28; lea rcx, [rip + dll]; call qword ptr [{{"
           "LoadLibraryA}}]; mov rcx, rax; lea rdx, [rip + name]; "
           "call qword ptr [{{GetProcAddress}}]; {then} add rsp, 0x28; ret; "
           "dll: .asciz \"{dll}\"; name: .asciz \"{name}\"",
    # call over a string pushes its address
    "x86": "call l; .asciz \"{dll}\"; l: call dword ptr [{{LoadLibraryA}}]; "
           "call n; .asciz \"{name}\"; n: push eax; "
           "call dword ptr [{{GetProcAddress}}]; {then} ret"}
KERNEL32 = {"kernel32.dll": ["LoadLibraryA", "GetProcAddress"]}


@BOTH
@pytest.mark.parametrize("dll, name, exists", [
    ("ntdll", "wine_get_version", False), ("kernel32", "PryNoSuch", False),
    ("ntdll", "NtClose", True), ("kernel32", "SetThreadUILanguage", True),
    ("msvcrt", "wine_get_version", False), ("user32", "MessageBoxW", True)])
def test_a_function_windows_does_not_have_is_not_found(
        engine, tmp_path, arch, dll, name, exists):
    _, out = run(engine, tmp_path, LOOK_UP[arch].format(
        dll=dll, name=name, then=""), KERNEL32, arch)
    assert out["halt_reason"] == "ok" and bool(out["exit_code"]) == exists


@BOTH
def test_a_function_found_at_run_time_has_a_started_dll(
        engine, tmp_path, arch):
    # A DLL that never started has no standard output to write to.
    text = ".short 0x68, 0x69, 0"
    then = (f"jmp go; text: {text}; go: lea rcx, [rip + text]; call rax;"
            if arch == "x64" else f"call go; {text}; go: call eax; pop ecx;")
    _, out = run(engine, tmp_path, LOOK_UP[arch].format(
        dll="msvcrt", name="_putws", then=then), KERNEL32, arch)
    assert out["halt_reason"] == "ok" and out["exit_code"] < 0x80000000, out
    assert any(line.startswith("msvcrt+0x") and ".WriteFile(" in line
               for line in out["api_calls"]), out


# ------------------------------------------------- the stack in x86 ----

@pytest.mark.parametrize("dll, function, size", [
    ("kernel32", "Beep", 8), ("kernel32", "SetConsoleInputExeNameW", 4),
    ("user32", "MessageBoxW", 16), ("advapi32", "RegOpenKeyExW", 20),
    ("ws2_32", "ordinal_23", 12), ("kernel32", "GetTickCount", 0),
    ("msvcrt", "printf", 0), ("ntdll", "NtClose", 4),
    ("kernel32", "PryNoSuch", None), ("prynosuch", "x", None)])
def test_argument_bytes_are_read_from_the_dll(dll, function, size):
    runtime = rt.Runtime(SimpleNamespace(get_ptr_size=lambda: 4), None,
                         lambda *_: None)
    assert runtime.argument_bytes(dll, function) == size


def test_a_made_up_answer_leaves_the_stack_right(engine, tmp_path):
    source = ("push 0x1234; push 0; call dword ptr [{SetConsoleInputExeNameW}]"
              "; pop eax; ret")
    guest, out = run(engine, tmp_path, source,
                     {"kernel32.dll": ["SetConsoleInputExeNameW"]}, "x86")
    assert (out["halt_reason"], out["exit_code"]) == ("ok", 0x1234), out
    assert out["faked_apis"] == ["kernel32.SetConsoleInputExeNameW"]
    assert "SetConsoleInputExeNameW(0x0) -> 0x1" in out["api_calls"][0]
    guest.add_hook({"kind": "api", "action": "return", "return_value": 9,
                    "api": "kernel32!SetConsoleInputExeNameW"})
    out = guest.run()
    assert out["exit_code"] == 0x1234 and "warnings" in out
    assert not any("number of arguments" in w for w in out["warnings"])


# ------------------------------------------------- what a run shows ----

def test_the_start_of_the_dlls_is_not_the_program(engine, tmp_path):
    source = "nop; " + calls("labs", (5,), "x64")
    guest = load(engine, tmp_path, image(source, {"ucrtbase.dll": ["labs"]}))
    out = guest.step()
    assert (out["halt_reason"], out["end_ip"]) == ("stepped", guest.entry + 1)
    out = guest.run(max_ins=2)
    assert out["halt_reason"] == "instruction_limit", out
    out = guest.run(timeout_s=30)
    assert (out["halt_reason"], out["exit_code"]) == ("ok", 5), out
    assert "entries" not in out and out["api_calls"] == []
    # nothing is hidden for good
    assert any(line.startswith("ucrtbase+0x") for line in guest.api_log)


@BOTH
def test_api_hooks_reach_real_functions(engine, tmp_path, arch):
    clean = "" if arch == "x64" else "add esp, 4;"
    guest = load(engine, tmp_path, image(
        calls("labs", (0xFFFFFFFB,), arch, clean),
        {"ucrtbase.dll": ["labs"]}, arch))
    log = guest.add_hook({"kind": "api", "api": "msvcrt!lab*"})
    out = guest.run(timeout_s=30)
    assert out["exit_code"] == 5
    assert [e["api"] for e in out["events"]] == ["ucrtbase.labs"], out
    assert out["events"][0]["args"][0] == "0xfffffffb"
    answer = guest.add_hook({"kind": "api", "api": "ucrtbase!labs",
                             "action": "return", "return_value": 0x77})
    assert guest.run()["exit_code"] == 0x77
    # the hooks of a session stay when it loads something new
    guest.load_pe(str(tmp_path / "t.exe"))
    assert guest.run(timeout_s=30)["exit_code"] == 0x77
    assert guest.remove_hook(answer) and guest.remove_hook(log)
    out = guest.run()
    assert (out["exit_code"], out["events"]) == (5, [])


# ---------------------------------------------------- C++ exceptions ----

CPP = r"""
#include <cstring>
#include <stdexcept>
#include <string>
#include <typeinfo>
static int gone;
struct D { int v; D(int v) : v(v) {} ~D() { gone += v; } };
struct Base { virtual ~Base() {} }; struct A : Base {}; struct B : Base {};
__declspec(noinline) void raise(int k) {
    D d(1);
    if (k == 1) throw 42;
    if (k == 2) throw std::runtime_error("boom");
    if (k == 3) throw A();
}
__declspec(noinline) int by_type() {
    try { raise(1); } catch (int x) { return x == 42 && gone == 1; }
    return 0;
}
__declspec(noinline) int nested() {
    gone = 0;
    try { D a(10); try { D b(100); raise(2); } catch (int) { return 0; } }
    catch (std::exception& e) {
        return gone == 111 && !strcmp(e.what(), "boom"); }
    return 0;
}
__declspec(noinline) int again() {
    int n = 0;
    try { try { raise(2); } catch (std::exception&) { n = 1; throw; } }
    catch (std::runtime_error&) { return n; }
    return 0;
}
__declspec(noinline) int from_catch() {
    try { try { raise(1); } catch (int) { D z(5); throw std::string("new"); } }
    catch (std::string& s) { return s == "new"; }
    return 0;
}
__declspec(noinline) int loop() {
    int r = 0;
    for (int i = 0; i < 4; i++)
        try { raise(i); r += 1; } catch (int) { r += 10; continue; }
        catch (Base&) { r += 100; } catch (...) { r += 1000; }
    return r == 1111;
}
__declspec(noinline) int casts() {
    Base* a = new A;
    if (!dynamic_cast<A*>(a) || dynamic_cast<B*>(a)) return 0;
    try { (void)dynamic_cast<B&>(*a); } catch (std::bad_cast&) { return 1; }
    return 0;
}
int main() {
    int (*all[])() = { by_type, nested, again, from_catch, loop, casts };
    int passed = 0;
    for (int i = 0; i < 6; i++) if (all[i]()) passed |= 1 << i;
    return passed;
}
"""


@pytest.fixture(scope="module")
def compile_cpp(tmp_path_factory):
    from pry.reconstruct import toolchain
    found = [t for t in toolchain.discover() if t.name == "msvc"]
    if not found:
        pytest.skip("no Visual Studio here")
    folder = tmp_path_factory.mktemp("cpp")
    (folder / "eh.cpp").write_text(CPP)

    def build(arch: str, runtime: str) -> Path:
        env = toolchain.vcvars_env(found[0].vcvarsall, arch)
        program = folder / f"eh_{arch}_{runtime}.exe"
        done = subprocess.run(
            [toolchain.which_in(env, "cl.exe"), "/nologo", "/EHsc", "/O2",
             f"/{runtime}", str(folder / "eh.cpp"), f"/Fe{program}",
             f"/Fo{program.with_suffix('.obj')}"],
            env=env, capture_output=True, text=True, cwd=folder)
        assert done.returncode == 0, done.stdout + done.stderr
        return program

    return build


@BOTH
@pytest.mark.parametrize("runtime", ["MD", "MT"])
def test_cpp_exceptions_are_caught(engine, compile_cpp, arch, runtime):
    program = compile_cpp(arch, runtime)
    assert subprocess.run([program]).returncode == 0b111111
    guest = engine()
    guest.load_pe(str(program))
    out = guest.run(timeout_s=60)
    assert (out["halt_reason"], out["exit_code"]) == ("ok", 0b111111), out
    assert ("real_dlls" in out) == (runtime == "MD")


@pytest.mark.parametrize("path, code", [
    # a message box class library, a caught exception, C++ streams
    (r"C:\Windows\System32\msconfig.exe", 0),
    (r"C:\Windows\System32\ApproveChildRequest.exe", 0x80070057)])
def test_windows_programs_on_the_real_runtime(engine, path, code):
    if not Path(path).is_file():
        pytest.skip("not on this machine")
    guest = engine()
    guest.load_pe(path)
    out = guest.run(timeout_s=60)
    assert (out["halt_reason"], out["exit_code"]) == ("ok", code), out
    assert out["real_dlls"] and out["housekeeping_calls_left_out"]
    assert se._HOUSEKEEPING.isdisjoint(
        line.partition("(")[0].rpartition(".")[2].lower()
        for line in out["api_calls"] if "+0x" in line.split()[0])
