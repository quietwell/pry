"""The .NET test program and the local stand-in for the agent, against judges that
share no code with them: SOS and cdb of the Windows SDK, and the agent's C++ source.

Every later test of ``clr_manage`` trusts the manifest of the fixture, so it is
proven here. Needs Windows and the fixture (scripts/build_clr_fixture.ps1).
"""
from __future__ import annotations

import asyncio
import ctypes
import hashlib
import json
import os
import re
import signal
import struct
import subprocess
import sys
import time
from ctypes import wintypes
from pathlib import Path

import pytest

from ._fixture import (OBJECT_VARIANTS, ROOT, SOURCE, VARIANTS, WINFORMS_VARIANTS, ask_debugger,
                       is_of, start_target, target, unavailable)
from ._local_client import X64_REGS, X86_REGS, LocalClient

pytestmark = pytest.mark.skipif(
    sys.platform != "win32" or struct.calcsize("P") != 8, reason="x64 Windows only")

_FRAMEWORK = ("net48-x64", "net48-x86")


def _threads(on, **kw) -> dict[int, dict]:
    listed = asyncio.run(on.client.thread_list(pid=on.pid, **kw))
    assert listed["ok"] and listed["count"] == len(listed["threads"])
    return {t["tid"]: t for t in listed["threads"]}


def _read(on, address: int, fmt: str) -> tuple:
    return struct.unpack(fmt, asyncio.run(
        on.client.mem_read(on.pid, address, struct.calcsize(fmt))))


def _processes() -> dict[int, dict]:
    client = LocalClient(os.getpid())
    try:
        return {p["pid"]: p for p in asyncio.run(client.mem_processes())}
    finally:
        client.close()


def _gone(pid: int, timeout_s: float = 15.0) -> bool:
    limit = time.monotonic() + timeout_s
    while pid in _processes():
        if time.monotonic() > limit:
            return False
        time.sleep(0.1)
    return True


# ------------------------------------------------ which program ----


def _stamps(source: Path) -> dict[str, str]:
    """What the build script says of these sources, for one variant of each program."""
    script = (ROOT / "scripts" / "build_clr_fixture.ps1").read_text("utf-8")
    parts = [re.search(rf"^function {name}\(.*?^}}", script, re.M | re.S)[0]
             for name in ("Get-SourceName", "Get-SourceStamp")]
    asked = [f"@('{variant}', (Get-SourceStamp '{variant}')) -join [char]10; '='"
             for variant in (VARIANTS[0], OBJECT_VARIANTS[0])]
    out = subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
         "\n".join([f"$source = '{source}'", *parts, *asked])],
        capture_output=True, text=True, check=True, stdin=subprocess.DEVNULL).stdout
    return dict(part.strip().split("\n", 1) for part in out.split("=")[:-1])


def test_line_endings_do_not_make_a_program_old(tmp_path) -> None:
    """Git changes them, and then every test with a real program was skipped."""
    unix, windows = tmp_path / "unix", tmp_path / "windows"
    for folder, ending in ((unix, b"\n"), (windows, b"\r\n")):
        folder.mkdir()
        for file in filter(Path.is_file, SOURCE.iterdir()):
            text = file.read_bytes().replace(b"\r\n", b"\n")
            (folder / file.name).write_bytes(text.replace(b"\n", ending))
    said = _stamps(unix)
    assert said == _stamps(windows) and len(said) == 2
    stamp = tmp_path / "source.sha256"
    for variant, text in said.items():
        source = "ObjectsZoo.cs" if variant in OBJECT_VARIANTS else "Fixture.cs"
        # that of an older build has the endings of Windows in it
        names = [line.split()[1] for line in text.splitlines()]
        assert source in names and len(names) == 3
        older = "".join(f"{hashlib.sha256((windows / name).read_bytes()).hexdigest()}  {name}\n"
                        for name in names)
        for made in (text, older):
            stamp.write_text(made)
            assert is_of(stamp, unix) and is_of(stamp, windows)
    with (unix / source).open("ab") as file:
        file.write(b"// changed\n")
    assert not is_of(stamp, unix) and is_of(stamp, windows)
    stamp.write_text("")
    assert not is_of(stamp, windows) and not is_of(tmp_path / "none", SOURCE)


# ------------------------------------------------ the program ----


@pytest.mark.parametrize("variant", VARIANTS + WINFORMS_VARIANTS)
def test_starts_describes_itself_and_ends_on_a_line(start_target, variant) -> None:
    made = start_target(variant)
    m = made.manifest
    assert m["pid"] == made.proc.pid
    assert m["runtime"] == ("framework" if variant.startswith("net48") else "core")
    assert m["arch"] == variant.split("-")[1]
    assert m["runtime_version"].startswith("4.0." if m["runtime"] == "framework" else "10.")
    assert m["module"] == f"pry-clr-fixture.{'exe' if m['runtime'] == 'framework' else 'dll'}"
    assert m["widgets"] == 1234
    assert [t["name"] for t in m["threads"]] == ["plain", "caught", "dynamic"]
    assert all(t["method"] == t["frames"][0] for t in m["threads"])
    assert [t["exception"] for t in m["threads"]] == [
        None, {"type": "Pry.Fixture.KnownException", "message": "pry fixture: known exception"}, None]
    assert m["dynamic_method"] in made.thread("dynamic")["frames"]
    assert m["memory_assembly"] == "Pry.Fixture.Payload"
    assert m["memory_assembly_info"]["result"] == sum(i * i for i in range(1, 11))
    assert "Grüße, 世界 \U0001f680" in [s["value"] for s in m["strings"]]
    statics = {s.get("auto_property", s["name"]): s for s in m["statics"]}
    assert {s["kind"] for s in m["statics"]} == {
        "null", "string", "char", "primitive", "enum", "array", "struct", "object"}
    assert statics["Caption"]["name"] == "<Caption>k__BackingField"
    assert statics["Big"]["value"] == 0x1122334455667788       # more than a double can hold
    assert statics["Unsigned"]["value"] == 2 ** 64 - 2
    assert m["churn"] is None
    assert (m["winforms"] is not None) == (variant in WINFORMS_VARIANTS)

    # no console: it would be a window, or a conhost.exe that belongs to the fixture
    assert [p for p in _processes().values() if p["parent_pid"] == m["pid"]] == []
    assert made.close() == 0
    assert not made.killed
    assert _gone(m["pid"], 2.0)


@pytest.mark.parametrize("variant", ("net48-x64", "net10-x64"))
def test_ends_when_stdin_ends(start_target, variant) -> None:
    made = start_target(variant)
    made.proc.stdin.close()
    assert made.proc.wait(15) == 0


def test_hold_outlives_stdin_and_the_manifest_goes_to_a_file(start_target, tmp_path) -> None:
    """How it is started on another machine, where nobody holds its stdin."""
    path = tmp_path / "manifest.json"
    made = start_target("net48-x64", "--hold", "3", "--manifest", str(path), "--widgets", "17")
    assert json.loads(path.read_text("ascii")) == made.manifest
    assert made.manifest["widgets"] == 17
    started = time.monotonic()
    made.proc.stdin.close()
    assert made.proc.wait(15) == 0
    assert 1.0 < time.monotonic() - started < 10.0


def test_a_wrong_argument_is_reported_and_ends_the_program(start_target) -> None:
    with pytest.raises(RuntimeError, match="unknown argument: --wdigets"):
        start_target("net48-x64", "--wdigets", "5")


def test_nothing_stays_behind_when_the_tests_are_killed() -> None:
    reason = unavailable("net10-x64")
    if reason:
        pytest.skip(reason)
    code = ("import os, sys, time\n"
            "from clr._fixture import Target\n"
            "print(os.getpid(), Target('net10-x64', '--hold', '60').pid, flush=True)\n"
            "time.sleep(60)\n")
    tests = str(Path(__file__).resolve().parents[1])
    parent = subprocess.Popen([sys.executable, "-c", code], cwd=tests, stdout=subprocess.PIPE,
                              env={**os.environ, "PYTHONPATH": tests}, text=True)
    try:
        python, fixture = map(int, parent.stdout.readline().split())
        assert fixture in _processes()
        os.kill(python, signal.SIGTERM)                       # TerminateProcess on Windows
        assert _gone(fixture)
    finally:
        parent.kill()
        parent.communicate()


@pytest.mark.parametrize("variant", VARIANTS)
def test_commands_compile_one_method_and_move_it(start_target, variant) -> None:
    made = start_target(variant)
    name = made.manifest["on_demand"]["method"]
    compiled = made.command(made.manifest["on_demand"]["compile"])
    assert (compiled["ok"], compiled["method"], compiled["result"]) == (True, name, 22)
    heated = made.command(made.manifest["on_demand"]["heat"])
    assert heated["previous_address"] == compiled["code_address"]
    # only .NET compiles a method again
    assert heated["moved"] is (made.manifest["runtime"] == "core")
    assert (heated["code_address"] != compiled["code_address"]) is heated["moved"]
    assert made.command("nonsense")["ok"] is False
    assert made.close() == 0


@pytest.mark.parametrize("variant", ("net48-x64", "net48-x86", "net10-x64", "net10-x86"))
def test_churn_keeps_working_and_still_ends(start_target, variant) -> None:
    made = start_target(variant, "--churn")
    churn = made.manifest["churn"]
    fields = {f["name"]: f["value"] for f in churn["static"]["fields"]}
    assert fields == {"Number": 77, "Text": "rrr-restless"}
    assert churn["os_tid"] in _threads(made)

    def busy() -> float:
        times = [wintypes.FILETIME() for _ in range(4)]
        kernel32 = ctypes.WinDLL("kernel32")
        assert kernel32.GetProcessTimes(wintypes.HANDLE(made.client._handle),
                                        *[ctypes.byref(t) for t in times])
        return sum(t.dwHighDateTime * 2 ** 32 + t.dwLowDateTime for t in times[2:]) / 1e7

    before = busy()
    time.sleep(1.0)
    assert busy() - before > 0.2
    assert made.close() == 0
    assert not made.killed


# ------------------------------------------------ the client ----


def test_register_names_are_those_of_the_agent() -> None:
    for source in ("agent/src/grpc/services_memory.cpp", "umagent/src/um_services.cpp"):
        text = (ROOT / source).read_text("utf-8")
        body = text[text.index("SnapThreadContext(uint32_t pid" if "um_" in source
                               else "SnapThreadContext(DWORD pid"):]
        body = body[:body.index("\n}\n")]
        wow64, native = body.split("} else {\n            CONTEXT c{};")
        for part, regs in ((wow64, X86_REGS), (native, X64_REGS)):
            assert set(re.findall(r'\(\*m\)\["(\w+)"\]', part)) == set(regs)


def test_parked_threads_wait_below_their_method(target) -> None:
    """The instruction pointer is in ntdll of the target's bitness, the stack pointer in
    the thread's own stack, and that stack returns into the method of the manifest."""
    x86 = target.manifest["arch"] == "x86"
    assert target.client.wow64 is x86
    modules = asyncio.run(target.client.mem_modules(target.pid))
    ntdll = next(m for m in modules
                 if m["name"].lower() == "ntdll.dll" and (m["base"] < 1 << 32) is x86)
    rows = _threads(target, with_context=True)
    for thread in target.manifest["threads"]:
        row = rows[thread["os_tid"]]
        regs = row["context_regs"]
        assert set(regs) == set(X86_REGS if x86 else X64_REGS)
        ip, sp = (regs["eip"], regs["esp"]) if x86 else (regs["rip"], regs["rsp"])
        assert ntdll["base"] <= ip < ntdll["base"] + ntdll["size"], thread["name"]
        assert (regs["segcs"], regs["segss"]) == ((0x23, 0x2B) if x86 else (0x33, 0x2B))
        # the 32-bit TEB of a WOW64 thread follows the 64-bit one
        base, limit = _read(target, row["teb"] + (0x2004 if x86 else 8), "<II" if x86 else "<QQ")
        assert limit <= sp < base, thread["name"]
        width = 4 if x86 else 8
        stack = _read(target, sp, f"<{(base - sp) // width}{'I' if x86 else 'Q'}")
        code = int(thread["code_address"], 16)
        # it waits a few instructions after the place it reported
        assert any(code < value < code + 0x100 for value in stack), thread["name"]


def test_registers_equal_those_of_the_debugger(target) -> None:
    x86 = target.manifest["arch"] == "x86"
    alias = {"efl": "eflags", "cs": "segcs", "ss": "segss"}
    parts = ask_debugger(target, *[f"~~[{t['os_tid']:x}]r" for t in target.manifest["threads"]],
                         sos=False)
    rows = _threads(target, with_context=True)
    for thread, text in zip(target.manifest["threads"], parts):
        shown = {alias.get(k, k): int(v, 16)
                 for k, v in re.findall(r"\b(\w+)=([0-9a-f]+)\b", text)}
        regs = rows[thread["os_tid"]]["context_regs"]
        assert len(regs) == (12 if x86 else 20)
        assert {name: hex(value) for name, value in regs.items()} == {
            name: hex(shown[name]) for name in regs}, thread["name"]


def _suspend_count(tid: int) -> int:
    kernel32, count = ctypes.WinDLL("kernel32"), ctypes.c_ulong()
    kernel32.OpenThread.restype = wintypes.HANDLE
    handle = wintypes.HANDLE(kernel32.OpenThread(0x0040, False, tid))   # QUERY_INFORMATION
    status = ctypes.WinDLL("ntdll").NtQueryInformationThread(
        handle, 35, ctypes.byref(count), 4, None)                       # ThreadSuspendCount
    kernel32.CloseHandle(handle)
    assert status == 0
    return count.value


def test_a_suspended_thread_is_always_resumed(target, monkeypatch) -> None:
    tid = target.thread("plain")["os_tid"]
    during = []

    def interrupted(_handle):
        during.append(_suspend_count(tid))
        raise KeyboardInterrupt

    for _ in range(20):
        _threads(target, with_context=True)
    assert _suspend_count(tid) == 0
    monkeypatch.setattr(target.client, "_context", interrupted)
    with pytest.raises(KeyboardInterrupt):
        target.client._registers(tid)
    assert during == [1]
    assert _suspend_count(tid) == 0


def test_process_rows_tell_two_starts_apart(start_target) -> None:
    before = time.time()
    first, second = start_target("net48-x64"), start_target("net48-x64")
    rows = _processes()
    created = [rows[t.pid]["create_time_100ns"] for t in (first, second)]
    assert created[0] < created[1]
    unix = created[0] / 1e7 - 11644473600                     # FILETIME counts from 1601
    assert abs(unix - before) < 30
    times = [wintypes.FILETIME() for _ in range(4)]
    assert ctypes.WinDLL("kernel32").GetProcessTimes(
        wintypes.HANDLE(first.client._handle), *[ctypes.byref(t) for t in times])
    assert created[0] == times[0].dwHighDateTime << 32 | times[0].dwLowDateTime
    assert rows[first.pid]["image_name"] == "pry-clr-fixture.exe"
    assert rows[first.pid]["parent_pid"] == os.getpid()
    first.close()
    assert _gone(first.pid, 2.0)


def test_downloads_are_copies(target, tmp_path) -> None:
    modules = asyncio.run(target.client.mem_modules(target.pid))
    path = next(m["path"] for m in modules if m["name"].lower() == "pry-clr-fixture.exe")
    whole = Path(path).read_bytes()
    got = asyncio.run(target.client.file_download(path, str(tmp_path / "all")))
    assert (tmp_path / "all").read_bytes() == whole
    assert (got["bytes"], got["sha256"]) == (len(whole), hashlib.sha256(whole).hexdigest())
    asyncio.run(target.client.file_download(path, str(tmp_path / "part"), offset=2, length=100))
    assert (tmp_path / "part").read_bytes() == whole[2:102]
    with pytest.raises(RuntimeError, match="No such file"):
        asyncio.run(target.client.file_download(path + ".missing", str(tmp_path / "none")))


def test_the_delay_is_added_to_each_read(start_target) -> None:
    made = start_target("net48-x64")
    code = int(made.thread("plain")["code_address"], 16)

    def seconds(delay_s: float) -> float:
        made.client.delay_s = delay_s

        async def reads() -> float:
            started = time.perf_counter()
            for _ in range(20):
                assert len(await made.client.mem_read(made.pid, code, 16)) == 16
            return time.perf_counter() - started

        return asyncio.run(reads())

    assert seconds(0.0) < 0.05
    delayed = [seconds(0.005) for _ in range(3)]
    assert min(delayed) >= 0.1
    assert min(delayed) < 0.3                  # 20 reads of 5 ms, not of 15 ms


def test_the_debugger_looks_for_symbols_nowhere(target, monkeypatch, tmp_path) -> None:
    """By default cdb fetches them from Microsoft, whatever the test asks it."""
    for name in ("_NT_SYMBOL_PATH", "_NT_ALT_SYMBOL_PATH", "_NT_EXECUTABLE_IMAGE_PATH"):
        monkeypatch.setenv(name, f"srv*{tmp_path}*http://127.0.0.1:9/nobody")
    symbols, images, _, ntdll = ask_debugger(
        target, ".sympath", ".exepath", ".reload /f ntdll.dll", "lm m ntdll", sos=False)
    for text in (symbols, images):
        path = Path(re.search(r"search path is: (.*)", text)[1])
        assert path.is_dir() and not list(path.iterdir()), text
    assert "(export symbols)" in ntdll and "pdb" not in ntdll
    assert not list(tmp_path.iterdir())


# ------------------------------------------------ SOS, on .NET Framework ----

_ROW = re.compile(r"^\s*[0-9a-f]+\s+[0-9a-f]+\s+[0-9a-f]+\s+.+?\s+([01])\s+(?:static|instance)"
                  r"\s+(\S+)\s+(\S+)$", re.M)
_MT = re.compile(r"^\s*([0-9a-f]+)", re.M)


class _Sos:
    """Follows manifest entries through the objects of the process, one debugger
    session per level, and collects what differs."""

    def __init__(self, on) -> None:
        self.on = on
        self.width = 4 if on.manifest["arch"] == "x86" else 8
        self.compared = 0
        self.wrong: list[str] = []

    def _same(self, path: str, want, got) -> None:
        self.compared += 1
        if want != got:
            self.wrong.append(f"{path}: manifest {want!r}, SOS {got!r}")

    def rows(self, text: str) -> list[tuple[str, str, bool, str]]:
        """method table, name, is a value type, value"""
        return [(_MT.match(m[0]).group(1), m[3], m[1] == "1", m[2]) for m in _ROW.finditer(text)]

    def check_statics(self, owner: str, entries: list[dict]) -> None:
        module = self.on.manifest["module"]
        found = ask_debugger(self.on, f"!name2ee {module} {owner}")[0]
        text = ask_debugger(self.on, "!dumpclass " + re.search(r"EEClass:\s+(\S+)", found)[1])[0]
        level = []
        self._fields(owner, entries, text, level, static=True)
        while level:
            level = self._descend(level)

    def _fields(self, path: str, entries: list[dict], text: str, level: list,
                static: bool = False) -> None:
        rows = self.rows(text)
        # SOS lists the fields of a base class first
        owners = list(dict.fromkeys(e["declaring_type"] for e in entries))
        entries = sorted(entries, key=lambda e: -owners.index(e["declaring_type"]))
        self._same(path + " fields", [e["name"] for e in entries], [r[1] for r in rows])
        for entry, (mt, name, by_value, value) in zip(entries, rows):
            if static and entry["kind"] == "struct":
                # the slot of a static struct points to a boxed copy
                boxed, = _read(self.on, int(value, 16), "<I" if self.width == 4 else "<Q")
                value = f"{boxed + self.width:x}"
            self._value(f"{path}.{name}", entry, mt, value, level)

    def _value(self, path: str, entry: dict, mt: str, value: str, level: list) -> None:
        kind = entry["kind"]
        if kind in ("null", "string", "array", "object", "struct"):
            address = 0 if value == "null" else int(value, 16)
            if kind == "null" or not address:
                self._same(path, kind, "null" if not address else "object")
            elif kind == "string":
                length, = _read(self.on, address + self.width, "<i")
                raw = asyncio.run(self.on.client.mem_read(
                    self.on.pid, address + self.width + 4, 2 * length)) if length else b""
                self._same(path, entry["value"], raw.decode("utf-16-le"))
            else:
                level.append((path, entry, mt, address))
        elif kind == "char":
            self._same(path, ord(entry["value"]), int(value, 16))
        elif isinstance(entry["value"], float):
            self._same(path, entry["value"], float(value))
        else:
            self._same(path, int(entry["value"]), int(value))

    def _descend(self, level: list) -> list:
        how = {"object": "!do {1:x}", "struct": "!dumpvc {0} {1:x}", "array": "!da {1:x}"}
        texts = ask_debugger(self.on, *[how[entry["kind"]].format(mt, address)
                                        for _path, entry, mt, address in level])
        following: list = []
        for (path, entry, _mt, _address), text in zip(level, texts):
            if entry["kind"] != "array":
                self._fields(path, entry["fields"], text, following)
                continue
            values = re.findall(r"^\[\d+\] (\S+)$", text, re.M)
            self._same(path + " length", entry["length"], len(values))
            mt = re.search(r"Element Methodtable: (\S+)", text)[1]
            for i, (item, value) in enumerate(zip(entry["items"], values)):
                if item["kind"] == "primitive":               # SOS gives its address
                    assert item["type"] == "System.Int32"
                    value = str(_read(self.on, int(value, 16), "<i")[0])
                self._value(f"{path}[{i}]", item, mt, value, following)
        return following


@pytest.mark.parametrize("variant", _FRAMEWORK)
def test_sos_sees_the_same_threads_and_code(start_target, variant) -> None:
    made = start_target(variant, "--widgets", "1500")
    m = made.manifest
    parked, main = m["threads"], m["main_thread"]
    on_demand = f"!name2ee {m['module']} {m['on_demand']['method']}"
    threads, heap, domain, before, *rest = ask_debugger(
        made, "!threads", "!dumpheap -stat", "!dumpdomain", on_demand,
        *[f"!ip2md {t['code_address'][2:]}" for t in parked],
        *[x for t in [*parked, main] for x in (f"~~[{t['os_tid']:x}]s", "!clrstack")])

    rows = {int(r[1], 16): r for r in re.findall(
        r"^\s*\d+\s+(\d+)\s+([0-9a-f]+)\s+[0-9a-f]+\s+[0-9a-f]+\s+\w+\s+\S+\s+\S+\s+\d+\s+\w+ ?(.*)$",
        threads, re.M)}
    for thread in [*parked, main]:
        managed_id, _tid, exception = rows[thread["os_tid"]]
        assert int(managed_id) == thread["managed_id"]
        want = (thread.get("exception") or {}).get("type", "")
        assert exception.split(" ")[0] == want, threads
    counts = dict((name, int(n)) for n, name in re.findall(
        r"^[0-9a-f]+\s+(\d+)\s+\d+ (Pry\.Fixture\.\S+)$", heap, re.M))
    assert counts["Pry.Fixture.Widget"] == m["widgets"] == 1500
    assert f"[{m['memory_assembly']}, Version=3.1.4.0," in domain

    for thread, text in zip(parked, rest):
        assert re.search(r"Method Name:\s+([\w.]+)\(", text)[1] == thread["method"]
    for thread, stack in zip([*parked, main], rest[len(parked) + 1::2]):
        shown = re.findall(r"^[0-9a-f]+ [0-9a-f]+ (?:DynamicClass\.)?((?:Pry\.|PryF)[\w.]+)\(",
                           stack, re.M)
        if thread.get("exception"):
            assert shown[0] == thread["frames"][0]
            shown = [f for f in shown[-len(thread["frames"]):]]
        assert shown == thread["frames"], stack

    assert "Not JITTED yet" in before
    code = int(made.command("compile")["code_address"], 16)
    after, where = ask_debugger(made, on_demand, f"!ip2md {code:x}")
    start = int(re.search(r"JITTED Code Address: (\S+)", after)[1], 16)
    assert start < code < start + 0x200
    assert m["on_demand"]["method"] + "(" in where


@pytest.mark.parametrize("variant", _FRAMEWORK)
def test_sos_reads_the_same_values(start_target, variant) -> None:
    made = start_target(variant)
    sos = _Sos(made)
    sos.check_statics("Pry.Fixture.Known", made.manifest["statics"])
    sos.check_statics("Pry.Fixture.Texts", made.manifest["strings"])
    assert sos.wrong == []
    assert sos.compared > 80


@pytest.mark.parametrize("variant", WINFORMS_VARIANTS[:2])
def test_sos_finds_the_text_boxes(start_target, variant) -> None:
    made = start_target(variant)
    boxes = made.manifest["winforms"]["text_boxes"]
    assert [bool(b["hwnd"]) for b in boxes] == [True, False]
    # WinForms gave the text of the shown box to Windows and kept none
    assert [b["text_field"]["value"] for b in boxes] == [None, boxes[1]["text"]]
    stat = ask_debugger(made, "!dumpheap -stat")[0]
    mt, count = re.search(r"^([0-9a-f]+)\s+(\d+)\s+\d+ System\.Windows\.Forms\.TextBox$",
                          stat, re.M).groups()
    assert int(count) == len(boxes)
    short = ask_debugger(made, f"!dumpheap -mt {mt} -short")[0].split()
    texts = []
    sos = _Sos(made)
    for shown in ask_debugger(made, *[f"!do {address}" for address in short]):
        value = int(next(v for _, name, _, v in sos.rows(shown) if name == "text"), 16)
        length = _read(made, value + sos.width, "<i")[0] if value else 0
        texts.append(asyncio.run(made.client.mem_read(
            made.pid, value + sos.width + 4, 2 * length)).decode("utf-16-le") if value else None)
    assert sorted(texts, key=str) == sorted((b["text_field"]["value"] for b in boxes), key=str)


@pytest.mark.parametrize("variant", WINFORMS_VARIANTS)
def test_the_form_is_out_of_sight(start_target, variant) -> None:
    made = start_target(variant)
    form = made.manifest["winforms"]
    user32 = ctypes.WinDLL("user32")
    box = wintypes.HWND(int(form["text_boxes"][0]["hwnd"], 16))
    text = ctypes.create_unicode_buffer(200)
    assert user32.SendMessageTimeoutW(box, 0x000D, 200, text, 2, 5000, None)    # WM_GETTEXT
    assert text.value == form["text_boxes"][0]["text"]
    rect, top = wintypes.RECT(), wintypes.HWND(user32.GetAncestor(box, 2))      # GA_ROOT
    assert user32.GetWindowRect(top, ctypes.byref(rect))
    assert rect.right < user32.GetSystemMetrics(76)                       # SM_XVIRTUALSCREEN
    assert user32.GetForegroundWindow() != top.value
    assert made.close() == 0
