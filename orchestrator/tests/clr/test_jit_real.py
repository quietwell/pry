"""The map of the compiled code with the real helper on real .NET programs of this PC.

``scripts/build_clrhost.ps1`` and ``scripts/build_clr_fixture.ps1`` build what it needs;
without them these tests are skipped."""
from __future__ import annotations

import csv
import ctypes
import io
import json
import os
import random
import re
import shutil
import struct
import subprocess
import sys
import time
from ctypes import wintypes
from pathlib import Path

import pytest

from pry.analysis import pe
from pry.mcp.tools.clr import _jit

from ._fixture import (  # noqa: F401 — pytest finds the fixtures by name
    BUILD,
    VARIANTS,
    WINFORMS_VARIANTS,
    WITHOUT_NATIVE_IMAGES,
    ask_debugger,
    in_job,
    native_images,
    start_debugger,
    start_target,
    target,
)
from ._local_client import LocalClient
from .test_clr_real import helpers, write_dump
from ._jit_rig import Verbs, changes, items

HELPERS = BUILD.parent
ON_DEMAND = "CompiledOnRequest"
FAR_S = 0.0025              # what a read takes over a network

pytestmark = [
    pytest.mark.skipif(sys.platform != "win32", reason="Windows only"),
    *(pytest.mark.skipif(not (HELPERS / arch / "pry-clrhost.exe").is_file(),
                         reason=f"helper {arch} is not built: run scripts/build_clrhost.ps1")
      for arch in ("win-x64", "win-x86"))]


@pytest.fixture(autouse=True)
def long_answers(monkeypatch):
    """All rows in one answer, and in the answer itself."""
    monkeypatch.setenv("PRY_MCP_MAX_ITEMS", "100000")
    monkeypatch.setenv("PRY_MCP_MAX_BYTES", "-1")


@pytest.fixture(scope="module")
def store(tmp_path_factory) -> Path:
    folder = tmp_path_factory.mktemp("store")
    (folder / "dumps").mkdir()
    return folder


@pytest.fixture
async def verbs(store):
    """``verbs(client)``: an orchestrator that has this program as its user view."""
    made: list[Verbs] = []

    def start(client: LocalClient | None = None) -> Verbs:
        made.append(Verbs(store, **({"lab_user": client} if client else {})))
        return made[-1]

    yield start
    for one in made:
        await one.close()
    assert not helpers()


def dump_of(made, store: Path) -> str:
    """A full dump of the program, as path= takes it. That of a 32-bit one comes from a
    32-bit debugger: nothing else writes a usable one."""
    name = f"dumps/{made.variant}-{made.pid}-{time.monotonic_ns()}.dmp"
    if made.manifest["arch"] == "x64":
        write_dump(made.pid, store / name)
    else:
        proc = start_debugger("x86", made.pid, "-c", f".dump /ma {store / name};q",
                              stdin=subprocess.DEVNULL)
        out, _ = proc.communicate(timeout=120)
        assert (store / name).is_file(), out
    return name


def is_core(made) -> bool:
    return made.manifest["runtime"] == "core"


def is_whole(body: dict) -> bool:
    """Complete, but for the NGEN images that nobody asked for."""
    return set(body["coverage"]["limits"]) <= {"ngen_not_listed"}


# ------------------------------------------------ the same as the program says ----

async def test_a_snapshot_has_what_the_program_says(target, store, verbs):
    live = await verbs(target.client).ok("jit_snapshot", pid=target.pid, limit=5000)
    dump = await verbs().ok("jit_snapshot", path=dump_of(target, store), limit=5000)
    assert is_whole(live) and is_whole(dump), (live.get("warnings"), dump.get("warnings"))
    assert is_core(target) is (live["coverage"]["status"] == "complete")
    assert items(live) == items(dump)
    rows = items(live)
    assert len(rows) == live["summary"]["item_total"]
    for thread in target.manifest["threads"]:
        at = int(thread["code_address"], 16)
        row, = [row for row in rows if int(row["native_start"], 16) <= at
                < int(row["native_start"], 16) + row["native_size"]]
        assert f"{row['type']}.{row['method']}" == thread["method"]
        assert (row["module"], row["compilation"]) == (target.manifest["module"], "jit")
        assert row["current"] is True
    made, = [row for row in rows if row["method"] == target.manifest["dynamic_method"]]
    assert made["token"] == "0x06000000" and made["compilation"] == "jit"
    assert {row["compilation"] for row in rows} == ({"jit", "r2r"} if is_core(target) else {"jit"})
    assert all((row["tier"] is None) is not is_core(target) for row in rows
               if row["compilation"] == "jit")
    # a dump and the process it is of can be compared
    body = await verbs().ok("jit_diff", before=live["summary"]["snapshot"],
                            after=dump["summary"]["snapshot"])
    assert items(body) == [] and body["summary"]["same"] == live["summary"]["methods"]


async def test_the_sizes_are_those_of_method_at(target, verbs):
    """The other way to the same facts: ClrMD's own, by address."""
    from .test_clr_real import Tool
    keys = ["native_start", "native_size", "token", "module", "type", "method", "signature"]
    one = verbs(target.client)
    rows = [row for row in items(await one.ok("jit_snapshot", pid=target.pid, limit=5000))
            if row["current"] and row["token"] != "0x06000000"]
    rows = random.Random(5).sample(rows, 48)            # more would come as text
    await one.close()
    async with Tool(one.exports.parent.parent, target.client) as tool:
        body = await tool.call("method_at", pid=target.pid, limit=64, fields=["status", *keys],
                               addresses=[row["native_start"] for row in rows])
    assert body["coverage"]["status"] == "complete"
    for row, known in zip(rows, body["data"]["items"], strict=True):
        assert known["status"] == "method"
        assert [row[key] for key in keys] == [known[key] for key in keys]


@pytest.mark.parametrize("variant", VARIANTS)
async def test_compile_and_heat(start_target, store, verbs, variant):
    made = start_target(variant)
    mine = {"module": made.manifest["module"]}
    one = verbs(made.client)
    first = (await one.ok("jit_snapshot", pid=made.pid))["summary"]["snapshot"]
    said = made.command("compile")
    fresh = await one.ok("jit_diff", pid=made.pid, before=first, filter=mine, limit=100)
    assert fresh["coverage"]["status"] == "complete"
    assert changes(fresh) == [("new", ON_DEMAND)]
    row, = items(fresh)
    assert int(row["native_start"], 16) <= int(said["code_address"], 16) \
        < int(row["native_start"], 16) + row["native_size"]
    second = fresh["summary"]["after"]
    in_dump = await one.ok("jit_diff", path=dump_of(made, store), before=first, filter=mine)
    assert items(in_dump) == items(fresh) and in_dump["data"]["consistency"] == "dump"

    said = made.command("heat")
    hot = await one.ok("jit_diff", pid=made.pid, before=second, limit=1000)
    assert (hot["coverage"]["status"], hot["summary"]["gone"]) == ("complete", 0), \
        hot.get("warnings")
    moved = [row for row in items(hot) if row["method"] == ON_DEMAND]
    if is_core(made):
        row, = moved
        assert (row["change"], row["from_tier"], row["tier"]) == ("moved", "tier0", "tier1")
        assert row["from_start"] == items(fresh)[0]["native_start"] != row["native_start"]
        assert int(row["native_start"], 16) <= int(said["code_address"], 16) \
            < int(row["native_start"], 16) + row["native_size"]
        rows = items(await one.ok("jit_snapshot", pid=made.pid, filter={"method": ON_DEMAND}))
        assert [(r["tier"], r["current"]) for r in rows if r["current"]] == [("tier1", True)]
        assert "tier0" in {r["tier"] for r in rows if not r["current"]}, "the old code is kept"
    else:
        assert moved == [], ".NET Framework compiles a method once"

    # the server starts again, and the process has ended
    await one.close()
    made.close()
    later = await verbs().ok("jit_diff", before=first, after=second, filter=mine)
    assert items(later) == items(fresh)


def press_the_button(made) -> list[str]:
    """As a click does it, without a mouse. Returns the methods that then ran for the first time."""
    button = made.manifest["winforms"]["button"]
    click, unless_it_hangs = 0x00F5, 2
    assert ctypes.WinDLL("user32").SendMessageTimeoutW(
        wintypes.HWND(int(button["hwnd"], 16)), click, 0, 0, unless_it_hangs, 20_000, None)
    return sorted(button["runs"])


async def false_functions(made, stored) -> dict[int, bytes]:
    """Bytes before the tables of functions that look like one more: it begins where a method in
    use does, and the rest of it leads to nowhere. The plain WinForms program of .NET 10 has
    such bytes in its CoreLib. Only where the first function is not in use, because the
    debugging DLL does not search so far otherwise."""
    async def number(at: int) -> int:
        return int.from_bytes(await made.client.mem_read(made.pid, at, 4), "little")

    planted = {}
    for row in stored.modules.values():
        if row["image"] != "r2r":
            continue
        base = int(row["base"], 16)
        used = sorted(at - base for at in (int(code["native_start"], 16) for code in stored.rows())
                      if base <= at < base + row["size"])
        header = base + await number(base + await number(base + await number(base + 60) + 248) + 64)
        entries = range(header + 16, header + 16 + 12 * await number(header + 12), 12)
        table, = [base + await number(at + 4) for at in entries if await number(at) == 102]
        if used and await number(table) != used[0]:
            nowhere = min([at for at in range(0x2000_0000, 0x7F00_0000, 1 << 24)
                            if await page_of(made, base + at) is None])
            planted[table - 3 * 12] = struct.pack("<III", used[-1], used[-1] + 1, nowhere)
    return planted


@pytest.mark.parametrize("variant, how", [
    *((variant, "") for variant in WINFORMS_VARIANTS), ("net10-x64-winforms", "false functions"),
    *((variant, "no images") for variant in WINFORMS_VARIANTS if "net48" in variant)])
async def test_a_click_shows_what_it_ran_for_the_first_time(start_target, verbs, monkeypatch,
                                                            variant, how):
    if how == "no images":
        monkeypatch.setenv(*WITHOUT_NATIVE_IMAGES)
    made = start_target(variant)
    images = await native_images(made)
    assert how != "no images" or not images
    one = verbs(made.client)
    if how == "false functions":
        taken = await one.ok("jit_snapshot", pid=made.pid, limit=1)
        planted = await false_functions(made, _jit._Store(one.ctx).load(
            "test", taken["summary"]["snapshot"]))
        assert planted, "this tests nothing"
        read = made.client.mem_read

        async def with_them(pid, address, size, *args, **kw):
            data = bytearray(await read(pid, address, size, *args, **kw))
            for at, false in planted.items():
                for i, byte in enumerate(false, at - address):
                    if 0 <= i < len(data):
                        data[i] = byte
            return bytes(data)

        made.client.mem_read = with_them
    before = await one.ok("jit_snapshot", pid=made.pid, limit=1)
    assert before["coverage"]["limits"] == (["ngen_not_listed"] if images else [])
    wanted = press_the_button(made)
    after = await one.ok("jit_diff", pid=made.pid, before=before["summary"]["snapshot"],
                         filter={"module": made.manifest["module"]})
    assert after["coverage"] == {"scope": "enumeration", "status": "complete", "limits": []}
    stubs = [row for row in items(after) if row["token"] == "0x06000000"]
    assert sorted((row["change"], f"{row['type']}.{row['method']}", row["reason"])
                  for row in items(after) if row not in stubs) == [
        ("new", name, "compiled") for name in wanted]
    # what WinForms runs is ready in its native image; without that it is compiled now, too, with
    # stubs for its calls into Windows, which the runtime files under the program
    is_ready = "system.windows.forms" in images
    assert {(row["change"], row["method"], row["reason"]) for row in stubs} <= (
        set() if is_ready or is_core(made) else {("new", "IL_STUB_PInvoke", "compiled")})
    forms = await one.ok("jit_diff", before=before["summary"]["snapshot"],
                         after=after["summary"]["after"],
                         filter={"module": "System.Windows.Forms.dll", "method": "OnClick"})
    assert [(row["change"], row["reason"]) for row in items(forms)
            if row["type"] == "System.Windows.Forms.Button"] == (
        [] if is_ready else [("new", "first_use" if is_core(made) else "compiled")])
    assert not any(after["summary"][kind] for kind in ("maybe_new", "maybe_added", "maybe_gone"))
    code = await one.ok("export_symbols", pid=made.pid, filter="Pry.Fixture.Pressed")
    assert code["coverage"]["status"] == "complete" and code["summary"]["exported"] == 1


@pytest.mark.parametrize("variant", ["net48-x64-winforms", "net48-x86-winforms"])
async def test_what_has_no_token_is_filed_where_sos_says(start_target, verbs, monkeypatch, variant):
    """The runtime makes stubs for calls into Windows. Without native images there are many,
    and most of them count as a part of the program, although it is WinForms that calls."""
    monkeypatch.setenv(*WITHOUT_NATIVE_IMAGES)
    made = start_target(variant)
    body = await verbs(made.client).ok("jit_snapshot", pid=made.pid, limit=5000)
    rows = [row for row in items(body) if row["token"] == "0x06000000"]
    assert sum(row["module"] == made.manifest["module"] for row in rows) > 10
    rows = random.Random(3).sample(rows, 12)
    said = ask_debugger(made, *[f"!ip2md {row['native_start'][2:]}" for row in rows])
    places = [re.search(r"Module:\s+(\w+)", text)[1] for text in said]
    for row, text in zip(rows, ask_debugger(made, *[f"!dumpmodule {place}" for place in places])):
        assert Path(re.search(r"Name:\s+(.*)", text)[1].strip()).name == row["module"], (row, text)


async def test_a_reused_pid_is_noticed(start_target, verbs):
    made = start_target("net48-x64")
    one = verbs(made.client)
    before = (await one.ok("jit_snapshot", pid=made.pid))["summary"]["snapshot"]
    listed = made.client.mem_processes

    async def later(**kw):
        return [{**row, "create_time_100ns": row["create_time_100ns"] + 1}
                for row in await listed(**kw)]

    made.client.mem_processes = later
    assert "another process now" in await one.refused("bad_arg", "jit_diff", pid=made.pid,
                                                      before=before)


# ------------------------------------------------------- what it could not see ----

@pytest.mark.parametrize("variant", VARIANTS)
async def test_refused_memory_never_makes_a_method_new_or_gone(start_target, verbs, variant):
    """Nothing happens in the program, so every 'new', 'gone' or 'moved' is a wrong answer."""
    made = start_target(variant)
    one = verbs(made.client)
    read, pages = made.client.mem_read, set()

    async def noting(pid, address, size, *args, **kw):
        pages.update(range(address & ~0xFFF, address + size, 0x1000))
        return await read(pid, address, size, *args, **kw)

    made.client.mem_read = noting
    whole = await one.ok("jit_snapshot", pid=made.pid, limit=5000)
    await one.close()
    refused: set[int] = set()

    async def refusing(pid, address, size, *args, **kw):
        if any(page in refused for page in range(address & ~0xFFF, address + size, 0x1000)):
            raise RuntimeError("ReadProcessMemory gle=299")
        return await read(pid, address, size, *args, **kw)

    made.client.mem_read = refusing
    pick, known = random.Random(7), {row["native_start"]: row for row in items(whole)}
    harmed = 0
    for trial in range(60):
        if trial >= 12 and harmed > 2:          # which pages matter differs from run to run
            break
        refused.clear()
        refused.update(pick.sample(sorted(pages), 1 if trial % 2 else 20))
        taken = await one.call("jit_snapshot", pid=made.pid, limit=5000)
        await one.close()
        if not taken["ok"] or taken["summary"]["snapshot"] is None:
            harmed += 1
            continue
        for row in items(taken):
            right = known[row["native_start"]]
            assert all(row[key] in (None, right[key]) for key in right if key != "token"), row
        assert is_whole(taken) is False or items(taken) == items(whole)
        for before, after in ((whole, taken), (taken, whole)):
            body = await one.between(before["summary"]["snapshot"],
                                     after["summary"]["snapshot"], limit=5000)
            assert not {"new", "gone", "moved", "module_loaded", "module_unloaded"} \
                & {row["change"] for row in items(body)}, items(body)[:3]
            if items(body):
                harmed += 1
                assert body["coverage"]["status"] == "partial"
    assert harmed > 2, "this tests nothing"


async def test_a_tiny_budget_and_no_time(target, verbs):
    one = verbs(target.client)
    whole = await one.ok("jit_snapshot", pid=target.pid, limit=5000)
    x64 = target.manifest["arch"] == "x64"
    for changed in ({"options": {"max_read_mb": 1}}, {"timeout_s": 0.4}, {"timeout_s": 0.01}):
        target.client.delay_s = 0.02 if "timeout_s" in changed else 0.0
        try:
            tiny = await one.call("jit_snapshot", pid=target.pid, limit=5000, **changed)
            diff = await one.call("jit_diff", pid=target.pid, limit=5000,
                                  before=whole["summary"]["snapshot"], **changed)
        finally:
            target.client.delay_s = 0.0
        if tiny["ok"] and is_whole(tiny):
            assert items(tiny) == items(whole)
        elif tiny["ok"]:
            assert tiny["warnings"] and (not x64 or tiny["next"]["dump"]), tiny
        for body in (tiny, diff):
            assert body["ok"] or "timeout_s" in changed and \
                body["error"]["kind"] == "deadline_exceeded", body
        if diff["ok"]:
            assert not {"new", "gone"} & {row["change"] for row in items(diff)}


# ------------------------------------------------------------- the second judge ----

@pytest.mark.parametrize("variant", ["net48-x64", "net48-x86"])
async def test_sos_says_the_same(start_target, verbs, variant):
    made = start_target(variant)
    rows = [row for row in items(await verbs(made.client).ok(
        "jit_snapshot", pid=made.pid, limit=5000)) if row["token"] != "0x06000000"]
    sample = random.Random(3).sample(rows, 12)
    widget = "Pry.Fixture.OnDemand"
    *said, found = ask_debugger(made, *(f"!ip2md {row['native_start']}" for row in sample),
                                f"!name2ee {made.manifest['module']} {widget}")
    for row, text in zip(sample, said):
        field = dict(re.findall(r"^\s*([\w ]+?):\s+(.*?)\s*$", text, re.M))
        assert field["Method Name"] == row["signature"], text
        assert int(field["mdToken"], 16) == int(row["token"], 16)
        assert int(field["CodeAddr"], 16) == int(row["native_start"], 16)
        assert field["IsJitted"] == "yes"

    def compiled(text: str) -> dict[str, bool]:
        """Method -> whether SOS says that it is compiled."""
        out = {}
        for line in text.splitlines():
            match = re.match(r"\s*[0-9a-f]+\s+[0-9a-f]+\s+(JIT|NONE|PreJIT)\s+(.*?)\s*$", line)
            if match and match[2].startswith(widget + "."):
                out[match[2]] = match[1] == "JIT"
        return out

    table, = re.findall(r"MethodTable:\s+([0-9a-f]+)", found)
    one = verbs(made.client)
    for command in ("", "compile"):
        if command:
            made.command(command)
        text, = ask_debugger(made, f"!dumpmt -md {table}")
        listed = {row["signature"] for row in items(await one.ok(
            "jit_snapshot", pid=made.pid, filter={"type": widget}, limit=100))}
        judged = compiled(text)
        assert judged and listed == {name for name, is_there in judged.items() if is_there}, text


def precompiled(image: bytes, x64: bool) -> tuple[set[int], dict[int, int]]:
    """What a ReadyToRun image says itself: where its functions begin, and the methods that it
    lists by token, start and token. Generic methods are in another table."""
    def number(at: int) -> int:
        return struct.unpack_from("<I", image, at)[0]

    def packed(at: int) -> tuple[int, int]:             # how the tables write a number
        size = next((n for n in range(4) if not image[at] >> n & 1), 4)
        if size == 4:
            return number(at + 1), at + 5
        return int.from_bytes(image[at:at + size + 1], "little") >> size + 1, at + size + 1

    options = number(60) + 24
    header = number(number(options + (224 if x64 else 208)) + 64)
    assert image[header:header + 4] == b"RTR\0"
    tables = {kind: (at, size) for kind, at, size in struct.iter_unpack(
        "<III", image[header + 16:header + 16 + 12 * number(header + 12)])}
    at, size = tables[102]
    begins = [number(entry) for entry in range(at, at + size, 12 if x64 else 8)]
    head, base = packed(tables[103][0])
    known = {}
    for index in range(head >> 2):                      # a tree for every 16 methods
        width = 1 << (head & 3)
        block = base + index // 16 * width
        at, bit = base + int.from_bytes(image[block:block + width], "little"), 8
        while bit:
            value, behind = packed(at)
            if index & bit and value & 2:
                at += value >> 2
            elif not index & bit and value & 1:
                at = behind
            else:
                break
            bit >>= 1
        value, behind = packed(at)
        if bit:
            if value & 3 or value >> 2 != index & 15:
                continue                                # no code for this one
            at = behind
        entry, _ = packed(at)
        known[begins[entry >> 2 if entry & 1 else entry >> 1]] = 0x06000001 + index
    return set(begins), known


@pytest.mark.parametrize("variant", ["net10-x64", "net10-x86", "net10-x64-single"])
async def test_precompiled_methods_are_those_of_the_image(start_target, verbs, variant):
    """Asked about such code that has not run yet, the debugging DLL names another method, and
    SOS says the same. Here the tables in the image are the judge."""
    made = start_target(variant)
    one = verbs(made.client)
    before = await one.ok("jit_snapshot", pid=made.pid, filter={"compilation": "r2r"}, limit=5000)
    made.command("compile")
    diff = await one.ok("jit_diff", pid=made.pid, before=before["summary"]["snapshot"], limit=5000)
    code = await one.ok("export_symbols", pid=made.pid, filter={"compilation": "r2r"})
    table, = [row["path"] for row in items(code) if row["format"] == "csv"]
    text = (one.exports.parent.parent / table).read_text("utf-8-sig")
    exported = [{**row, "native_start": row["address"]} for row in csv.DictReader(
        io.StringIO(text)) if row["part"] == "hot"]
    first_used = [row for row in items(diff) if row.get("reason") == "first_use"]
    assert first_used and len(items(before)) > 500 and len(exported) > 500

    stored = _jit._Store(one.ctx).load("test", diff["summary"]["after"])
    (base, size), = ((int(row["base"], 16), row["size"]) for row in stored.modules.values()
                     if row["name"].lower() == "system.private.corelib.dll")
    pages = [await page_of(made, base + at) for at in range(0, size, 0x1000)]
    begins, known = precompiled(b"".join(page or bytes(0x1000) for page in pages),
                                "x86" not in variant)
    assert len(known) > 20_000
    for rows in (items(before), first_used, exported):
        judged = 0
        for row in rows:
            start = int(row["native_start"], 16) - base
            if 0 <= start < size:
                assert start in begins, row
                assert known.get(start, int(row["token"], 16)) == int(row["token"], 16), row
                judged += start in known
        assert judged > len(rows) / 3, "most methods are not generic"


async def page_of(target, address: int) -> bytes | None:
    """None when the process has nothing there."""
    try:
        return await target.client.mem_read(target.pid, address, 0x1000)
    except RuntimeError:
        return None


@pytest.mark.parametrize("variant", ["net48-x64", "net48-x86"])
async def test_an_inlined_method_has_no_code_although_it_ran(start_target, verbs, variant):
    """There are Node objects, so their constructor ran, and with it these two."""
    made = start_target(variant)
    one = verbs(made.client)
    heap = await one.ok("heap_stat", pid=made.pid, filter="Pry.Fixture.Node")
    assert any(row["type"] == "Pry.Fixture.Node" and row["count"] for row in items(heap)), heap
    inlined = {"Pry.Fixture.NodeBase": ".ctor", "Pry.Fixture.Node": "set_Title"}
    said = ask_debugger(made, *(f"!name2ee {made.manifest['module']} {type_}.{name}"
                                for type_, name in inlined.items()))
    for (type_, name), text in zip(inlined.items(), said):
        assert "Not JITTED yet" in text, text
        body = await one.ok("jit_snapshot", pid=made.pid, filter=f"{type_}.{name}")
        assert items(body) == [] and "inlined" in body["warnings"][-1], body


# ------------------------------------------------------------------- the export ----

async def test_the_exported_code_is_that_of_the_process(target, verbs, store):
    one = verbs(target.client)
    body = await one.ok("export_symbols", pid=target.pid)
    # what is exported is whole; which methods there are is another question
    assert body["summary"]["exported"] == body["summary"]["matched"] > 50
    assert "code_not_read" not in body["coverage"]["limits"]
    images, rows = {}, []
    for file in items(body):
        data = (store / file["path"]).read_bytes()
        if file["format"] == "csv":
            rows = list(csv.DictReader(io.StringIO(data.decode("utf-8-sig"), newline="")))
        else:
            images[file["path"].rpartition("/")[2]] = pe.parse(data)
            assert len(data) < 40 << 20
    names = {(name, export["name"]): export["rva"] + image.image_base
             for name, image in images.items() for export in image.exports}
    assert len(names) == len(rows)
    for row in rows:
        address, size = int(row["address"], 16), int(row["size"])
        assert names[row["image"], row["symbol"]] == address
        assert images[row["image"]].read_va(address, size) == await target.client.mem_read(
            target.pid, address, size)
    await assert_like(target, images.values())
    main, = [row for row in rows if row["symbol"] == "Pry.Fixture.Program.Main"]
    assert main["module"] == target.manifest["module"]
    in_dump = await verbs().ok("export_symbols", path=dump_of(target, store),
                               filter={"module": target.manifest["module"]})
    assert in_dump["summary"]["exported"] > 20


async def assert_like(target, images) -> None:
    """Every byte of every section is what the process has there. The header and the symbols
    lie where the process has nothing."""
    for image in images:
        assert await page_of(target, image.image_base) is None
        for section in image.sections:
            start = image.image_base + section.va
            for at in range(start, start + section.vsize, 0x1000):
                assert (None if section.name == ".edata" else image.read_va(at, 0x1000)) \
                    == await page_of(target, at), (section.name, hex(at))


async def test_every_image_of_a_large_export_can_be_trusted(target, verbs, store, monkeypatch):
    """At an address of the process an image has what the process has, or nothing."""
    monkeypatch.setattr(_jit, "_MAX_NAMES", 20)
    body = await verbs(target.client).ok("export_symbols", pid=target.pid,
                                         filter={"compilation": "jit"})
    *files, table = items(body)
    images = {Path(file["path"]).name: pe.parse((store / file["path"]).read_bytes())
              for file in files}
    assert body["summary"]["images"] == len(images) >= 3
    await assert_like(target, images.values())
    rows = list(csv.DictReader(io.StringIO((store / table["path"]).read_text("utf-8-sig"))))
    assert len(rows) == sum(len(image.exports) for image in images.values()) == table["symbols"]
    for row in rows:
        address, size = int(row["address"], 16), int(row["size"])
        assert images[row["image"]].read_va(address, size) == await target.client.mem_read(
            target.pid, address, size), row
    assert len({step["args"]["name"] for step in body["next"].values()}) == len(images)


# ------------------------------------------------------------------------ speed ----

def many_methods(folder: Path, types: int = 500, each: int = 100) -> Path:
    """A program with this many compiled methods, built with the C# compiler of Windows."""
    compiler = Path(os.environ["WINDIR"], "Microsoft.NET", "Framework64", "v4.0.30319", "csc.exe")
    if not compiler.is_file():
        pytest.skip("no csc.exe of .NET Framework")
    lines = ["using System; using System.Reflection; using System.Runtime.CompilerServices;"]
    for k in range(types):
        lines.append(f"public class K{k} {{")
        lines += [f"public static int M{m}(int a, string b) {{ int r = a * {m}; for (int i = 0; "
                  f"i < 3; i++) r += b.Length ^ (i * {m + 1}); return r; }}" for m in range(each)]
        lines.append("}")
    lines.append("""public static class P { public static int Main() { int count = 0;
        foreach (Type t in typeof(P).Assembly.GetTypes()) if (t.Name[0] == 'K')
        foreach (MethodInfo m in t.GetMethods(BindingFlags.Static | BindingFlags.Public)) {
            RuntimeHelpers.PrepareMethod(m.MethodHandle); count++; }
        Console.WriteLine(count); Console.Out.Flush(); Console.ReadLine(); return 0; } }""")
    (folder / "many.cs").write_text("\n".join(lines))
    subprocess.run([str(compiler), "/nologo", "/platform:x64", "/out:many.exe", "many.cs"],
                   cwd=folder, check=True, capture_output=True, timeout=120)
    return folder / "many.exe"


WINFORMS = ("Add-Type -AssemblyName System.Windows.Forms; $f = New-Object Windows.Forms.Form; "
            "$f.Text = 'x'; $null = $f.Handle; 1; [Console]::ReadLine()")


@pytest.mark.parametrize("program", ["many", "powershell"])
async def test_large_programs_over_a_slow_connection(tmp_path, verbs, program):
    """Within the time that a call has: one that runs out of it is not complete. How long they
    take is printed, and depends on what else the machine does."""
    if program == "many":
        command = [str(many_methods(tmp_path))]
    else:
        command = [shutil.which("powershell.exe") or "powershell.exe", "-NoProfile", "-STA",
                   "-Command", WINFORMS]
    proc = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, text=True, creationflags=0x08000000)
    client = None
    try:
        in_job(proc)
        count = int(proc.stdout.readline())
        client = LocalClient(proc.pid, delay_s=FAR_S)
        one = verbs(client)
        ngen = [] if program == "many" else ["*"]
        for _ in range(3):              # a program that has just started may still change
            started = time.monotonic()
            body = await one.ok("jit_snapshot", pid=proc.pid, ngen=ngen)
            seconds = time.monotonic() - started
            if set(body["coverage"]["limits"]) <= {"ngen_not_listed", "names_missing"}:
                break
        else:
            pytest.fail(json.dumps(body)[-900:])
        print(f"\n{program}: {body['summary']['item_total']} pieces of code, {seconds:.1f} s")
        assert body["summary"]["item_total"] > (count if program == "many" else 100_000)
        started = time.monotonic()
        diff = await one.ok("jit_diff", pid=proc.pid, before=body["summary"]["snapshot"])
        print(f"{program}: diff {time.monotonic() - started:.1f} s, {diff['summary']}")
        assert (diff["coverage"]["status"], diff["summary"]["gone"]) == ("complete", 0), \
            diff.get("warnings")
        if program == "many":
            started = time.monotonic()
            body = await one.ok("export_symbols", pid=proc.pid, filter={"compilation": "jit"})
            print(f"{program}: export {time.monotonic() - started:.1f} s, {body['summary']}")
            assert body["summary"]["exported"] == body["summary"]["matched"] > count
    finally:
        if client is not None:
            client.close()
        proc.kill()
        proc.wait()
        proc.stdin.close()
        proc.stdout.close()
