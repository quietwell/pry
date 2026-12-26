"""``clr_manage`` with the real helper on real .NET programs of this PC.

``scripts/build_clrhost.ps1`` and ``scripts/build_clr_fixture.ps1`` build what it
needs; without them these tests are skipped. The first look at each runtime
fetches its debugging DLL from Microsoft's symbol server."""
from __future__ import annotations

import asyncio
import ctypes
import os
import subprocess
import sys
import time
from ctypes import wintypes
from pathlib import Path

import _catalog
import pytest

from pry.clr.host import CLOSED_HINT
from pry.mcp.tools import build_server
from pry.mcp.tools.clr import _common

from ._fixture import (  # noqa: F401 — pytest finds the fixtures by name
    BUILD,
    VARIANTS,
    Target,
    in_job,
    start_debugger,
    start_target,
    target,
)
from ._local_client import LocalClient, system_processes

HELPERS = BUILD.parent
FULL_DUMP = 0x00041826      # what dump_manage(action='process_snapshot') asks for
LOOKS = ("runtimes", "modules", "method_at", "threads", "stack", "heap_stat")

pytestmark = [
    pytest.mark.skipif(sys.platform != "win32", reason="Windows only"),
    *(pytest.mark.skipif(not (HELPERS / arch / "pry-clrhost.exe").is_file(),
                         reason=f"helper {arch} is not built: run scripts/build_clrhost.ps1")
      for arch in ("win-x64", "win-x86"))]


def write_dump(pid: int, path: Path) -> None:
    """As the agent does it: from a 64-bit program, with its default flags."""
    kernel32, dbghelp = ctypes.WinDLL("kernel32", use_last_error=True), ctypes.WinDLL("dbghelp")
    kernel32.OpenProcess.restype = kernel32.CreateFileW.restype = wintypes.HANDLE
    process = kernel32.OpenProcess(0x1FFFFF, False, pid)
    assert process, ctypes.get_last_error()
    file = kernel32.CreateFileW(str(path), 0xC0000000, 0, None, 2, 0x80, None)
    dbghelp.MiniDumpWriteDump.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.HANDLE,
                                          ctypes.c_int, *[ctypes.c_void_p] * 3]
    try:
        assert dbghelp.MiniDumpWriteDump(process, pid, file, FULL_DUMP, None, None, None)
    finally:
        kernel32.CloseHandle(wintypes.HANDLE(file))
        kernel32.CloseHandle(wintypes.HANDLE(process))


def write_dump_32(pid: int, path: Path) -> None:
    """From a 32-bit program, the only kind that writes a usable dump of one."""
    proc = start_debugger("x86", pid, "-c", f".dump /ma {path};q", stdin=subprocess.DEVNULL)
    out, _ = proc.communicate(timeout=120)
    assert path.is_file(), out


def helpers() -> list[int]:
    """The helpers that this process has running."""
    return [row["pid"] for row in system_processes()
            if row["parent_pid"] == os.getpid() and row["image_name"] == "pry-clrhost.exe"]


class Tool:
    """The tool of an orchestrator that has this PC as its user view."""

    def __init__(self, store: Path, client: LocalClient | None) -> None:
        self.ctx = _catalog._minimal_context()
        self.ctx.cfg.artifacts.dir = str(store)
        if client is not None:
            self.ctx.session.clients["lab.user"] = client
        self.server = build_server(self.ctx)

    async def call(self, action: str, *, tool: str = "clr_manage", **args) -> dict:
        res = await self.server.call_tool(tool, {"action": action, "name": "user", **args})
        return res.structured_content

    async def whole(self, action: str, **args) -> dict:
        """A complete answer. A running program may need a second look, as the
        warning says: .NET 10 ends a thread of its own about 4 s after the start,
        and the stack that is being read goes with it."""
        body = await self.call(action, **args)
        if "again" in body.get("next", {}):
            assert "call again" in body["warnings"][-1]
            again = body["next"]["again"]["args"]
            assert (again["action"], again["pid"]) == (action, args["pid"])
            body = await self.call(**again)
        assert body["ok"], body
        assert body["coverage"]["status"] == "complete", body
        return body

    async def __aenter__(self) -> Tool:
        return self

    async def __aexit__(self, *_exc: object) -> None:
        await self.ctx.close_clr()
        assert not helpers()


@pytest.fixture(scope="module")
def store(tmp_path_factory) -> Path:
    """One artifacts folder for all tests, so that each debugging DLL is fetched once."""
    folder = tmp_path_factory.mktemp("store")
    (folder / "dumps").mkdir()
    return folder


@pytest.fixture(scope="module")
def dump(target, store) -> str:
    """A full dump of the target, as path= takes it."""
    name = f"dumps/{target.variant}.dmp"
    write = write_dump if target.manifest["arch"] == "x64" else write_dump_32
    write(target.pid, store / name)
    return name


@pytest.fixture(params=["live", "dump"])
async def look(request, target, store):
    """``await look(action, ...)``: the rows and the whole answer, which has to
    be complete."""
    where = {"pid": target.pid} if request.param == "live" else {
        "path": request.getfixturevalue("dump")}
    async with Tool(store, target.client) as tool:
        async def ask(action: str, **args) -> tuple[list[dict], dict]:
            body = await tool.whole(action, limit=256, **where, **args)
            assert body["data"]["consistency"] == request.param
            assert body["summary"]["truncated"] is False
            return body["data"]["items"], body

        ask.source = request.param
        yield ask


# -------------------------------------------- the same as the program says ----

async def test_runtime(target, look):
    (row,), body = await look("runtimes")
    said = target.manifest
    assert (row["flavor"], row["arch"], row["status"]) == (said["runtime"], said["arch"], "ready")
    assert row["single_file"] is ("single" in target.variant)
    if said["runtime"] == "core":            # 10.0.1626.57010 is 10.0.16
        major, minor, build, _ = map(int, row["version"].split("."))
        assert f"{major}.{minor}.{build // 100}" == said["runtime_version"]
    else:
        assert row["version"].startswith("4.8.")
    assert row["dac"]["name"].startswith("mscordac") and len(row["dac"]["sha256"]) == 64
    assert "warnings" not in body


async def test_modules(target, look):
    rows, _ = await look("modules")
    main, = [row for row in rows if row["name"] == target.manifest["module"]]
    hidden, = [row for row in rows if row["name"].startswith(target.manifest["memory_assembly"])]
    if "single" in target.variant:           # its own assemblies look the same as hidden ones
        assert {row["in_memory"] for row in rows if not row["dynamic"]} == {None}
    else:
        assert main["in_memory"] is False and hidden["in_memory"] is True
    assert int(hidden["metadata_va"], 16) and hidden["metadata_size"] > 0
    assert int(main["base"], 16) and main["dynamic"] is False


async def test_threads(target, look):
    rows, _ = await look("threads")
    by_tid = {row["tid"]: row for row in rows if row["alive"]}
    for thread in [*target.manifest["threads"], target.manifest["main_thread"]]:
        row = by_tid[thread["os_tid"]]
        assert row["managed_id"] == thread["managed_id"]
        assert row["exception"] == thread.get("exception"), thread
        assert row["stable"] is True, "it is parked"
    assert sum(row["finalizer"] for row in rows) == 1
    if target.manifest["runtime"] == "core":
        assert {row["lock_count"] for row in rows} == {None}


async def test_stacks(target, look):
    rows, _ = await look("stack")
    for thread in [*target.manifest["threads"], target.manifest["main_thread"]]:
        mine = [row for row in rows if row["tid"] == thread["os_tid"]]
        assert [row["frame"] for row in mine] == list(range(len(mine)))
        assert all(row["stable"] for row in mine)
        names = iter(row["method"].partition("(")[0] for row in mine if row["kind"] == "managed")
        # in this order, but the frames of a throw may lie between them
        assert all(any(name == wanted or name.endswith("." + wanted) for name in names)
                   for wanted in thread["frames"]), (thread, mine)
        only, _ = await look("stack", tid=thread["os_tid"])
        assert [row["method"] for row in only] == [row["method"] for row in mine]


async def test_a_short_stack_says_that_it_goes_on(target, store):
    thread = target.thread("plain")
    async with Tool(store, target.client) as tool:
        whole = await tool.call("stack", pid=target.pid, tid=thread["os_tid"])
        frames = whole["summary"]["item_total"]
        for wanted in (1, frames - 1, frames):
            body = await tool.call("stack", pid=target.pid, tid=thread["os_tid"],
                                   max_frames=wanted)
            assert body["summary"]["item_total"] == wanted
            assert body["coverage"]["limits"] == ([] if wanted == frames else ["max_frames"])


async def test_methods(target, look):
    threads = target.manifest["threads"]
    ntdll = next(m for m in await target.client.mem_modules(target.pid)
                 if m["name"].lower() == "ntdll.dll"
                 and (m["base"] < 1 << 32) is (target.manifest["arch"] == "x86"))
    native = hex(ntdll["base"] + 0x1800)
    rows, _ = await look("method_at",
                         addresses=[native, *(thread["code_address"] for thread in threads)])
    assert rows[0]["address"] == native and rows[0]["status"] == "not_managed"
    for thread, row in zip(threads, rows[1:], strict=True):
        assert (row["address"], row["status"]) == (thread["code_address"], "method")
        assert f"{row['type']}.{row['method']}" == thread["method"]
        assert row["module"] == target.manifest["module"]
        start = int(row["native_start"], 16)
        assert int(row["address"], 16) == start + row["offset"]
        assert row["offset"] < row["native_size"]


async def test_widgets(target, look):
    rows, body = await look("heap_stat", filter={"type": "Pry.Fixture.Widget"})
    widget, = [row for row in rows if row["type"] == "Pry.Fixture.Widget"]
    assert widget["count"] == target.manifest["widgets"] == 1234
    assert widget["module"] == target.manifest["module"]
    assert body["summary"]["objects"] > 1234 and body["summary"]["bytes"] > widget["bytes"]
    everything, whole = await look("heap_stat")
    assert sum(row["count"] for row in everything) == whole["summary"]["objects"]
    assert sum(row["bytes"] for row in everything) == whole["summary"]["bytes"]
    assert [row["bytes"] for row in everything] == sorted(
        (row["bytes"] for row in everything), reverse=True)
    many, _ = await look("heap_stat", options={"min_count": 1000})
    assert {row["type"] for row in many} == {
        row["type"] for row in everything if row["count"] >= 1000}


async def test_the_metadata_of_a_module(target, store):
    """What the help of ``modules`` says about bin_manage."""
    async with Tool(store, target.client) as tool:
        rows = (await tool.call("modules", pid=target.pid, limit=256))["data"]["items"]
        readable = [row for row in rows if row["layout"] != "flat" and not row["in_memory"]]
        assert readable
        for row in readable:
            body = await tool.call("dotnet", tool="bin_manage", pid=target.pid,
                                   address=row["base"], size=row["size"])
            assert body["ok"] and body["data"]["kind"] in ("il", "readytorun", "ngen", "mixed"), (
                row, body)


# ------------------------------------------------ what it could not see --------

async def test_a_tiny_budget(target, store):
    """Never a complete answer that is not one."""
    async with Tool(store, target.client) as tool:
        for action in LOOKS:
            args = {"addresses": [target.thread("plain")["code_address"], "0x7ff600000000"]} \
                if action == "method_at" else {}
            whole = await tool.call(action, pid=target.pid, limit=256, **args)
            tiny = await tool.call(action, pid=target.pid, limit=256,
                                   options={"max_read_mb": 1}, **args)
            if not tiny["ok"]:
                assert tiny["error"]["kind"] == "bad_arg" and "budget" in tiny["error"]["error"]
            elif tiny["coverage"]["status"] == "complete":
                assert tiny["summary"]["item_total"] == whole["summary"]["item_total"]
            else:
                assert tiny["warnings"]
                assert {"more_memory", "again"} & set(tiny["next"])
                # each address is judged by itself, and rightly
                assert not any(row.get("status") == "not_managed"
                               and row["address"] != "0x7ff600000000"
                               for row in tiny["data"]["items"])


@pytest.mark.parametrize("variant", VARIANTS)
async def test_refused_metadata_is_not_taken_from_this_pc(start_target, store, variant):
    """The file lies on this PC under the path that the target says."""
    made = start_target(variant)
    async with Tool(store, made.client) as tool:
        rows = (await tool.call("modules", pid=made.pid, limit=256))["data"]["items"]
        module, = [row for row in rows if row["name"] == made.manifest["module"]]
        await tool.ctx.close_clr()
        start = int(module["metadata_va"], 16) & ~0xFFF
        end = int(module["metadata_va"], 16) + module["metadata_size"]
        read = made.client.mem_read

        async def refusing(pid, address, size, space="user", timeout=None, **kw):
            if address < end and start < address + size:
                raise RuntimeError("ReadProcessMemory gle=299")
            return await read(pid, address, size, space, timeout, **kw)

        made.client.mem_read = refusing
        body = await tool.call("heap_stat", pid=made.pid, filter="Pry.Fixture.Widget")
        assert body["ok"], body
        assert body["coverage"]["status"] == "partial"
        assert "unreadable_metadata" in body["coverage"]["limits"]
        assert "take one with full memory" not in body["warnings"][-1]
        assert body["data"]["items"] == []
        body = await tool.call("method_at", pid=made.pid,
                               address=made.thread("plain")["code_address"])
        assert body["data"]["items"][0]["status"] != "not_managed"
        assert body["coverage"]["status"] != "complete"
        # refused each time is not destroyed, and nobody is told so
        await asyncio.sleep(_common.A_MOMENT_S + 0.2)
        body = await tool.call("heap_stat", pid=made.pid, filter="Pry.Fixture.Widget")
        assert "this view may not read it" in body["warnings"][-1]
        assert "again" not in body.get("next", {})
        # but what was refused once is not remembered
        made.client.mem_read = read
        body = await tool.whole("heap_stat", pid=made.pid, filter="Pry.Fixture.Widget")
        assert body["data"]["items"][0]["count"] == 1234


async def test_out_of_time(start_target, store):
    made = start_target("net10-x64")
    async with Tool(store, made.client) as tool:
        await tool.call("runtimes", pid=made.pid)
        made.client.delay_s = 0.25
        started = time.monotonic()
        body = await tool.call("heap_stat", pid=made.pid, timeout_s=2)
        assert time.monotonic() - started < 5
        assert body["ok"] is False and body["error"]["kind"] == "deadline_exceeded" or (
            body["coverage"]["status"] != "complete" and "timeout" in body["coverage"]["limits"]
            and list(body["next"]) == ["more_time", "dump", "download", "heap_stat"]), body
        made.client.delay_s = 0.0
        await tool.whole("heap_stat", pid=made.pid)


@pytest.mark.parametrize("action", LOOKS)
@pytest.mark.parametrize("variant", ["net48-x64", "net10-x86"])
async def test_the_process_ends_in_the_middle(start_target, store, variant, action):
    made = start_target(variant)
    args = {"addresses": [made.thread("plain")["code_address"], "0x10000"]} \
        if action == "method_at" else {}
    last = 2 if action == "runtimes" else 6
    async with Tool(store, made.client) as tool:
        if action != "runtimes":
            await tool.call("runtimes", pid=made.pid)
        read, reads = made.client.mem_read, 0

        async def dying(*args, **kw):
            nonlocal reads
            reads += 1
            if reads == last:
                made.proc.kill()
                made.proc.wait()
            return await read(*args, **kw)

        made.client.mem_read = dying
        body = await tool.call(action, pid=made.pid, **args)
        assert reads >= last
        if body["ok"]:
            assert body["coverage"]["status"] == "partial"
            assert "process_gone" in body["coverage"]["limits"]
            assert not any(row.get("status") == "not_managed" for row in body["data"]["items"])
        else:
            assert body["error"]["kind"] == "process_gone", body
        body = await tool.call(action, pid=made.pid, **args)
        assert body["error"]["kind"] == "process_gone", body


async def test_the_helper_ends_in_the_middle(start_target, store):
    made = start_target("net10-x64")
    async with Tool(store, made.client) as tool:
        await tool.call("runtimes", pid=made.pid)
        read, before = made.client.mem_read, helpers()

        async def killing(*args, **kw):
            for pid in before:
                subprocess.run(["taskkill", "/F", "/PID", str(pid)], capture_output=True)
            before.clear()
            return await read(*args, **kw)

        made.client.mem_read = killing
        body = await tool.call("heap_stat", pid=made.pid)
        assert body["error"]["kind"] == "clr_helper_lost", body
        assert body["error"]["retryable"] is True and "call again" in body["error"]["hint"]
        await tool.whole("heap_stat", pid=made.pid)


# ---------------------------------------------------- other programs --------

@pytest.mark.parametrize("variant", ["net48-x86", "net10-x86"])
async def test_a_dump_of_32_bit_code_by_a_64_bit_program(start_target, store, variant):
    """That is what the agent writes. It must not give a wrong answer, and
    nothing may lead there."""
    made = start_target(variant)
    dump = f"dumps/wow64-{variant}.dmp"
    write_dump(made.pid, store / dump)
    async with Tool(store, made.client) as tool:
        body = await tool.call("runtimes", path=dump)
        row, = body["data"]["items"]
        assert (row["status"], row["arch"]) == ("unsupported", "x86"), body
        assert "32-bit" in row["reason"] and row["reason"] in body["warnings"][0]
        for action in ("modules", "threads", "stack", "heap_stat"):
            body = await tool.call(action, path=dump)
            assert body["ok"] is False and body["error"]["kind"] == "clr_unsupported", body
        body = await tool.call("heap_stat", pid=made.pid, options={"max_read_mb": 1},
                               timeout_s=0.01)
        assert "dump" not in body.get("next", {})


async def test_a_closed_dump_can_be_deleted(start_target, store):
    made = start_target("net10-x64")
    file = store / "dumps" / "delete-me.dmp"
    write_dump(made.pid, file)
    async with Tool(store, None) as tool:
        assert (await tool.call("runtimes", path="dumps/delete-me.dmp"))["ok"]
        assert len(helpers()) == 1
        body = await tool.call("close", path="dumps/delete-me.dmp")
        assert body["data"] == {"dump": "delete-me.dmp", "closed": 1}
        file.unlink()


async def test_a_budget_that_is_used_up_is_no_unreadable_memory(target, store):
    async with Tool(store, target.client) as tool:
        for budget in (1, 2, 4):
            body = await tool.call("heap_stat", pid=target.pid, options={"max_read_mb": budget})
            if body["coverage"]["status"] != "complete":
                assert "read_budget" in body["coverage"]["limits"], body
                assert "unreadable_memory" not in body["coverage"]["limits"], body
                assert "could not be read" not in body["warnings"][-1]
                assert body["next"]["more_memory"]["args"]["options"] == {
                    "max_read_mb": 4 * budget}


async def test_pages_that_belong_together(start_target, store):
    """.NET 10 ends a thread of its own about 4 s after the start. No frame of
    another thread may be lost between two pages because of that."""
    made = start_target("net10-x64")
    async with Tool(store, made.client) as tool:
        body = await tool.call("stack", pid=made.pid, limit=2)
        rows, total = body["data"]["items"], body["summary"]["item_total"]
        await asyncio.sleep(5)
        while cursor := body["summary"].get("next_cursor"):
            body = await tool.call("stack", pid=made.pid, limit=2, cursor=cursor)
            assert body["data"]["look_age_s"] >= 5
            rows += body["data"]["items"]
        assert len(rows) == total
        frames: dict[int, list[int]] = {}
        for row in rows:
            frames.setdefault(row["tid"], []).append(row["frame"])
        assert all(seen == list(range(len(seen))) for seen in frames.values()), frames


async def test_each_address_is_judged_by_itself(target, store):
    """Also next to those of a P/Invoke stub, which has no type."""
    async with Tool(store, target.client) as tool:
        rows = (await tool.whole("stack", pid=target.pid, limit=256))["data"]["items"]
        native = next(module["base"] for module in await target.client.mem_modules(target.pid)
                      if module["name"].lower() == "kernel32.dll") + 0x1000
        ips = sorted({row["ip"] for row in rows if row["ip"]})
        body = await tool.whole("method_at", pid=target.pid, addresses=[*ips, hex(native)])
        assert body["data"]["items"][-1]["status"] == "not_managed"


async def test_a_rare_type_behind_min_count(target, store):
    async with Tool(store, target.client) as tool:
        body = await tool.call("heap_stat", pid=target.pid, filter="Pry.Fixture.",
                               options={"min_count": 100_000})
        assert body["data"]["items"] == [] and "min_count" in body["coverage"]["limits"]
        again = body["next"]["all_types"]["args"]
        body = await tool.call(**again)
        assert "Pry.Fixture.Widget" in [row["type"] for row in body["data"]["items"]]


@pytest.mark.parametrize("variant, framework", [("net10-x64-single", False), ("net48-x86", True)])
async def test_the_hint_about_an_unsigned_dac_path(start_target, tmp_path, variant, framework):
    """Only the setting is wrong, so only that is said."""
    made = start_target(variant)
    unsigned = tmp_path / ("mscordacwks.dll" if framework else "mscordaccore.dll")
    unsigned.write_bytes((HELPERS / "win-x64" / "pry-clrhost.dll").read_bytes())
    async with Tool(tmp_path / "store", made.client) as tool:
        tool.ctx.cfg.clr.dac_path = str(unsigned)
        tool.ctx.cfg.symbols.allow_download = False

        async def none(remote, local, **kw):
            raise RuntimeError("No such file")

        made.client.file_download = none
        error = (await tool.call("heap_stat", pid=made.pid))["error"]
        assert error["kind"] == "dac_untrusted" and "(config)" in error["error"], error
        assert "clr.dac_path" in error["hint"] and "allow_download" in error["hint"]
        assert "update .NET" not in error["hint"], error


@pytest.mark.parametrize("variant, name", [("net48-x64", "mscordacwks.dll"),
                                           ("net10-x86", "mscordaccore.dll")])
async def test_the_targets_own_debugging_dll(start_target, tmp_path, variant, name):
    """The last source, also when an earlier one had a DLL that Microsoft did not
    sign. The same check decides about both."""
    made = start_target(variant)
    unsigned = tmp_path / name
    unsigned.write_bytes((HELPERS / "win-x64" / "pry-clrhost.dll").read_bytes())
    download = made.client.file_download

    async def replaced(remote, local, **kw):
        return await download(str(unsigned), local, **kw)

    for own_is_good in (False, True):
        async with Tool(tmp_path / f"store-{own_is_good}", made.client) as tool:
            tool.ctx.cfg.clr.dac_path = str(unsigned)
            tool.ctx.cfg.symbols.allow_download = False
            made.client.file_download = download if own_is_good else replaced
            body = await tool.call("runtimes", pid=made.pid)
            row, = body["data"]["items"]
            if own_is_good:
                assert (row["status"], row["dac"]["origin"]) == ("ready", "target"), body
                await tool.whole("threads", pid=made.pid)
            else:
                assert row["status"] == "dac_untrusted", body
                assert "(config) is not signed" in row["reason"]
                assert "(target) is not signed" in row["reason"]
                body = await tool.call("threads", pid=made.pid)
                assert body["error"]["kind"] == "dac_untrusted", body


@pytest.mark.parametrize("listed_as", ["", "helper.dll"])
@pytest.mark.parametrize("variant, runtime", [
    ("net48-x64", "clr.dll"), ("net48-x86", "clr.dll"), ("net10-x64", "coreclr.dll")])
async def test_a_runtime_that_the_module_list_does_not_show(start_target, store, variant, runtime,
                                                            listed_as):
    """The program's own list leaves it out or renames it, and everything works all the same."""
    made = start_target(variant)
    listed = made.client.mem_modules

    async def changed(pid, **kw):
        return [{**row, "name": listed_as, "path": f"C:\\x\\{listed_as}"}
                if row["name"].lower() == runtime else row for row in await listed(pid, **kw)
                if listed_as or row["name"].lower() != runtime]

    made.client.mem_modules = changed
    async with Tool(store, made.client) as tool:
        body = await tool.whole("runtimes", pid=made.pid)
        row, = body["data"]["items"]
        assert (row["module"].lower(), row["status"], row["listed_as"]) == (
            runtime, "ready", listed_as)
        warning, = body["warnings"]
        assert ('calls it "helper.dll"' if listed_as else "does not have it") in warning
        rows = (await tool.whole("stack", pid=made.pid, limit=256))["data"]["items"]
        assert "ParkPlain" in str([frame["method"] for frame in rows])


@pytest.mark.parametrize("variant, runtime", [
    ("net48-x64", "clr.dll"), ("net10-x64", "coreclr.dll")])
async def test_a_runtime_whose_module_cannot_be_read(start_target, store, variant, runtime):
    made = start_target(variant)
    module = next(row for row in await made.client.mem_modules(made.pid)
                  if row["name"].lower() == runtime)
    read = made.client.mem_read

    async def closed(pid, address, size, *args, **kw):
        if address < module["base"] + module["size"] and module["base"] + 0x1000 < address + size:
            raise RuntimeError("ReadProcessMemory gle=299")
        return await read(pid, address, size, *args, **kw)

    made.client.mem_read = closed
    async with Tool(store, made.client) as tool:
        body = await tool.call("runtimes", pid=made.pid)
        assert body["data"]["items"][0]["status"] == "unreadable", body
        assert body["coverage"]["status"] == "partial" and CLOSED_HINT in body["warnings"][0]
        assert "signature" not in str(body["warnings"])
        error = (await tool.call("stack", pid=made.pid))["error"]
        assert (error["kind"], error["hint"]) == ("read_failed", CLOSED_HINT), error
        made.client.mem_read = read
        await tool.whole("stack", pid=made.pid, limit=256)


def _make_read_only(made: Target, base: int) -> None:
    """Stops the program, and sets every page of this image to read-only."""
    kernel32, ntdll = ctypes.WinDLL("kernel32", use_last_error=True), ctypes.WinDLL("ntdll")
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.VirtualProtectEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t,
                                          wintypes.DWORD, ctypes.c_void_p]
    ntdll.NtSuspendProcess.argtypes = kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    process, before = kernel32.OpenProcess(0x1FFFFF, False, made.pid), wintypes.DWORD()
    assert process, ctypes.get_last_error()
    try:
        assert ntdll.NtSuspendProcess(process) == 0
        for row in made.client.regions():
            if row["allocation_base"] == base:
                assert kernel32.VirtualProtectEx(process, row["base"], row["size"], 0x2,
                                                 ctypes.byref(before)), ctypes.get_last_error()
    finally:
        kernel32.CloseHandle(process)


@pytest.mark.parametrize("variant, runtime", [
    ("net48-x64", "clr.dll"), ("net48-x86", "clr.dll"), ("net10-x64", "coreclr.dll"),
    ("net10-x86", "coreclr.dll")])
async def test_a_runtime_whose_pages_are_all_read_only(start_target, store, variant, runtime):
    """It is out of the list, too, and still not taken for a file without code."""
    made = start_target(variant)
    try:
        listed = await made.client.mem_modules(made.pid)
        base = next(row["base"] for row in listed if row["name"].lower() == runtime)
        _make_read_only(made, base)
        assert {row["protect"] for row in made.client.regions()
                if row["allocation_base"] == base} == {0x2}

        async def changed(pid, **kw):
            return [row for row in listed if row["base"] != base]

        made.client.mem_modules = changed
        async with Tool(store, made.client) as tool:
            row, = (await tool.whole("runtimes", pid=made.pid))["data"]["items"]
            assert (row["module"].lower(), row["status"], row["listed_as"]) == (
                runtime, "ready", "")
            await tool.whole("stack", pid=made.pid, limit=256)
    finally:
        made.proc.kill()                   # stopped, it would not end by itself


MAP = """import ctypes, sys
load = ctypes.WinDLL("kernel32", use_last_error=True).LoadLibraryExW
load.argtypes, load.restype = [ctypes.c_wchar_p, ctypes.c_void_p, ctypes.c_uint], ctypes.c_void_p
print(all(load(path, None, 0x20) for path in sys.argv[1:]), flush=True)
input()"""


async def test_a_program_with_net_files_mapped_for_their_resources(store):
    """LOAD_LIBRARY_AS_IMAGE_RESOURCE, as every tool does that reads a version or an
    icon. Windows itself keeps code from running there, which is what pry goes by."""
    folder = Path(os.environ["SystemRoot"], "Microsoft.NET", "Framework64", "v4.0.30319")
    files = [folder / "clr.dll", folder / "clrjit.dll"]
    if not all(map(Path.is_file, files)):
        pytest.skip("there is no .NET Framework")
    proc = subprocess.Popen(
        [getattr(sys, "_base_executable", sys.executable), "-c", MAP, *map(str, files)],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, creationflags=0x08000000)
    try:
        in_job(proc)
        assert proc.stdout.readline().strip() == "True"
        client = LocalClient(proc.pid)
        mapped = [row for row in client.regions(want_names=True)
                  if row["mapped_file"].lower().endswith(("clr.dll", "clrjit.dll"))]
        assert [(row["allocation_protect"], row["protect"]) for row in mapped] == [(2, 2)] * 2
        kernel32, before = ctypes.WinDLL("kernel32", use_last_error=True), wintypes.DWORD()
        kernel32.OpenProcess.restype = wintypes.HANDLE
        process = wintypes.HANDLE(kernel32.OpenProcess(0x0008, False, proc.pid))
        for row in mapped:
            page = ctypes.c_void_p(row["base"] + 0x1000), ctypes.c_size_t(0x1000)
            for wanted in (0x10, 0x20, 0x40, 0x80):           # PAGE_EXECUTE and the others
                assert not kernel32.VirtualProtectEx(process, *page, wanted, ctypes.byref(before))
        kernel32.CloseHandle(process)
        async with Tool(store, client) as tool:
            for action in ("runtimes", "stack"):
                body = await tool.call(action, pid=proc.pid)
                assert body["error"]["kind"] == "no_clr", body
        client.close()
    finally:
        proc.kill()
        proc.wait()


MAP_AS_PROGRAM = """import ctypes, sys
kernel32, whole = ctypes.WinDLL("kernel32", use_last_error=True), ctypes.c_void_p
kernel32.CreateFileW.restype = kernel32.CreateFileMappingW.restype = whole
kernel32.MapViewOfFile.restype = whole
SEC_IMAGE, READ_ONLY, GENERIC_READ, FILE_MAP_READ = 0x1000000, 2, 0x80000000, 4
file = whole(kernel32.CreateFileW(sys.argv[1], GENERIC_READ, 5, None, 3, 0, None))
section = whole(kernel32.CreateFileMappingW(file, None, SEC_IMAGE | READ_ONLY, 0, 0, None))
print(bool(kernel32.MapViewOfFile(section, FILE_MAP_READ, 0, 0, 0)), flush=True)
input()"""


@pytest.mark.parametrize("flavor", ["framework", "core"])
async def test_a_program_that_maps_a_runtime_only_to_look_at_it(store, flavor):
    """SEC_IMAGE, as viewers and scanners do. Code could run there, unlike above, and the
    runtime can be inspected; but nothing was ever started in it."""
    file = BUILD / "net10-x64" / "coreclr.dll" if flavor == "core" else \
        Path(os.environ["SystemRoot"], "Microsoft.NET", "Framework64", "v4.0.30319", "clr.dll")
    if not file.is_file():
        pytest.skip(f"there is no {file}")
    proc = subprocess.Popen(
        [getattr(sys, "_base_executable", sys.executable), "-c", MAP_AS_PROGRAM, str(file)],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, creationflags=0x08000000)
    try:
        in_job(proc)
        assert proc.stdout.readline().strip() == "True"
        client = LocalClient(proc.pid)
        async with Tool(store, client) as tool:
            for action in ("runtimes", "stack", "runtimes"):
                body = await tool.call(action, pid=proc.pid)
                assert body["error"]["kind"] == "no_clr", body
                assert f'"{file.name}" is mapped into its memory' in body["error"]["error"]
        client.close()
    finally:
        proc.kill()
        proc.wait()


async def test_a_symbol_server_that_is_still_sending(start_target, tmp_path):
    """The words for that come from the helper, and pry goes by them."""
    async def trickle(reader, writer):
        await reader.readuntil(b"\r\n\r\n")
        writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 1400000\r\n\r\n" + bytes(400000))
        await reader.read()                          # until the helper goes away
        writer.close()

    async def no_file(*_args, **_kw):
        raise RuntimeError("not here")

    made = start_target("net10-x64")
    made.client.file_download = no_file              # its own DLL would do
    server = await asyncio.start_server(trickle, "127.0.0.1", 0)
    try:
        async with Tool(tmp_path, made.client) as tool:
            tool.ctx.cfg.symbols.allow_download = True
            tool.ctx.cfg.symbols.servers = [
                "http://127.0.0.1:%d" % server.sockets[0].getsockname()[1]]
            error = (await tool.call("stack", pid=made.pid, timeout_s=4))["error"]
            assert error["kind"] == "dac_missing", error
            assert "it had sent 390 KB of 1367 when the time" in error["error"]
            assert "raise timeout_s (55 at most)" in error["hint"]
            assert "can reach it" not in error["hint"] and "larger" not in error["error"]
    finally:
        server.close()


async def test_a_program_without_net(store):
    proc = subprocess.Popen([getattr(sys, "_base_executable", sys.executable), "-c", "input()"],
                            stdin=subprocess.PIPE, creationflags=0x08000000)
    try:
        in_job(proc)
        await asyncio.sleep(0.5)
        client = LocalClient(proc.pid)
        async with Tool(store, client) as tool:
            for action in ("runtimes", "stack"):
                body = await tool.call(action, pid=proc.pid)
                assert body["error"]["kind"] == "no_clr", body
        client.close()
    finally:
        proc.kill()
        proc.wait()


@pytest.mark.parametrize("variant", ["net48-x64", "net10-x64", "net10-x86"])
async def test_a_busy_program(start_target, store, variant):
    """One thread allocates without pause. The parked ones never get a wrong
    method, and no answer claims to be exact."""
    made = start_target(variant, "--churn")
    async with Tool(store, made.client) as tool:
        for _ in range(8):
            for thread in made.manifest["threads"]:
                body = await tool.call("stack", pid=made.pid, tid=thread["os_tid"])
                assert body["ok"], body
                if body["coverage"]["status"] == "complete":
                    names = [row["method"].partition("(")[0] for row in body["data"]["items"]]
                    assert thread["method"] in names, body
            body = await tool.call("heap_stat", pid=made.pid,
                                   filter={"type": "Pry.Fixture.Widget"})
            assert body["ok"] and body["data"]["consistency"] == "live", body
            for row in body["data"]["items"]:
                if row["type"] == "Pry.Fixture.Widget" and \
                        body["coverage"]["status"] == "complete":
                    assert row["count"] == 1234
            assert (body["coverage"]["status"] == "complete") == ("next" not in body) \
                or made.manifest["arch"] == "x86"


async def test_an_address_in_replaced_code(start_target, store):
    """.NET 10 compiles a busy method again. The numbers of its new code do not belong to an
    address in the old one: that has those of the old code, which is still there."""
    made = start_target("net10-x64")
    old = made.command(made.manifest["on_demand"]["compile"])
    new = made.command(made.manifest["on_demand"]["heat"])
    async with Tool(store, made.client) as tool:
        body = await tool.call("method_at", pid=made.pid,
                               addresses=[old["code_address"], new["code_address"]])
        before, after = body["data"]["items"]
        assert old["code_address"] != new["code_address"]
        for row in (before, after):
            assert f"{row['type']}.{row['method']}" == made.manifest["on_demand"]["method"]
        assert before["il_offset"] is None
        for row, made_at in ((before, old), (after, new)):
            assert int(row["native_start"], 16) + row["offset"] == int(made_at["code_address"], 16)
            assert 0 < row["offset"] < row["native_size"]
        assert before["native_start"] != after["native_start"]
