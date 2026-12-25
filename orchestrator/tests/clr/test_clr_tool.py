"""``clr_manage`` as an agent sees it, with the made-up helper of ``_fake_host.py``.

What matters most here: an answer never presents something it could not read as
something that is not there."""
from __future__ import annotations

import json
import os
import re
import struct
from pathlib import Path

import _callsites
import _catalog
import pytest

from clr import _fake_host
from clr._fake_host import CORE, gone, is_running
from clr.test_sessions import FRAMEWORK, LOST, Client
from pry.clr import ClrSession
from pry.config import ClrConfig, load_config
from pry.mcp._error_class import classify
from pry.mcp.error_maps import is_known_kind
from pry.mcp.tools import build_server
from pry.mcp.tools.clr import CLR_ACTIONS, _common
from pry.mcp.tools.clr._help import CLR_ACTION_HELP

pytestmark = pytest.mark.skipif(os.name != "nt", reason="the helper runs on Windows only")

METHOD = {"address": "0x7ff810001000", "status": "method", "method": "Park",
          "signature": "App.Main.Park()", "type": "App.Main", "module": "app.dll",
          "token": "0x06000001", "il_offset": 0, "native_start": "0x7ff810000ff0",
          "native_size": 64, "offset": 16, "compilation": "jit"}
RESULTS = {
    "modules": {"rows": [
        {"name": "app.dll", "assembly": "app", "base": "0x7ff820000000", "size": 4096,
         "layout": "mapped", "dynamic": False, "in_memory": False},
        {"name": "hidden.dll", "assembly": "hidden", "base": "0x20000000000", "size": 512,
         "layout": "flat", "dynamic": False, "in_memory": True}]},
    "method_at": {"rows": [METHOD, {"address": "0x1000", "status": "not_managed"}]},
    "threads": {"rows": [
        {"tid": 101, "managed_id": 1, "alive": True, "exception": None},
        {"tid": 102, "managed_id": 2, "alive": True,
         "exception": {"type": "App.Oops", "message": "no"}}]},
    "stack": {"rows": [{"tid": 101, "managed_id": 1, "frame": n, "kind": "managed",
                        "method": f"App.Main.F{n}()"} for n in range(3)]},
    "heap_stat": {"rows": [
        {"type": "App.Widget", "module": "app.dll", "method_table": "0x7ff810002000",
         "count": 1234, "bytes": 49360},
        {"type": "System.String", "module": "corelib.dll", "method_table": "0x7ff810003000",
         "count": 20, "bytes": 800}], "objects": 1254, "bytes": 50160, "segments": 3},
}
ARGS = {"runtimes": {}, "modules": {}, "threads": {}, "stack": {}, "heap_stat": {},
        "method_at": {"addresses": [METHOD["address"], "0x1000"]}}
LOOKS = sorted(ARGS)


class AgentClient(Client):
    async def mem_modules(self, pid: int, kernel: bool = False) -> list[dict]:
        assert not kernel
        return await super().mem_modules(pid)


class Rig:
    def __init__(self, folder: Path, tmp_path: Path, monkeypatch) -> None:
        self.folder, self.monkeypatch = folder, monkeypatch
        self.ctx = _catalog._minimal_context()
        self.artifacts = tmp_path / "artifacts"
        self.artifacts.mkdir()
        self.ctx.cfg.artifacts.dir = str(self.artifacts)
        self.ctx.cfg.clr.helper_dir = str(folder)
        self.client = AgentClient({7: 70, 8: 80})
        for view in ("lab.kernel", "lab.user"):
            self.ctx.session.clients[view] = self.client
        self.server = build_server(self.ctx)

    async def call(self, action: str, **args) -> dict:
        res = await self.server.call_tool("clr_manage", {"action": action, **args})
        return res.structured_content

    async def ok(self, action: str, **args) -> dict:
        """The answer about pid 7, unless the arguments name something else."""
        if not {"pid", "path", "sha256"} & set(args):
            args["pid"] = 7
        body = await self.call(action, **{**ARGS.get(action, {}), **args})
        assert body["ok"], body
        return body

    async def refused(self, kind: str, action: str, **args) -> dict:
        body = await self.call(action, **args)
        assert not body["ok"], body
        assert body["error"]["kind"] == kind, body["error"]
        assert is_known_kind(kind)
        return body["error"]

    def configure(self, **options) -> None:
        _fake_host.configure(self.folder, **{"results": RESULTS, **options})

    def spoil(self, before=None, **changes) -> None:
        """Have every RESULT but that of ``open`` say something else."""
        original = ClrSession.call

        async def call(session, op, args, **kw):
            result = await original(session, op, args, **kw)
            if before:
                before()
            result.update(changes)
            return result

        self.monkeypatch.setattr(ClrSession, "call", call)

    def asked(self, op: str) -> dict:
        return _fake_host.calls(self.folder, op)[-1]["args"]

    def running(self) -> list[int]:
        return [pid for pid in _fake_host.pids(self.folder) if is_running(pid)]

    def dump(self, name: str = "app.dmp", machine: int = 9) -> Path:
        """A file with just enough of a minidump to say what processor it is from."""
        path = self.artifacts / name
        head = struct.pack("<4sIII", b"MDMP", 0xA793, 1, 32).ljust(32, b"\0")
        path.write_bytes((head + struct.pack("<III", 7, 56, 0x100)).ljust(0x100, b"\0")
                         + struct.pack("<H", machine).ljust(56, b"\0"))
        return path


@pytest.fixture
async def rig(monkeypatch, tmp_path):
    folder = _fake_host.install(monkeypatch, tmp_path, results=RESULTS)
    rig = Rig(folder, tmp_path, monkeypatch)
    yield rig
    await rig.ctx.close_clr()
    assert not rig.running()


def items(body: dict) -> list[dict]:
    return body["data"]["items"]


# ------------------------------------------------------------ what it says ----

@pytest.mark.parametrize("action", LOOKS)
async def test_rows(rig, action):
    body = await rig.ok(action)
    wanted = [CORE] if action == "runtimes" else RESULTS[action]["rows"]
    assert [{k: v for k, v in row.items() if k != "stable"} for row in items(body)] == wanted
    assert body["coverage"] == {"scope": "heap-info" if action == "heap_stat" else "enumeration",
                                "status": "complete", "limits": []}
    assert body["data"]["consistency"] == "live"
    assert body["provenance"]["untrusted_content"] is True
    assert "warnings" not in body and "next" not in body and "dump" not in body["data"]
    if action in ("threads", "stack"):
        assert all(row["stable"] is True for row in items(body))
    if action != "runtimes":
        assert body["data"]["runtime"] == {"index": 0, "flavor": "core",
                                           "version": "10.0.12", "arch": "x64"}
        assert rig.asked(action)["runtime"] == 0


async def test_totals_are_in_the_summary(rig):
    summary = (await rig.ok("heap_stat", limit=1))["summary"]
    assert {k: summary[k] for k in ("objects", "bytes", "segments", "item_total", "truncated",
                                    "next_cursor")} == {
        "objects": 1254, "bytes": 50160, "segments": 3, "item_total": 2, "truncated": True,
        "next_cursor": "offset:1"}


async def test_rows_can_be_shaped(rig):
    body = await rig.ok("heap_stat", filter="Widget", fields=["type", "count"])
    assert items(body) == [{"type": "App.Widget", "count": 1234}]
    body = await rig.ok("modules", filter={"in_memory": True})
    assert [row["name"] for row in items(body)] == ["hidden.dll"]
    body = await rig.ok("heap_stat", cursor="offset:1")
    assert [row["type"] for row in items(body)] == ["System.String"]
    body = await rig.ok("stack", summary=True)
    assert items(body) == [] and body["summary"]["item_total"] == 3


@pytest.mark.parametrize("by", ["path", "sha256"])
@pytest.mark.parametrize("action", LOOKS)
async def test_dump(rig, action, by):
    path = rig.dump()
    if by == "path":
        body = await rig.ok(action, path="app.dmp")
    else:
        import hashlib
        body = await rig.ok(action, sha256=hashlib.sha256(path.read_bytes()).hexdigest())
    assert (body["data"]["consistency"], body["data"]["dump"]) == ("dump", "app.dmp")
    assert body["coverage"]["status"] == "complete" and "warnings" not in body
    assert Path(rig.asked("open")["path"]) == path.resolve()
    assert not _fake_host.calls(rig.folder, "refresh")
    if action in ("threads", "stack"):
        assert all(row["stable"] is True for row in items(body))


async def test_a_dump_needs_no_connected_view(rig):
    rig.dump()
    rig.ctx.session.clients.clear()
    assert (await rig.ok("stack", path="artifacts/app.dmp"))["coverage"]["status"] == "complete"
    await rig.refused("not_connected", "stack", pid=7)


# ----------------------------------------------- what it could not see --------

STOPS = {"read_budget": "read_budget", "timeout": "timeout", "channel": "connection_lost"}


@pytest.mark.parametrize("stop, holes", [*((stop, 0) for stop in STOPS), ("", 2), ("timeout", 1)])
@pytest.mark.parametrize("action", LOOKS)
async def test_an_incomplete_look_is_never_complete(rig, action, stop, holes):
    if action == "runtimes":
        rig.configure(open={"stop": stop, "holes": holes})
    else:
        rig.spoil(stop=stop, holes=holes)
    body = await rig.ok(action)
    assert body["coverage"]["status"] == "partial"
    assert set(body["coverage"]["limits"]) == {
        *([STOPS[stop]] if stop else []), *(["unreadable_memory"] if holes else [])}
    warning, = body["warnings"]
    assert warning.startswith("not complete (")
    assert items(body), "what was read is still an answer"
    assert all(row.get("status") != "not_managed" for row in items(body))


@pytest.mark.parametrize("stop, holes", [*((stop, 0) for stop in STOPS), ("", 2)])
@pytest.mark.parametrize("action", [a for a in LOOKS if a != "runtimes"])
async def test_nothing_seen_is_unknown_not_empty(rig, action, stop, holes):
    rig.configure(results={op: {"rows": [], "objects": 0, "bytes": 0, "segments": 0}
                           for op in RESULTS})
    rig.spoil(stop=stop, holes=holes)
    body = await rig.ok(action)
    assert body["coverage"]["status"] == "unknown" and body["coverage"]["limits"]
    assert body["warnings"]
    assert [row["status"] for row in items(body)] == (
        ["unknown", "unknown"] if action == "method_at" else [])


@pytest.mark.parametrize("stop, kind", [
    ("read_budget", "bad_arg"), ("timeout", "deadline_exceeded"),
    ("channel", "channel_unavailable")])
@pytest.mark.parametrize("action", LOOKS)
async def test_no_runtime_seen_yet_is_not_no_runtime(rig, action, stop, kind):
    rig.configure(runtimes=[], open={"stop": stop})
    error = await rig.refused(kind, action, pid=7, **ARGS[action])
    assert error["hint"]


async def test_no_runtime_after_refused_reads(rig):
    rig.client.refuse_reads = True
    rig.configure(runtimes=[], open_reads=[[0x7FF800000000, 0x1000]])
    assert "kernel view" in (await rig.refused("read_failed", "runtimes", pid=7))["hint"]


async def test_a_found_method_stays_found(rig):
    """Only the claim that needs a complete look is taken back."""
    rig.spoil(holes=1)
    rows = items(await rig.ok("method_at"))
    assert rows[0] == METHOD
    assert rows[1] == {"address": "0x1000", "status": "unknown"}


async def test_no_method_when_a_runtime_may_be_missing(rig):
    rig.configure(open={"holes": 1})
    body = await rig.ok("method_at")
    assert [row["status"] for row in items(body)] == ["method", "unknown"]
    assert body["coverage"] == {"scope": "enumeration", "status": "partial",
                                "limits": ["runtimes_incomplete"]}
    body = await rig.ok("method_at", addresses=[METHOD["address"]])
    assert body["coverage"]["status"] == "complete"


@pytest.mark.parametrize("stop, holes", [("", 1), ("timeout", 0), ("read_budget", 3)])
async def test_the_helper_judges_each_address(rig, stop, holes):
    """It says itself where it could not look, so the other answers stand."""
    rows = [METHOD, {"address": "0x1000", "status": "not_managed"},
            {"address": "0x2000", "status": "unknown"}]
    rig.configure(results={"method_at": {"rows": rows}})
    rig.spoil(stop=stop, holes=holes)
    body = await rig.ok("method_at", addresses=[row["address"] for row in rows])
    assert items(body) == rows
    assert body["coverage"]["status"] == "partial"
    assert "one by one" not in body["warnings"][0]
    # an address that it left out altogether is no mark of that kind
    rig.configure(results={"method_at": {"rows": rows[:2]}})
    await rig.call("close", pid=7)
    body = await rig.ok("method_at", addresses=[row["address"] for row in rows])
    assert [row["status"] for row in items(body)] == ["method", "unknown", "unknown"]


async def test_nor_does_that_help_when_a_runtime_may_be_missing(rig):
    rows = [{"address": "0x1000", "status": "not_managed"},
            {"address": "0x2000", "status": "unknown"}]
    rig.configure(open={"holes": 1}, results={"method_at": {"rows": rows}})
    rig.spoil(holes=1)
    body = await rig.ok("method_at", addresses=["0x1000", "0x2000"])
    assert [row["status"] for row in items(body)] == ["unknown", "unknown"]
    assert set(body["coverage"]["limits"]) == {"unreadable_memory", "runtimes_incomplete"}
    assert body["coverage"]["status"] == "unknown"


async def test_an_address_without_an_answer_is_unknown(rig):
    body = await rig.ok("method_at", addresses=["0x5000", METHOD["address"], "0x1000"])
    assert [(row["address"], row["status"]) for row in items(body)] == [
        ("0x5000", "unknown"), (METHOD["address"], "method"), ("0x1000", "not_managed")]
    assert body["coverage"]["status"] == "partial"


@pytest.mark.parametrize("action", [a for a in LOOKS if a != "runtimes"])
async def test_the_process_ends_during_the_call(rig, action):
    rig.spoil(lambda: rig.client.processes.pop(7, None), holes=5)
    body = await rig.ok(action)
    assert body["coverage"]["status"] == "partial"
    assert set(body["coverage"]["limits"]) == {"unreadable_memory", "process_gone"}
    assert "pid 7 ended" in body["warnings"][0] and "next" not in body


@pytest.mark.parametrize("action", [a for a in LOOKS if a != "runtimes"])
async def test_the_process_ends_before_anything_was_read(rig, action):
    rig.configure(results={op: {"rows": [], "objects": 0} for op in RESULTS})
    rig.spoil(lambda: rig.client.processes.pop(7, None), holes=5)
    error = await rig.refused("process_gone", action, pid=7, **ARGS[action])
    assert error["class"] == "not_found"


async def test_another_process_got_the_pid(rig):
    rig.spoil(lambda: rig.client.processes.update({7: 71}), holes=1)
    assert "process_gone" in (await rig.ok("threads"))["coverage"]["limits"]


async def test_an_ended_process_is_not_one_without_a_runtime(rig):
    """Its module list is empty then, like that of a program without .NET."""
    listed = rig.client.mem_modules

    async def modules(pid):
        rig.client.processes.pop(7, None)
        return []

    rig.client.mem_modules = modules
    rig.configure(runtimes=[])
    await rig.refused("process_gone", "runtimes", pid=7)
    rig.client.processes[7], rig.client.mem_modules = 70, listed
    await rig.refused("no_clr", "runtimes", pid=7)


async def test_who_knows_whether_it_ended(rig):
    """No process list, no claim that the process is gone."""
    async def lost():
        raise LOST

    rig.spoil(lambda: setattr(rig.client, "mem_processes", lost), holes=1)
    assert (await rig.ok("threads"))["coverage"]["limits"] == ["unreadable_memory"]


async def test_a_moving_thread_is_told(rig):
    rig.client.moving = {102}
    body = await rig.ok("threads")
    assert [row["stable"] for row in items(body)] == [True, False]
    assert body["warnings"][0].startswith("1 thread(s) ran on")
    assert body["coverage"]["status"] == "complete"


def _nulls(row: dict) -> dict:
    """The row when nothing of it could be read but what it is about."""
    keep = {"address", "status", "tid", "managed_id", "frame", "type", "count", "bytes"}
    return {k: v if k in keep else None for k, v in row.items()}


@pytest.mark.parametrize("action", [a for a in LOOKS if a != "runtimes"])
async def test_null_stays_null(rig, action):
    """A value that could not be read never becomes one that looks read."""
    rows = [_nulls(row) for row in RESULTS[action]["rows"]]
    rig.configure(results={**RESULTS, action: {**RESULTS[action], "rows": rows}})
    rig.spoil(holes=1)
    body = await rig.ok(action)
    if action == "method_at":
        rows = [rows[0], {**rows[1], "status": "unknown"}]
    assert [{k: v for k, v in row.items() if k != "stable"} for row in items(body)] == rows
    assert body["coverage"] == {"scope": "heap-info" if action == "heap_stat" else "enumeration",
                                "status": "partial", "limits": ["unreadable_memory"]}
    assert "null may stand for one of them" in body["warnings"][0]


async def test_a_filter_does_not_hide_what_cannot_be_told(rig):
    app, hidden = RESULTS["modules"]["rows"]
    rig.configure(results={"modules": {"rows": [{**app, "in_memory": None}, hidden]}})
    for wanted, names in ((True, ["hidden.dll"]), (False, [])):
        body = await rig.ok("modules", filter={"in_memory": wanted})
        assert [row["name"] for row in items(body)] == names
        assert body["warnings"][0].startswith("1 module(s) with in_memory=null were left out")
    for other in ({"name": "hidden"}, {"in_memory": None}, "hidden", ""):
        assert "warnings" not in await rig.ok("modules", filter=other), other


async def test_a_thread_of_which_little_is_known(rig):
    """alive=null is not alive=false, and a stack without a thread id is a stack."""
    rig.client.moving = {101}
    rig.configure(results={"threads": {"rows": [{"tid": 101, "alive": None}]},
                           "stack": {"rows": [{"tid": None, "frame": n} for n in range(3)]}})
    assert "1 thread(s) ran on" in (await rig.ok("threads"))["warnings"][0]
    body = await rig.ok("stack", max_frames=2)
    assert len(items(body)) == 2 and "max_frames" in body["coverage"]["limits"]


async def test_heap_rows_without_a_total(rig):
    rows = RESULTS["heap_stat"]["rows"]
    rig.configure(results={"heap_stat": {"rows": rows, "objects": None, "bytes": None,
                                         "segments": None}})
    rig.spoil(lambda: rig.client.processes.pop(7, None), holes=1)
    body = await rig.ok("heap_stat")
    assert items(body) == rows and body["coverage"]["status"] == "partial"
    assert body["summary"]["objects"] is None


# -------------------------------------------------------------- the verbs ------

async def test_status_of_a_runtime_is_explained(rig):
    bad = [{**CORE, "status": "dac_missing"}, {**FRAMEWORK, "index": 1, "status": "dac_untrusted"},
           {**CORE, "index": 2, "flavor": "nativeaot", "module": "tool.exe", "version": "",
            "status": "unsupported", "dac": {"name": "", "origin": "", "sha256": ""}}]
    rig.configure(runtimes=bad)
    body = await rig.ok("runtimes")
    assert len(items(body)) == 3
    missing, untrusted, unsupported = body["warnings"]
    assert "mscordaccore.dll" in missing and "symbols.allow_download is on" in missing
    assert "clr.dll 4.8.9363.0" in untrusted and "signature" in untrusted
    assert "tool.exe of unknown version" in unsupported and "NativeAOT" in unsupported
    rig.ctx.cfg.symbols.allow_download = False
    assert "allow_download is off" in (await rig.ok("runtimes"))["warnings"][0]


async def test_the_reason_of_a_runtime_that_is_not_ready(rig):
    """The helper's own words, in the row, the warning and the refusal."""
    why = "it is 32-bit code in a dump that a 64-bit program wrote"
    rig.configure(runtimes=[{**CORE, "status": "unsupported", "arch": "x86", "reason": why},
                            {**FRAMEWORK, "index": 1, "status": "dac_missing",
                             "reason": "HTTP 500"},
                            {**FRAMEWORK, "index": 2, "status": "dac_untrusted",
                             "reason": "no EKU"},
                            {**CORE, "index": 3, "reason": ""},
                            {**CORE, "index": 4, "status": "new"}],
                  errors={"stack": ["clr_unsupported", "it cannot be inspected", ""]})
    body = await rig.ok("runtimes")
    assert [row.get("reason") for row in items(body)] == [why, "HTTP 500", "no EKU", "", None]
    first, second, third, fifth = body["warnings"]
    assert first.endswith(f"cannot be inspected: {why}") and "NativeAOT" not in first
    assert "was not found (HTTP 500)" in second and "(no EKU)" in third
    assert "its status is new" in fifth
    error = await rig.refused("clr_unsupported", "stack", pid=7, runtime=0)
    assert error["error"] == f"stack: it cannot be inspected: {why}"
    # said once is enough, and an error about something else is left alone
    for kind, said in (("clr_unsupported", f"it cannot be inspected: {why}"),
                       ("clr_helper_failed", "it broke")):
        rig.configure(runtimes=[{**CORE, "status": "unsupported", "reason": why}],
                      errors={"stack": [kind, said, ""]})
        await rig.call("close", pid=7)
        assert (await rig.refused(kind, "stack", pid=7))["error"] == f"stack: {said}"


async def test_two_runtimes(rig):
    rig.configure(runtimes=[CORE, {**FRAMEWORK, "index": 1}])
    error = await rig.refused("bad_arg", "threads", pid=7)
    assert "2 .NET runtimes" in error["error"]
    assert "0: core 10.0.12 (coreclr.dll, ready); 1: framework 4.8.9363.0" in error["hint"]
    body = await rig.ok("threads", runtime=1)
    assert body["data"]["runtime"]["flavor"] == "framework"
    assert rig.asked("threads")["runtime"] == 1
    assert "no runtime 2" in (await rig.refused("bad_arg", "threads", pid=7, runtime=2))["error"]
    rig.configure(runtimes=[{**CORE, "version": None}, {**FRAMEWORK, "index": 1}])
    await rig.call("close", pid=7)
    hint = (await rig.refused("bad_arg", "threads", pid=7))["hint"]
    assert "0: core of unknown version (coreclr.dll, ready)" in hint and "None" not in hint
    rig.configure(runtimes=[CORE, {**FRAMEWORK, "index": 1}])
    await rig.call("close", pid=7)
    body = await rig.ok("method_at", runtime=0)
    assert "not in runtime 0" in body["warnings"][0]


async def test_addresses(rig):
    rig.configure(results={"method_at": {"rows": []}})
    forms = [0x7FF810001000, "0x7ff810001000", "140703397220352", "coreclr.dll+0x10"]
    body = await rig.ok("method_at", addresses=forms)
    assert [row["address"] for row in items(body)] == [
        "0x7ff810001000", "0x7ff810001000", hex(140703397220352), "0x7ff800000010"]
    await rig.ok("method_at", address="0x1000", addresses=[])
    assert rig.asked("method_at")["addresses"] == ["0x1000"]
    for bad in ("nonsense", "missing.dll+4", -1, 1 << 64, 1.5):
        await rig.refused("bad_arg", "method_at", pid=7, addresses=[bad])
    await rig.refused("bad_arg", "method_at", pid=7)
    await rig.refused("too_many_vas", "method_at", pid=7, addresses=[1] * 1025)
    rig.dump()
    error = await rig.refused("bad_arg", "method_at", path="app.dmp", address="app.dll+4")
    assert "plain addresses" in error["hint"]


async def test_all_addresses_are_answered(rig):
    """The default page of 64 rows would hide the rest."""
    rig.configure(results={"method_at": {"rows": []}})
    assert len(items(await rig.ok("method_at", addresses=list(range(1, 201))))) == 200


async def test_a_cut_stack_says_so(rig):
    body = await rig.ok("stack", tid=101, max_frames=2)
    assert rig.asked("stack")["tids"] == [101] and rig.asked("stack")["max_frames"] == 3
    assert [row["frame"] for row in items(body)] == [0, 1]
    assert body["coverage"]["status"] == "partial"
    assert body["coverage"]["limits"] == ["max_frames"]
    assert "threads 101 go on" in body["warnings"][0]
    body = await rig.ok("stack", max_frames=3)
    assert rig.asked("stack")["tids"] == [] and body["coverage"]["status"] == "complete"
    for bad in (0, -1, 1001):
        await rig.refused("bad_arg", "stack", pid=7, max_frames=bad)
    for bad in (-1, (1 << 32) + 101):       # the second one is 101 in 32 bits
        await rig.refused("bad_arg", "stack", pid=7, tid=bad)


async def test_a_thread_without_net_frames(rig):
    rig.configure(results={"stack": {"rows": []}})
    body = await rig.ok("stack", tid=555)
    assert "thread 555 has no .NET frames" in body["warnings"][0]
    assert body["coverage"]["status"] == "complete"


async def test_heap_stat_asks_for_every_type(rig):
    """Else filter= would miss the small ones."""
    await rig.ok("heap_stat", options={"min_count": 10}, limit=5, filter="x")
    assert rig.asked("heap_stat") == {"runtime": 0, "top": 0, "min_count": 10}


@pytest.mark.parametrize("omitted, cap, says", [
    (3, 20_000, "3 type(s)"), (0, 2, ""),             # what the helper says goes
    (None, 2, "some type(s)"), (None, 20_000, "")])   # it says nothing: a full list may be cut
async def test_heap_stat_omitted_types(rig, monkeypatch, omitted, cap, says):
    monkeypatch.setattr("pry.mcp.tools.clr._heap.MAX_TYPES", cap)
    told = {} if omitted is None else {"omitted_types": omitted}
    rig.configure(results={"heap_stat": {**RESULTS["heap_stat"], **told}})
    body = await rig.ok("heap_stat")
    assert body["coverage"]["limits"] == (["row_cap"] if says else [])
    assert body["summary"]["objects"] == 1254 and "next" not in body
    if says:
        warning, = body["warnings"]
        assert says in warning and "the totals are right" in warning
        assert body["coverage"]["status"] == "partial"
        rig.spoil(holes=1)
        body = await rig.ok("heap_stat")
        assert "counts are too low" in body["warnings"][0] and "next" in body


@pytest.mark.parametrize("nothing", [0, None])
async def test_no_total_of_what_was_not_counted(rig, nothing):
    totals = dict.fromkeys(("objects", "bytes", "segments"), nothing)
    rig.configure(results={"heap_stat": {"rows": [], **totals}})
    rig.spoil(stop="timeout")
    body = await rig.ok("heap_stat")
    assert body["coverage"]["status"] == "unknown"
    assert {key: body["summary"][key] for key in totals} == dict.fromkeys(totals)


async def test_a_cut_count_leads_to_a_dump(rig):
    rig.spoil(stop="timeout")
    body = await rig.ok("heap_stat", name="user", options={"min_count": 5})
    steps = body["next"]
    assert list(steps) == ["dump", "download", "heap_stat"]
    surface = await _callsites.load_surface()
    for step in steps.values():
        assert step["args"]["action"] == step["action"]
        call = _callsites.Call(step["tool"], step["action"], list(step["args"]), "next", "")
        assert not _callsites.check_call(surface, call)
    dump, download, again = (steps[key]["args"] for key in steps)
    assert (dump["pid"], dump["name"]) == (7, "lab.user")
    assert download["remote_path"] == dump["output_path"]
    assert re.fullmatch(r"C:\\Windows\\Temp\\pry\\clr_7_\d+\.dmp", dump["output_path"])
    assert download["name"] == "lab.kernel"            # umagent transfers no files
    assert again["path"] == download["local_path"] and again["options"] == {"min_count": 5}
    # and the last call finds what the second one wrote
    (rig.artifacts / "dumps").mkdir()
    rig.dump(again["path"])
    assert (await rig.call("heap_stat", **{k: v for k, v in again.items() if k != "action"}))["ok"]


@pytest.mark.parametrize("why", ["complete", "32-bit", "connection lost", "a dump"])
async def test_no_dump_where_it_would_not_help(rig, why):
    if why == "32-bit":
        rig.configure(runtimes=[{**FRAMEWORK, "arch": "x86"}])
    if why != "complete":
        rig.spoil(stop="channel" if why == "connection lost" else "timeout")
    args = {"path": rig.dump().name} if why == "a dump" else {}
    body = await rig.ok("heap_stat", **args)
    assert "next" not in body
    assert (body["coverage"]["status"] == "complete") == (why == "complete")


# -------------------------------------------------------- capabilities ---------

async def test_capabilities(rig):
    async def status():
        return {"driver_state": "DRIVER_NOT_LOADED", "agent_version": "1"}

    rig.client.status = status
    res = await rig.server.call_tool("target_manage", {"action": "capabilities",
                                                       "tool": "clr_manage"})
    body = res.structured_content
    assert body["ok"], body
    data = body["data"]
    assert "unclassified_count" not in data, data["unclassified"]
    views = data["views"]
    assert set(views) == {"lab.kernel", "lab.user"}
    for view in views.values():
        rows = {row["action"]: row for row in view["capabilities"]}
        assert set(rows) == set(CLR_ACTIONS)
        # on both views, and without the driver
        assert all(row["available"] is True for row in rows.values()), rows
        assert {verb for verb, row in rows.items() if row.get("view_independent")} == {
            "close", "actions"}
    rig.ctx.cfg.clr.enabled = False
    res = await rig.server.call_tool("target_manage", {"action": "capabilities",
                                                       "tool": "clr_manage", "name": "user"})
    rows = res.structured_content["data"]["views"]["lab.user"]["capabilities"]
    assert {row["action"]: row["reason"] for row in rows} == {
        **dict.fromkeys(LOOKS, "gate_disabled"), "close": None, "actions": None}


def test_registry_entries():
    from pry.mcp.tools._runtime import capabilities
    for tool, verb in [("bin_manage", "dotnet"), *(("clr_manage", a) for a in CLR_ACTIONS)]:
        entry = capabilities.canonical(tool, verb)
        assert entry is not None and entry.help, (tool, verb)
        assert not entry.mutating and not entry.needs_driver
        assert entry.gate == ("clr.enabled" if tool == "clr_manage" and verb in LOOKS else None)


# ------------------------------------------------------------ bad calls --------

@pytest.mark.parametrize("args", [{}, {"pid": 7, "path": "app.dmp"}, {"pid": -7},
                                  {"path": "a.dmp", "sha256": "00"}])
async def test_exactly_one_target(rig, args):
    for action in LOOKS:
        await rig.refused("bad_arg", action, **{**ARGS[action], **args})
    assert not _fake_host.pids(rig.folder)


async def test_only_dumps_in_the_artifacts_folder(rig, tmp_path):
    outside = tmp_path / "secret.dmp"
    outside.write_bytes(b"MDMP")
    for path in (str(outside), "../secret.dmp", "dumps/../../secret.dmp",
                 "\\\\?\\" + str(outside), "C:\\Windows\\win.ini"):
        error = await rig.refused("bad_arg", "runtimes", path=path)
        assert "outside the artifacts folder" in error["error"], path
    await rig.refused("file_not_found", "runtimes", path="none.dmp")
    await rig.refused("artifact_missing", "runtimes", sha256="ab" * 32)
    await rig.refused("artifact_missing", "runtimes", sha256="../..")
    (rig.artifacts / "text.dmp").write_bytes(b"hello")
    await rig.refused("bad_arg", "runtimes", path="text.dmp")
    assert not _fake_host.pids(rig.folder)


async def test_options(rig):
    error = await rig.refused("bad_arg", "heap_stat", pid=7, options={"min_cuont": 1})
    assert "min_cuont" in error["error"] and "max_read_mb, min_count" in error["hint"]
    error = await rig.refused("bad_arg", "stack", pid=7, options={"min_count": 1})
    assert error["hint"] == "stack takes: max_read_mb"
    for bad in (0, -1, 2049, "9", 1.5, True, None):
        await rig.refused("bad_arg", "stack", pid=7, options={"max_read_mb": bad})
    for bad in ("[1]", "{", [1]):
        await rig.refused("bad_arg", "stack", pid=7, options=bad)
    assert not _fake_host.pids(rig.folder)
    await rig.ok("heap_stat", options='{"min_count": 3}')
    assert rig.asked("heap_stat")["min_count"] == 3
    rig.dump()
    body = await rig.ok("stack", path="app.dmp", options={"max_read_mb": 9})
    assert "does nothing" in body["warnings"][0]


async def test_the_read_budget_reaches_the_reads(rig):
    rig.configure(open_reads=[[0x10000 + i * 0x100000, 0x100000] for i in range(3)])
    body = await rig.ok("runtimes", options={"max_read_mb": 2})
    assert body["coverage"] == {"scope": "enumeration", "status": "partial",
                                "limits": ["read_budget"]}
    assert "(2 MB)" in body["warnings"][0]
    assert (await rig.ok("runtimes"))["coverage"]["status"] == "complete"


async def test_time(rig, monkeypatch):
    seen = []
    original = _common.Look.open

    async def spy(look):
        seen.append(round(look.left))
        return await original(look)

    monkeypatch.setattr(_common.Look, "open", spy)
    for given in (45, 10, 0, 300):
        body = await rig.ok("runtimes", timeout_s=given)
    assert seen == [45, 10, 45, 55]
    assert "55 at most" in body["warnings"][0]


async def test_arguments_a_verb_does_not_read(rig):
    body = await rig.ok("threads", tid=101)
    assert "tid" in body["warnings"][0]
    body = await rig.ok("stack", tid=101, max_frames=9, runtime=0, limit=9, timeout_s=9)
    assert "warnings" not in body


async def test_machine_has_to_be_clear(rig):
    rig.ctx.session.clients["other.user"] = rig.client
    body = await rig.call("runtimes", pid=7)
    assert body["error"]["kind"] == "ambiguous_target"
    assert (await rig.ok("runtimes", name="lab.user"))["target"] == "lab.user"


# --------------------------------------------------------------- errors --------

@pytest.mark.parametrize("kind, cls", [
    ("clr_helper_missing", "unavailable"), ("clr_helper_failed", "failed"),
    ("no_clr", "not_found"), ("clr_unsupported", "unavailable"),
    ("dac_missing", "unavailable"), ("dac_untrusted", "denied")])
async def test_error_kinds(rig, kind, cls):
    if kind == "clr_helper_missing":
        (rig.folder / "win-x64" / "pry-clrhost.exe").unlink()
    elif kind == "clr_helper_failed":
        rig.configure(start="die")
    elif kind == "no_clr":
        rig.configure(runtimes=[])
    else:
        rig.configure(errors={"stack": [kind, "clr.dll 4.8.9032.0: it is refused", ""]})
    error = await rig.refused(kind, "stack", pid=7)
    assert (error["class"], error["retryable"]) == (cls, False)
    assert classify(kind) == (cls, False)
    assert error["error"].startswith("stack: ")
    if kind == "clr_helper_missing":
        assert "scripts/build_clrhost.ps1" in error["hint"]
    if kind == "clr_helper_failed":
        assert "cannot start" in error["error"]            # the end of its stderr
    if kind == "dac_missing":
        assert "symbols.allow_download" in error["hint"]
    assert kind == "no_clr" or error["hint"]


async def test_a_runtime_that_is_still_starting(rig):
    """Its row says ready, and only the hint tells it from a hopeless one."""
    hint = "the runtime may still be starting: call again"
    rig.configure(errors={"stack": ["clr_unsupported", "stack: not initialized", hint]})
    assert (await rig.refused("clr_unsupported", "stack", pid=7))["hint"] == hint
    assert "starting" in CLR_ACTION_HELP["runtimes"]["one_liner"]


async def test_a_text_that_was_cut_says_so(rig):
    rows = [{"type": "A" * 1024, "count": 1, "bytes": 24, "truncated": True}]
    rig.configure(results={"heap_stat": {**RESULTS["heap_stat"], "rows": rows}})
    body = await rig.ok("heap_stat")
    assert items(body) == rows and body["summary"]["truncated"] is False


async def test_errors_of_the_agent(rig):
    rig.client.error = RuntimeError("OpenProcess gle=5")
    error = await rig.refused("access_denied", "stack", pid=7, name="user")
    assert "kernel" in error["hint"] and error["class"] == "denied"
    await rig.refused("read_failed", "stack", pid=7, name="kernel")
    rig.client.error = RuntimeError("OpenProcess failed gle=87")
    await rig.refused("process_gone", "stack", pid=7, name="user")
    rig.client.error = LOST
    assert (await rig.call("stack", pid=7))["error"]["class"] == "unavailable"
    await rig.refused("process_gone", "stack", pid=12345)


async def test_switched_off(rig):
    rig.ctx.cfg.clr.enabled = False
    assert "clr.enabled" in (await rig.refused("feature_disabled", "runtimes", pid=7))["hint"]
    assert (await rig.call("actions"))["ok"] and (await rig.call("close"))["ok"]


# ------------------------------------------------------- no helper stays --------

async def test_close(rig):
    assert (await rig.call("close"))["data"] == {"view": "lab.kernel", "closed": 0}
    assert rig.ctx._clr is None, "nothing to close, so nothing is made for it"
    for name, pid in (("user", 7), ("user", 8), ("kernel", 7)):
        await rig.ok("runtimes", name=name, pid=pid)
    first, second, third = _fake_host.pids(rig.folder)
    assert (await rig.call("close", name="user", pid=7))["data"]["closed"] == 1
    await gone(first)
    assert rig.running() == [second, third]
    assert (await rig.call("close", name="user"))["data"]["closed"] == 1
    assert rig.running() == [third]
    assert "provenance" not in await rig.call("close")


@pytest.mark.parametrize("by", ["path", "sha256"])
async def test_close_a_dump(rig, by):
    """Windows does not delete a file that a program has open."""
    import hashlib
    file = rig.dump()
    which = {"path": "app.dmp"} if by == "path" else {
        "sha256": hashlib.sha256(file.read_bytes()).hexdigest()}
    await rig.ok("runtimes", **which)
    await rig.ok("runtimes")
    first, second = _fake_host.pids(rig.folder)
    rig.ctx.session.clients.clear()                 # a dump needs no view
    assert (await rig.call("close", **which))["data"] == {"dump": "app.dmp", "closed": 1}
    assert rig.running() == [second]
    assert (await rig.call("close", **which))["data"]["closed"] == 0
    file.unlink()


async def test_close_takes_one_target(rig, tmp_path):
    rig.dump()
    await rig.ok("runtimes")
    for args in ({"pid": 7, "path": "app.dmp"}, {"path": "app.dmp", "sha256": "ab"}):
        await rig.refused("bad_arg", "close", **args)
    await rig.refused("bad_arg", "close", path=str(tmp_path / "outside.dmp"))
    await rig.refused("artifact_missing", "close", sha256="ab" * 32)
    assert len(rig.running()) == 1


async def test_a_reboot_ends_the_helpers_of_the_view(rig):
    await rig.ok("runtimes", name="user")
    await rig.ok("runtimes", name="kernel")
    swept = await rig.ctx.sweep_view_state("lab.user")
    assert swept["clr_helpers"] == 1
    assert rig.running() == _fake_host.pids(rig.folder)[1:]
    assert "clr_helpers" not in await rig.ctx.sweep_view_state("lab.user")


async def test_a_disconnect_ends_the_helpers_of_the_view(rig):
    async def close():
        pass

    rig.client.close = close
    await rig.ok("runtimes", name="user")
    await rig.ok("runtimes", name="kernel")
    await rig.ctx.session.disconnect("lab.user")
    first, second = _fake_host.pids(rig.folder)
    await gone(first)
    assert is_running(second)


async def test_the_end_of_the_server_ends_all_helpers(rig, monkeypatch, tmp_path):
    from pry import server
    config = tmp_path / "pry.yaml"
    config.write_text(json.dumps({"artifacts": {"dir": str(tmp_path / "store")},
                                  "clr": {"helper_dir": str(rig.folder)},
                                  "dashboard": {"enabled": False}}), "utf-8")
    made = []
    real = server.Context
    monkeypatch.setattr(server, "Context", lambda **kw: made.append(real(**kw)) or made[-1])
    # build_app lists the tools in an event loop of its own
    import asyncio
    app, _, names = await asyncio.to_thread(server.build_app, str(config))
    assert "clr_manage" in names
    ctx, = made
    async with app.router.lifespan_context(app):
        await ctx.clr.live(rig.client, view="lab.user", pid=7, timeout_s=10)
        busy = await ctx.clr.live(rig.client, view="lab.user", pid=8, timeout_s=10)
        call = asyncio.create_task(busy.call("hang", {}, timeout_s=60))
        while not _fake_host.calls(rig.folder, "hang"):
            await asyncio.sleep(0.01)
        assert len(rig.running()) == 2
    await gone(*_fake_host.pids(rig.folder))
    with pytest.raises(Exception):
        await call


# -------------------------------------------------- config, help, schema --------

def test_config(tmp_path):
    path = tmp_path / "pry.yaml"
    path.write_text("clr:\n  enabled: false\n  max_helpers: 2\n  dac_path: x.dll\n  typo: 1\n")
    cfg = load_config(path, log_warnings=False)
    assert cfg.clr == ClrConfig(enabled=False, max_helpers=2, dac_path="x.dll")
    assert cfg.config_warnings == ["unknown config key 'clr.typo' ignored"]
    example = load_config(_catalog.REPO_ROOT / "configs" / "example.yaml", log_warnings=False)
    assert example.clr == ClrConfig()
    text = (_catalog.REPO_ROOT / "configs" / "example.yaml").read_text("utf-8")
    assert re.search(r"^clr:", text, re.M), "the example names the section"


async def test_help(rig):
    assert set(CLR_ACTION_HELP) == set(CLR_ACTIONS)
    body = await rig.call("actions", verb="heap_stat")
    assert set(body["data"]["actions"]["heap_stat"]["options"]) == {"max_read_mb", "min_count"}
    said = {verb: row["one_liner"] for verb, row in CLR_ACTION_HELP.items()}
    assert ".NET Framework" in said["threads"] and ".NET 10" in said["threads"]
    assert "dac_untrusted" in said["runtimes"] and "4.8.9032" in said["runtimes"]
    assert "stable=true" in said["stack"] and "dump" in said["heap_stat"]
    # the options of the help are those that are checked
    for action in LOOKS:
        assert CLR_ACTION_HELP[action]["options"] == _common.OPTIONS.get(action, _common.MAX_READ)


async def test_every_parameter_is_described(rig):
    tool, = [t for t in await rig.server.list_tools() if t.name == "clr_manage"]
    from pry.mcp.tools._runtime.param_docs import SHARED_SHAPING
    shaping = SHARED_SHAPING | {"action"}
    props = tool.parameters["properties"]
    assert not [p for p, schema in props.items()
                if p not in shaping and not schema.get("description")]
    assert {"verb", "cursor"} <= set(props)
    entry, = [t for t in (await _catalog.build_live_catalog())["tools"]
              if t["tool"] == "clr_manage"]
    assert entry["readonly"] is False
