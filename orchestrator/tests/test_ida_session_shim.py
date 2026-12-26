"""The idalib shim's session registry: names, sharing, probing and closing.

Closing used to kill IDA without saving and report success, an unknown name
was served by whichever session happened to be open, and a busy backend was
taken for a dead one and killed.

The shim runs in its own venv with an older ``mcp``, so its transport is
replaced here; ``sessions`` itself is the real module.
"""
from __future__ import annotations

import asyncio
import json
import sys
from contextlib import asynccontextmanager
from pathlib import Path
from types import SimpleNamespace

import pytest

_ORCH_DIR = Path(__file__).resolve().parents[1]
if str(_ORCH_DIR) not in sys.path:
    sys.path.insert(0, str(_ORCH_DIR))

from ghidra_shim import sessions as ghidra  # noqa: E402
from idalib_shim import sessions  # noqa: E402


class _Backend:
    """What the shim sees of one IDA process."""

    def __init__(self, *, reply=None, hang=False, broken=False):
        self.reply = reply or {"ok": True, "saved": True, "target": "x.i64"}
        self.hang, self.broken = hang, broken
        self.calls: list[tuple[str, dict]] = []

    async def list_tools(self):
        if self.broken:
            raise ConnectionError("stream closed")
        if self.hang:
            await asyncio.sleep(60)

    async def call_tool(self, name, args):
        self.calls.append((name, args))
        if self.hang:
            await asyncio.sleep(60)
        return SimpleNamespace(isError=False, content=[
            SimpleNamespace(text=json.dumps(self.reply))])


@pytest.fixture()
def shim(monkeypatch):
    """Empty registry, short waits, and a record of what got killed."""
    for table in ("SESSIONS", "BY_PATH", "ALIASES", "LOCKS"):
        monkeypatch.setattr(sessions, table, {})
    monkeypatch.setattr(sessions, "REG_LOCK", asyncio.Lock())
    monkeypatch.setattr(sessions, "PROBE_TIMEOUT_S", 0.05)
    monkeypatch.setattr(sessions, "CLOSE_BUSY_WAIT_S", 0.05)
    monkeypatch.setattr(sessions, "CLOSE_SAVE_TIMEOUT_S", 0.3)
    killed: list[dict] = []
    monkeypatch.setattr(sessions, "_kill", killed.append)

    def add(sid: str, *names: str, backend=None, rc=None) -> dict:
        st = {"session": backend or _Backend(), "path": f"C:/{sid}.sys",
              "proc": SimpleNamespace(returncode=rc, pid=1), "port": 1,
              "lock": asyncio.Lock()}
        sessions.SESSIONS[sid] = st
        sessions.BY_PATH[f"c:/{sid}.sys"] = sid
        sessions.ALIASES.update({n: sid for n in names})
        return st

    return SimpleNamespace(add=add, killed=killed)


async def test_unknown_name_is_an_error_even_with_one_session(shim):
    shim.add("s1", "mine")
    assert sessions._resolve("mine")[0] == "s1"
    assert sessions._resolve(None)[0] == "s1"  # no name: the only one
    with pytest.raises(RuntimeError, match="unknown session 'typo'.*mine"):
        sessions._resolve("typo")
    with pytest.raises(RuntimeError, match="unknown session 'typo'"):
        await sessions._close(database="typo")
    assert "s1" in sessions.SESSIONS and not shim.killed


async def test_close_saves_before_it_kills(shim):
    st = shim.add("s1", "mine")
    out = json.loads(await sessions._close(database="s1", name="mine"))
    assert out == {"success": True, "closed": "s1", "saved": True,
                   "target": "x.i64"}
    assert st["session"].calls == [("idb_shutdown", {"save": True})]
    assert shim.killed == [st]
    assert not (sessions.SESSIONS or sessions.ALIASES or sessions.BY_PATH)


@pytest.mark.parametrize("backend", [
    _Backend(reply={"ok": False, "saved": False, "error": "disk full"}),
    _Backend(hang=True),
], ids=["refused", "no-answer"])
async def test_failed_save_keeps_the_session(shim, backend):
    st = shim.add("s1", "mine", backend=backend)
    with pytest.raises(RuntimeError, match="stays open"):
        await sessions._close(database="s1", name="mine")
    assert sessions.SESSIONS == {"s1": st} and not shim.killed
    # Not stuck: discarding still works.
    out = json.loads(await sessions._close(name="mine", save=False))
    assert out["saved"] is False and shim.killed == [st]


async def test_close_waits_for_a_running_call(shim):
    st = shim.add("s1", "mine")
    async with st["lock"]:
        with pytest.raises(RuntimeError, match="still busy"):
            await sessions._close(name="mine")
    assert "s1" in sessions.SESSIONS and not shim.killed


async def test_shared_backend_stops_with_its_last_name(shim):
    st = shim.add("s1", "a", "b")
    out = json.loads(await sessions._close(database="s1", name="a"))
    assert out["status"] == "detached" and out["still_open_as"] == ["b"]
    assert sessions._resolve("b")[0] == "s1" and not shim.killed
    # 'a' has left, so it may no longer close what 'b' is using.
    with pytest.raises(RuntimeError, match="still open as b"):
        await sessions._close(database="s1", name="a")
    out = json.loads(await sessions._close(database="s1", name="b"))
    assert out["closed"] == "s1" and shim.killed == [st]


async def test_force_closes_a_shared_backend(shim):
    st = shim.add("s1", "a", "b")
    out = json.loads(await sessions._close(database="s1", name="a", force=True))
    assert out["closed"] == "s1" and out["saved"] is True
    assert shim.killed == [st] and not sessions.ALIASES


async def test_busy_backend_is_listed_not_reaped(shim):
    shim.add("slow", "slow", backend=_Backend(hang=True))
    locked = shim.add("locked", "locked")
    shim.add("gone", "gone", rc=1)
    async with locked["lock"]:
        out = json.loads(await asyncio.wait_for(sessions._list(), 5))
    assert {s["session_id"]: s["busy"] for s in out["sessions"]} == {
        "slow": True, "locked": True}
    assert out["sessions"][0]["names"] == ["slow"]
    assert out["reaped_dead"] == ["gone"]
    assert len(shim.killed) == 1


async def test_lost_connection_is_dead(shim):
    st = shim.add("s1", "a", backend=_Backend(broken=True))
    assert await sessions._probe(st) == "dead"


async def test_exit_saves_every_session(shim):
    good, bad = _Backend(), _Backend(hang=True)
    shim.add("bad", "bad", backend=bad)
    shim.add("good", "good", backend=good)
    await sessions._save_all(timeout_s=0.2)
    assert good.calls == bad.calls == [("idb_shutdown", {"save": True})]


async def test_ghidra_unknown_name_is_an_error(monkeypatch):
    monkeypatch.setattr(ghidra, "SESSIONS", {"s1": {"program": "p"}})
    monkeypatch.setattr(ghidra, "ALIASES", {"mine": "s1"})
    monkeypatch.setattr(ghidra, "BACKEND", {"session": object()})
    monkeypatch.setattr(ghidra, "REG_LOCK", asyncio.Lock())
    assert ghidra._resolve("mine")[0] == ghidra._resolve("")[0] == "s1"
    with pytest.raises(RuntimeError, match="unknown ghidra session 'typo'"):
        ghidra._resolve("typo")
    with pytest.raises(RuntimeError, match="unknown session 'typo'"):
        await ghidra._close(name="typo")
    assert "s1" in ghidra.SESSIONS


async def test_reused_name_routes_to_its_own_file(shim, tmp_path, monkeypatch):
    """Open one file under two names, free the first, give it to another
    file: the freed name must not lead back to the old backend."""
    listener = (
        "import socket, sys, time\n"
        "s = socket.create_server(('127.0.0.1', int(sys.argv[1])))\n"
        "time.sleep(60)\n")
    by_port: dict[int, str] = {}

    def command(path, port):
        by_port[port] = Path(path).name
        return [sys.executable, "-c", listener, str(port)]

    class _Client(_Backend):
        def __init__(self, url, _write):
            super().__init__()
            self.file = by_port[int(url.split(":")[2].split("/")[0])]

        async def __aenter__(self):
            return self

        async def __aexit__(self, *_exc):
            return None

        async def initialize(self):
            return None

    @asynccontextmanager
    async def transport(url, **timeouts):
        # One long IDA call silences the backend for minutes.
        assert min(timeouts["timeout"], timeouts["sse_read_timeout"]) > 3600
        yield url, None

    async def no_schemas(_sess):
        return None

    monkeypatch.setitem(sys.modules, "idalib_shim.listing",
                        SimpleNamespace(_maybe_populate_schemas=no_schemas))
    monkeypatch.setattr(sessions, "_backend_cmd", command)
    monkeypatch.setattr(sessions, "sse_client", transport)
    monkeypatch.setattr(sessions, "ClientSession", _Client)
    monkeypatch.setattr(sessions, "POLL_INTERVAL_S", 0.05)
    monkeypatch.setattr(sessions, "_kill", lambda st: (
        st["proc"].kill() if st["proc"].returncode is None else None))
    monkeypatch.setenv("PRY_SCRATCHPAD_DIR", str(tmp_path / "logs"))

    async def open_as(file: str, name: str) -> str:
        path = tmp_path / file
        path.write_bytes(b"x")
        out = await sessions._open(str(path), preferred_session_id=name)
        return json.loads(out)["session"]["session_id"]

    try:
        sid = await open_as("one.sys", "a")
        assert await open_as("one.sys", "b") == sid
        await sessions._close(database=sid, name="a")
        other = await open_as("two.sys", "a")
        assert [sessions._resolve(k)[1].file for k in ("a", other, "b", sid)] \
            == ["two.sys", "two.sys", "one.sys", "one.sys"]
        logs = {st["log_path"] for st in sessions.SESSIONS.values()}
        assert len(logs) == 2  # the name was reused, the log file must not be
    finally:
        for left in list(sessions.SESSIONS):
            await sessions._close(database=left, force=True)


async def test_exit_leaves_a_busy_ida_running(shim, monkeypatch):
    """Killing it could cut a save in half; it saves and exits by itself."""
    monkeypatch.setattr(sessions, "CLOSE_SAVE_TIMEOUT_S", 5)
    saving = shim.add("s1", "saving", backend=_Backend(hang=True))
    locked = shim.add("s2", "locked")
    await locked["lock"].acquire()
    quick = shim.add("s3", "quick")
    await sessions._save_all(timeout_s=0.1)
    assert saving["left_running"] and locked["left_running"]
    sessions._cleanup()
    assert shim.killed == [quick]


async def test_open_waits_for_a_close_of_the_same_file(shim, tmp_path, monkeypatch):
    """It used to be handed the session that was about to disappear."""
    target = tmp_path / "x.sys"
    target.write_bytes(b"MZ")
    release = asyncio.Event()

    class Slow(_Backend):
        async def call_tool(self, name, args):
            await release.wait()
            return await super().call_tool(name, args)

    shim.add("s1", "a", backend=Slow())["path"] = str(target)
    sessions.BY_PATH.clear()
    sessions.BY_PATH[str(target).lower()] = "s1"
    monkeypatch.setattr(sessions, "CLOSE_SAVE_TIMEOUT_S", 5)
    monkeypatch.setattr(sessions, "_prevalidate_pe", lambda _p: None)

    async def spawn(resolved, key, auto, name):
        return json.dumps({"fresh": key not in sessions.BY_PATH})

    monkeypatch.setattr(sessions, "_open_locked", spawn)
    closing = asyncio.create_task(sessions._close("a"))
    await asyncio.sleep(0.02)
    opening = asyncio.create_task(sessions._open(str(target), preferred_session_id="b"))
    await asyncio.sleep(0.02)
    assert not opening.done()
    with pytest.raises(RuntimeError, match="already being closed"):
        await sessions._close("a")
    release.set()
    assert json.loads(await closing)["saved"] is True
    assert json.loads(await opening)["fresh"] is True


async def test_list_leaves_out_what_closed_meanwhile(shim):
    class Slow(_Backend):
        async def list_tools(self):
            sessions.SESSIONS.pop("s1", None)

    shim.add("s1", "gone")
    shim.add("s2", "here", backend=Slow())
    listed = json.loads(await sessions._list())["sessions"]
    assert [s["names"] for s in listed] == [["here"]]
