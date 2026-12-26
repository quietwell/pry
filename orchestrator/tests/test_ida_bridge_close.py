"""Bridge side of closing, sharing and reopening IDA sessions."""
from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest

from pry.ida_bridge import IdaBridge
from pry.ida_bridge.config import IdaConfigLite
from pry.ida_bridge.errors import IdaBridgeError


@pytest.fixture()
def bridge(tmp_path, monkeypatch):
    monkeypatch.setenv("PRY_IDA_MANIFEST", str(tmp_path / "manifest.json"))
    b = IdaBridge(IdaConfigLite(command=["unused"]), tmp_path / "artifacts")
    b.sent = []
    b.reply = '{"success": true, "closed": "s1", "saved": true}'

    async def started():
        return None

    async def call(tool, args):
        b.sent.append((tool, args))
        return b.reply

    monkeypatch.setattr(b, "ensure_started", started)
    monkeypatch.setattr(b, "call_tool", call)
    for name, owner in (("a", "A"), ("b", "B")):
        b._sessions[name] = "s1"
        b._sessions_owner[name] = owner
        b._session_paths[name] = "C:/x.sys"
    b._mru_session = "a"
    return b


async def test_failed_save_keeps_the_session(bridge):
    bridge.reply = "ERROR: idb_close: saving failed (disk full)."
    with pytest.raises(IdaBridgeError, match="disk full"):
        await bridge.close_database("a", owner="A")
    assert set(bridge.sessions) == {"a", "b"}


async def test_detach_leaves_the_other_name(bridge):
    assert bridge._shared_backend_note("a")["shares_database_with"] == ["b"]
    bridge.reply = '{"success": true, "status": "detached"}'
    await bridge.close_database("a", owner="A")
    assert bridge.sent == [("idb_close", {
        "database": "s1", "name": "a", "save": True, "force": False})]
    assert set(bridge.sessions) == {"b"} and bridge.mru_session == "b"
    assert bridge._shared_backend_note("b") == {}


async def test_real_close_ends_every_name(bridge):
    await bridge.close_database("a", owner="A", force=True)
    assert bridge.sessions == {} and bridge.mru_session is None
    assert json.loads(bridge._manifest_path.read_text())["sessions"] == {}


async def test_session_that_already_ended_is_forgotten(bridge):
    bridge.reply = "ERROR: idb_close: unknown session 's1'; known sessions: none"
    with pytest.raises(IdaBridgeError, match="no longer open"):
        await bridge.close_database("a", owner="A")
    assert set(bridge.sessions) == {"b"}


def test_adoption_uses_the_names_the_shim_reports(bridge):
    bridge._sessions.clear()
    listing = {"content": [{"type": "text", "text": json.dumps({"sessions": [
        {"session_id": "s1", "input_path": "C:/x.sys", "names": ["b", "c"]},
        {"session_id": "s2", "input_path": "C:/y.sys"}]})}]}
    bridge._cache_sessions_from_listing(listing)
    assert bridge.sessions == {"b": "s1", "c": "s1", "s2": "s2"}


async def test_name_known_only_from_last_time_is_forgotten(bridge):
    bridge.reply = "ERROR: idb_close: unknown session 'old'"
    bridge._manifest_sessions["old"] = {"path": "x"}
    with pytest.raises(IdaBridgeError, match="removed it from the session list"):
        await bridge.close_database("old")
    assert "old" not in bridge._manifest_sessions


async def test_open_waits_for_the_close_of_that_name(bridge, monkeypatch):
    from pry.ida_bridge import openclose
    monkeypatch.setattr(openclose, "_REOPEN_WAIT_S", 0.05)
    gate = asyncio.Event()
    real = bridge._close_backend

    async def slow(name, args):
        await gate.wait()
        return await real(name, args)

    monkeypatch.setattr(bridge, "_close_backend", slow)
    monkeypatch.setattr(bridge, "_require_tool", lambda *a: None)
    closing = asyncio.create_task(bridge.close_database("a"))
    await asyncio.sleep(0.01)
    with pytest.raises(IdaBridgeError, match="still being saved and closed"):
        await bridge._open_task_for(Path("C:/x.sys"), "b", True, owner="B")
    gate.set()
    await closing
    assert bridge._closing == {}
