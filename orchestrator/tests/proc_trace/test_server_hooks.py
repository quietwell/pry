"""proc_trace: the server boot and shutdown hooks for trace_manage.

``pry.server`` calls ``startup_trace`` at boot (local bookkeeping sweep, never
raising) and ``shutdown_trace`` at teardown, before the views are dropped, to stop
every heartbeat task. These tests prove the hooks' behaviour with no machine
connected, that adoption waits for first contact, and that the wiring in
server.py sits in the guarded places.
"""
from __future__ import annotations

import ast
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

from pry.mcp.tools import trace as trace_tool

from .fake_trace import TraceHarness
from .test_trace_verbs import call, finish, mk

SERVER_PY = Path(__file__).resolve().parents[2] / "src" / "pry" / "server.py"


def _write_meta(base: Path, sid: str, state: str, updated: str) -> None:
    directory = base / sid
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "meta.json").write_text(json.dumps({
        "session_id": sid, "machine": "lab", "view": "lab.kernel", "state": state,
        "updated_utc": updated, "classes": ["proc"], "lease_ms": 30000}), encoding="utf-8")


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ------------------------------------------------------------------- boot hook --

def test_boot_hook_sweeps_finished_old_sessions_with_no_machine_connected(tmp_path) -> None:
    srv, ctx = mk(tmp_path, None)                  # no view connected at all
    base = tmp_path / "artifacts" / "trace"
    _write_meta(base, "trc-old", "stopped", "2001-01-01T00:00:00Z")      # past retention
    _write_meta(base, "trc-recent", "stopped", _now_iso())               # inside retention
    _write_meta(base, "trc-live", "running", "2001-01-01T00:00:00Z")     # armed: never swept

    trace_tool.startup_trace(ctx)                  # must not raise
    trace_tool.startup_trace(ctx)                  # and must be safe to repeat

    assert not (base / "trc-old").exists()
    assert (base / "trc-recent").is_dir()
    assert (base / "trc-live").is_dir()
    assert ctx.session.clients == {}               # boot touched no machine


def test_boot_hook_on_a_fresh_install_creates_nothing(tmp_path) -> None:
    _srv, ctx = mk(tmp_path, None)
    trace_tool.startup_trace(ctx)
    assert not (tmp_path / "artifacts" / "trace").exists()


async def test_adoption_waits_for_first_contact_not_for_boot(tmp_path) -> None:
    async with TraceHarness() as h:
        running = h.agent.add_session(lease_ms=9000)
        srv, ctx = mk(tmp_path, None)
        trace_tool.startup_trace(ctx)
        assert h.agent.calls == []                 # boot made no RPC: nothing is connected
        client = await h.client()
        ctx.session.clients["lab.kernel"] = client  # the machine connects later
        try:
            body = await call(srv, {"action": "status"})
        finally:
            await finish(ctx, client)
    mine = next(s for s in body["data"]["sessions"] if s["session"] == running.sid)
    assert mine["adopted"] is True and mine["state"] == "running"


# --------------------------------------------------------------- shutdown hook --

async def test_shutdown_hook_cancels_every_heartbeat_task_and_sends_no_rpc(tmp_path) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        try:
            started = await call(srv, {"action": "start", "target": {"image": ["notepad*.exe"]}})
            sid = started["data"]["session"]
            rec = ctx._trace_manager.get(sid)
            task = rec.task
            assert task is not None and not task.done()
            await trace_tool.shutdown_trace(ctx)
            assert task.done() and task.cancelled()
            assert rec.task is None
        finally:
            await client.close()
    assert "Stop" not in h.agent.methods()        # the target is left to its lease
    assert h.agent.sessions[sid].state == "running"
    assert h.agent.heartbeat_log == []            # the first beat (lease/3) never came due


async def test_shutdown_hook_is_a_noop_when_no_session_was_ever_started(tmp_path) -> None:
    _srv, ctx = mk(tmp_path, None)
    await trace_tool.shutdown_trace(ctx)          # must not raise
    assert getattr(ctx, "_trace_manager", None) is None


# ----------------------------------------------------------- server.py wiring --

def _calls(tree: ast.AST) -> dict[str, list[ast.Call]]:
    out: dict[str, list[ast.Call]] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            out.setdefault(node.func.attr, []).append(node)
    return out


def _guarded_by_except_exception(tree: ast.AST, call_node: ast.Call) -> bool:
    for node in ast.walk(tree):
        if isinstance(node, ast.Try) and any(
                sub is call_node for stmt in node.body for sub in ast.walk(stmt)):
            return any(isinstance(h.type, ast.Name) and h.type.id == "Exception"
                       for h in node.handlers)
    return False


def test_server_wires_both_hooks_in_their_guarded_places() -> None:
    source = SERVER_PY.read_text(encoding="utf-8")
    tree = ast.parse(source)
    calls = _calls(tree)
    assert len(calls.get("startup_trace", [])) == 1
    assert len(calls.get("shutdown_trace", [])) == 1
    startup = calls["startup_trace"][0]
    shutdown = calls["shutdown_trace"][0]
    # boot: after the mitm boot sweep, inside a never-block-boot guard
    assert calls["startup_mitm"][0].lineno < startup.lineno
    assert _guarded_by_except_exception(tree, startup)
    # teardown: after mitm fail-open, before the session-end sweep and before the
    # client registry and session (the views) are dropped
    views_dropped = next(c for c in calls["stop"] if isinstance(c.func.value, ast.Name)
                         and c.func.value.id == "clients_reg")
    assert calls["shutdown_mitm"][0].lineno < shutdown.lineno
    assert shutdown.lineno < calls["sweep_script_cleanup"][0].lineno < views_dropped.lineno
    assert _guarded_by_except_exception(tree, shutdown)
