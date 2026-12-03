"""proc_trace: TraceSessionManager lifecycle, heartbeats, adoption and bookkeeping.

Heartbeats are driven deterministically: the manager's ``sleep`` is replaced by a
:class:`Ticker` that holds each beat until the test releases it, so the cadence
(lease_ms / 3), the failure counting and the stop ordering are exact, not timed.
"""
from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import pytest

from pry.config import TraceConfig
from pry.trace.models import ALL_CLASSES
from pry.trace.session import (TraceSessionManager, clamp_lease, parse_classes, parse_target,
                               resolve_capture, resolve_classes)

from .fake_trace import TraceHarness, ev

MACHINE = "lab"
VIEW = "lab.kernel"
ALLOW = None   # a gate that lets everything through


class Ticker:
    """Stands in for asyncio.sleep in the heartbeat loop: one beat per tick()."""

    def __init__(self) -> None:
        self.intervals: list[float] = []
        self.count = 0
        self._go = asyncio.Event()
        self._sleeping = asyncio.Event()

    async def sleep(self, seconds: float) -> None:
        self.intervals.append(seconds)
        self.count += 1
        self._sleeping.set()
        await self._go.wait()
        self._go.clear()
        self._sleeping.clear()

    async def tick(self, *, timeout: float = 1.0) -> bool:
        """Release one beat and wait for the loop to come back to sleep. False when
        the loop has ended (no more beats) instead."""
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout
        while not self._sleeping.is_set():
            if loop.time() >= deadline:
                return False
            await asyncio.sleep(0.001)
        target = self.count + 1
        self._go.set()
        while loop.time() < deadline:
            if self.count >= target and self._sleeping.is_set():
                return True
            await asyncio.sleep(0.001)
        return False


def make_mgr(tmp_path: Path, client, ticker: Ticker, *, cfg: TraceConfig | None = None,
             gate=ALLOW, clock=None, max_failures: int = 3, views=None) -> TraceSessionManager:
    views = views if views is not None else {VIEW: client}
    kwargs = {"clock": clock} if clock is not None else {}
    return TraceSessionManager(
        cfg=cfg or TraceConfig(), base_dir=tmp_path / "trace",
        client_for=lambda view: views.get(view),
        gate=(lambda machine: gate(machine)) if gate is not ALLOW else (lambda machine: None),
        sleep=ticker.sleep, max_heartbeat_failures=max_failures, **kwargs)


async def start_ok(mgr: TraceSessionManager, client, **kw):
    return await mgr.start(view=VIEW, client=client, machine=MACHINE,
                           target=kw.pop("target", {"image": ["notepad*.exe"]}), **kw)


# -------------------------------------------------------------- validation --

def test_parse_target_shapes_and_refusals() -> None:
    spec, problem = parse_target({"image": "notepad*.exe", "pids": [4, 5]})
    assert problem == "" and spec["image"] == ["notepad*.exe"] and spec["pids"] == [4, 5]
    assert spec["follow_children"] is True and spec["match_existing"] is True
    bad: Any
    for bad in ({}, {"image": []}, {"pids": [0]}, {"pids": [True]}, {"image": ["x" * 128]},
                {"image": ["a", "b", "c", "d", "e"]}, {"image": ["a\x01"]},
                {"image": ["a"], "follow_children": "yes"}, {"image": ["a"], "typo": 1}):
        assert parse_target(bad)[0] is None, bad


def test_parse_classes_defaults_and_refuses_unknown() -> None:
    assert parse_classes(None) == (("proc", "thread", "image", "file", "reg", "handle"), "")
    assert parse_classes(["PROC", "file", "proc"]) == (("proc", "file"), "")
    assert parse_classes(["meta"])[0] is None


def test_resolve_classes_modes_and_the_all_shorthand() -> None:
    assert resolve_classes(None)[2] == "default"
    assert resolve_classes([])[2] == "default"
    assert resolve_classes("all") == (ALL_CLASSES, "", "all")
    assert resolve_classes(["proc", "all"])[2] == "all"
    assert resolve_classes(["object", "syscall"]) == (("object", "syscall"), "", "explicit")
    assert resolve_classes("network")[0] is None and "unknown class" in resolve_classes("network")[1]
    assert resolve_classes(42)[0] is None


def test_clamp_lease_follows_the_driver_range() -> None:
    assert clamp_lease(0, 30000) == 30000
    assert clamp_lease(100, 30000) == 2000
    assert clamp_lease(10**9, 30000) == 600000


# ------------------------------------------------------------ start & refusal --

async def test_start_arms_and_writes_meta(tmp_path) -> None:
    ticker = Ticker()
    async with TraceHarness() as h:
        client = await h.client()
        mgr = make_mgr(tmp_path, client, ticker)
        try:
            res = await start_ok(mgr, client, classes=["proc", "image"], lease_ms=30000,
                                 label="unit")
            assert res["ok"] is True and res["state"] == "running"
            sid = res["session"]
            assert res["lease"] == {"lease_ms": 30000, "heartbeat_every_ms": 10000}
            meta = json.loads((tmp_path / "trace" / sid / "meta.json").read_text(encoding="utf-8"))
            assert meta["state"] == "running" and meta["classes"] == ["proc", "image"]
            assert meta["label"] == "unit" and meta["machine"] == MACHINE
            assert "token" not in json.dumps(meta).lower()
            assert await ticker.tick()
            await mgr.shutdown()
        finally:
            await client.close()
    assert ticker.intervals[0] == 10.0           # lease_ms / 3, in seconds
    assert h.agent.heartbeat_log == [(sid, 30000)]


async def test_per_call_overrides_are_clamped_to_config(tmp_path) -> None:
    ticker = Ticker()
    cfg = TraceConfig()
    async with TraceHarness() as h:
        client = await h.client()
        mgr = make_mgr(tmp_path, client, ticker, cfg=cfg)
        try:
            res = await start_ok(mgr, client, lease_ms=100, max_events=10**12,
                                 max_bytes=10**15)
            await mgr.shutdown()
        finally:
            await client.close()
    assert res["lease"]["lease_ms"] == 2000
    assert res["caps"]["max_events"] == cfg.max_events
    assert res["caps"]["max_bytes"] == cfg.hard_max_session_bytes
    req = h.agent.start_requests[0]
    assert req.lease_ms == 2000 and req.retention_days == cfg.retention_days
    assert req.ring_mib == cfg.ring_mib


async def test_gate_refusal_is_returned_and_nothing_reaches_the_target(tmp_path) -> None:
    ticker = Ticker()
    refusal = {"ok": False, "class": "denied", "kind": "trust_too_low", "error": "no"}
    async with TraceHarness() as h:
        client = await h.client()
        mgr = make_mgr(tmp_path, client, ticker, gate=lambda m: refusal)
        try:
            res = await start_ok(mgr, client)
        finally:
            await client.close()
    assert res == refusal and h.agent.start_requests == []


async def test_missing_gate_refuses_every_start(tmp_path) -> None:
    ticker = Ticker()
    async with TraceHarness() as h:
        client = await h.client()
        mgr = TraceSessionManager(cfg=TraceConfig(), base_dir=tmp_path / "trace",
                                  client_for=lambda v: client, sleep=ticker.sleep)
        try:
            res = await start_ok(mgr, client)
        finally:
            await client.close()
    assert res["ok"] is False and res["kind"] == "gate_missing"
    assert h.agent.start_requests == []


async def test_bad_target_and_classes_never_reach_the_target(tmp_path) -> None:
    ticker = Ticker()
    async with TraceHarness() as h:
        client = await h.client()
        mgr = make_mgr(tmp_path, client, ticker)
        try:
            bad_target = await start_ok(mgr, client, target={"image": []})
            bad_class = await start_ok(mgr, client, classes=["network"])
        finally:
            await client.close()
    assert bad_target["kind"] == "bad_arg" and bad_class["kind"] == "bad_arg"
    assert h.agent.start_requests == []


async def test_classes_unavailable_is_refused_and_rolled_back(tmp_path) -> None:
    ticker = Ticker()
    async with TraceHarness() as h:
        h.agent.unavailable_classes = {"image"}
        client = await h.client()
        mgr = make_mgr(tmp_path, client, ticker)
        try:
            res = await start_ok(mgr, client, classes=["proc", "image"])   # named: never dropped
        finally:
            await client.close()
    assert res["ok"] is False and res["kind"] == "classes_unavailable"
    assert res["classes_unavailable"] == ["image"] and res["rolled_back"] is True
    assert res["residue"] == []
    (sess,) = h.agent.sessions.values()
    assert sess.state == "stopped" and sess.purged is True       # rolled back on the target
    assert mgr.list_local() == []                                 # no local record kept
    assert ticker.intervals == []                                 # no heartbeat ever ran


async def test_default_classes_the_agent_lacks_are_left_out_with_a_warning(tmp_path) -> None:
    ticker = Ticker()
    async with TraceHarness() as h:
        h.agent.unavailable_classes = {"reg"}
        client = await h.client()
        mgr = make_mgr(tmp_path, client, ticker)
        try:
            res = await start_ok(mgr, client)                    # no classes named: the default
        finally:
            await client.close()
    assert res["ok"] is True and res["state"] == "running"
    assert res["classes_unavailable"] == ["reg"]
    assert "reg" not in res["classes"] and "file" in res["classes"]
    assert any("left out: reg" in w for w in res["warnings"]), res["warnings"]
    # the first start was undone on the target; exactly one session is armed
    armed = [s for s in h.agent.sessions.values() if s.state == "running"]
    assert len(armed) == 1 and list(armed[0].classes) == res["classes"]
    assert [s.purged for s in h.agent.sessions.values() if s.state == "stopped"] == [True]


async def test_all_asks_for_the_six_default_classes_and_leaves_out_the_hal_etw_ones(tmp_path) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        mgr = make_mgr(tmp_path, client, Ticker())
        try:
            res = await start_ok(mgr, client, classes="all")
        finally:
            await mgr.shutdown()
            await client.close()
    assert res["ok"] is True and res["mode"] == "all"
    assert res["classes"] == list(ALL_CLASSES)
    assert not {"object", "syscall"} & set(res["classes"])
    assert res["classes_unavailable"] == []
    assert not {"object", "syscall"} & set(h.agent.start_requests[0].classes)


async def test_all_still_leaves_out_what_the_agent_lacks_and_never_refuses(tmp_path) -> None:
    async with TraceHarness() as h:
        h.agent.unavailable_classes = {"reg"}
        client = await h.client()
        mgr = make_mgr(tmp_path, client, Ticker())
        try:
            res = await start_ok(mgr, client, classes="all")
        finally:
            await mgr.shutdown()
            await client.close()
    assert res["ok"] is True and res["mode"] == "all"
    assert res["classes_unavailable"] == ["reg"]
    assert "reg" not in res["classes"] and "file" in res["classes"]
    assert any("classes='all'" in w for w in res["warnings"])


async def test_max_sessions_is_enforced_locally(tmp_path) -> None:
    ticker = Ticker()
    cfg = TraceConfig()
    cfg.max_sessions = 1
    async with TraceHarness() as h:
        client = await h.client()
        mgr = make_mgr(tmp_path, client, ticker, cfg=cfg)
        try:
            assert (await start_ok(mgr, client))["ok"] is True
            second = await start_ok(mgr, client)
            await mgr.shutdown()
        finally:
            await client.close()
    assert second["kind"] == "too_many_sessions" and len(h.agent.start_requests) == 1


# ---------------------------------------------------------------- heartbeats --

async def test_heartbeats_stop_after_lease_lost(tmp_path) -> None:
    ticker = Ticker()
    async with TraceHarness() as h:
        client = await h.client()
        mgr = make_mgr(tmp_path, client, ticker, max_failures=3)
        try:
            sid = (await start_ok(mgr, client))["session"]
            h.agent.fail_heartbeats = 3
            for _ in range(3):
                await ticker.tick()
            rec = mgr.get(sid)
            # the loop has ended: no further beat is released or sent
            assert rec.state == "lease_lost" and rec.verified is False
            sent = len(h.agent.heartbeat_log)
            assert await ticker.tick(timeout=0.2) is False
            assert len(h.agent.heartbeat_log) == sent
        finally:
            await client.close()


async def test_a_single_transient_failure_does_not_lose_the_lease(tmp_path) -> None:
    ticker = Ticker()
    async with TraceHarness() as h:
        client = await h.client()
        mgr = make_mgr(tmp_path, client, ticker, max_failures=3)
        try:
            sid = (await start_ok(mgr, client))["session"]
            h.agent.fail_heartbeats = 2
            await ticker.tick()
            await ticker.tick()
            await ticker.tick()          # third beat succeeds and resets the count
            rec = mgr.get(sid)
            assert rec.state == "running" and rec.heartbeat_failures == 0
            await mgr.shutdown()
        finally:
            await client.close()


async def test_target_saying_gone_ends_the_heartbeat(tmp_path) -> None:
    ticker = Ticker()
    async with TraceHarness() as h:
        client = await h.client()
        mgr = make_mgr(tmp_path, client, ticker)
        try:
            sid = (await start_ok(mgr, client))["session"]
            h.agent.sessions[sid].state = "stopped"       # the target forgot it running
            await ticker.tick()
            assert mgr.get(sid).state == "gone"
            assert await ticker.tick(timeout=0.2) is False
        finally:
            await client.close()


async def test_agent_killed_mid_session_loses_the_lease_and_stop_is_unverified(tmp_path) -> None:
    ticker = Ticker()
    async with TraceHarness() as h:
        client = await h.client()
        mgr = make_mgr(tmp_path, client, ticker, max_failures=2)
        try:
            sid = (await start_ok(mgr, client))["session"]
            await ticker.tick()                      # one good beat
            h.agent.dead = True                      # the agent dies: every RPC is UNAVAILABLE
            await ticker.tick()
            await ticker.tick()
            assert mgr.get(sid).state == "lease_lost"
            assert await ticker.tick(timeout=0.2) is False
            res = await mgr.stop(session_id=sid, client=client, keep=True)
        finally:
            await client.close()
    assert res["ok"] is False and res["verified"] is False
    assert res["state"] == "stopped_unverified" and res["kind"] == "unreachable"


async def test_stop_cancels_the_heartbeat_before_the_target_is_told(tmp_path) -> None:
    ticker = Ticker()
    async with TraceHarness() as h:
        client = await h.client()
        mgr = make_mgr(tmp_path, client, ticker)
        try:
            sid = (await start_ok(mgr, client))["session"]
            await ticker.tick()
            res = await mgr.stop(session_id=sid, client=client, keep=True)
            assert res["ok"] is True and res["state"] == "stopped" and res["kept"] is True
            # no heartbeat after the Stop RPC, ever
            methods = h.agent.methods()
            assert "Stop" in methods
            assert "Heartbeat" not in methods[methods.index("Stop"):]
            assert mgr.get(sid).state == "stopped"
        finally:
            await client.close()


async def test_stop_without_the_target_is_unverified_and_stops_heartbeating(tmp_path) -> None:
    ticker = Ticker()
    async with TraceHarness() as h:
        client = await h.client()
        mgr = make_mgr(tmp_path, client, ticker)
        try:
            sid = (await start_ok(mgr, client))["session"]
            res = await mgr.stop(session_id=sid, client=None, keep=True)
            assert res["ok"] is False and res["kind"] == "unreachable"
            assert res["verified"] is False and res["state"] == "stopped_unverified"
            assert "lapses" in res["hint"]
            assert await ticker.tick(timeout=0.2) is False        # no beat is left to send
            assert "Stop" not in h.agent.methods()
        finally:
            await client.close()


async def test_stop_with_keep_false_purges_the_store(tmp_path) -> None:
    ticker = Ticker()
    async with TraceHarness() as h:
        client = await h.client()
        mgr = make_mgr(tmp_path, client, ticker)
        try:
            sid = (await start_ok(mgr, client))["session"]
            res = await mgr.stop(session_id=sid, client=client, keep=False)
        finally:
            await client.close()
    assert res["ok"] is True and res["purged"] is True and res["kept"] is False
    assert h.agent.sessions[sid].purged is True


async def test_purge_refuses_an_armed_session(tmp_path) -> None:
    ticker = Ticker()
    async with TraceHarness() as h:
        client = await h.client()
        mgr = make_mgr(tmp_path, client, ticker)
        try:
            sid = (await start_ok(mgr, client))["session"]
            res = await mgr.purge(session_id=sid, client=client)
            assert res["kind"] == "active_session" and res["ok"] is False
            await mgr.stop(session_id=sid, client=client, keep=True)
            done = await mgr.purge(session_id=sid, client=client)
        finally:
            await client.close()
    assert done["ok"] is True and done["session_ids"] == [sid]


# -------------------------------------------------------- restart & adoption --

async def test_restart_adopts_running_sessions_and_resumes_heartbeats(tmp_path) -> None:
    async with TraceHarness() as h:
        sess = h.agent.add_session(lease_ms=9000, label="before-restart")
        client = await h.client()
        ticker = Ticker()
        mgr = make_mgr(tmp_path, client, ticker)          # a fresh process
        try:
            rec_out = await mgr.reconcile(view=VIEW, machine=MACHINE, client=client)
            assert rec_out["adopted"] == [sess.sid]
            adopted = mgr.get(sess.sid)
            assert adopted.adopted is True and adopted.lease_ms == 9000
            assert await ticker.tick()
            assert h.agent.heartbeat_log == [(sess.sid, 9000)]
            assert ticker.intervals[0] == 3.0
            await mgr.shutdown()
        finally:
            await client.close()


async def test_restart_finishes_a_stop_that_was_under_way(tmp_path) -> None:
    async with TraceHarness() as h:
        sess = h.agent.add_session()
        base = tmp_path / "trace" / sess.sid
        base.mkdir(parents=True)
        (base / "meta.json").write_text(json.dumps({
            "session_id": sess.sid, "machine": MACHINE, "view": VIEW, "state": "stopping",
            "classes": ["proc"], "lease_ms": 30000}), encoding="utf-8")
        client = await h.client()
        ticker = Ticker()
        mgr = make_mgr(tmp_path, client, ticker)
        try:
            out = await mgr.reconcile(view=VIEW, machine=MACHINE, client=client)
            assert out["adopted"] == [] and out["stopped_on_restart"] == [
                {"session": sess.sid, "ok": True}]
            assert h.agent.sessions[sess.sid].state == "stopped"
            assert h.agent.heartbeat_log == []        # never resumed
            assert json.loads((base / "meta.json").read_text())["state"] == "stopped"
        finally:
            await client.close()


async def test_reconcile_retires_local_records_the_target_no_longer_has(tmp_path) -> None:
    ticker = Ticker()
    async with TraceHarness() as h:
        client = await h.client()
        mgr = make_mgr(tmp_path, client, ticker)
        try:
            sid = (await start_ok(mgr, client))["session"]
            del h.agent.sessions[sid]                     # the target lost it
            out = await mgr.reconcile(view=VIEW, machine=MACHINE, client=client)
            assert out["stale"] == [sid] and mgr.get(sid).state == "gone"
            assert await ticker.tick(timeout=0.2) is False
        finally:
            await client.close()


async def test_restart_retires_meta_for_sessions_the_target_no_longer_runs(tmp_path) -> None:
    async with TraceHarness() as h:
        base = tmp_path / "trace" / "trc-0042"
        base.mkdir(parents=True)
        (base / "meta.json").write_text(json.dumps({
            "session_id": "trc-0042", "machine": MACHINE, "view": VIEW, "state": "running",
            "classes": ["proc"], "lease_ms": 30000}), encoding="utf-8")
        client = await h.client()
        mgr = make_mgr(tmp_path, client, Ticker())
        try:
            out = await mgr.reconcile(view=VIEW, machine=MACHINE, client=client)
        finally:
            await client.close()
    assert out["stale"] == ["trc-0042"]
    assert json.loads((base / "meta.json").read_text(encoding="utf-8"))["state"] == "gone"
    assert [r.state for r in mgr.list_local()] == ["gone"]


async def test_shutdown_makes_no_rpc_and_leaves_the_lease_to_lapse(tmp_path) -> None:
    ticker = Ticker()
    async with TraceHarness() as h:
        client = await h.client()
        mgr = make_mgr(tmp_path, client, ticker)
        try:
            await start_ok(mgr, client)
            await mgr.shutdown()
            assert "Stop" not in h.agent.methods()
            assert await ticker.tick(timeout=0.2) is False
        finally:
            await client.close()


# ------------------------------------------------------------ status / audit --

async def test_status_for_an_unknown_session_is_not_found(tmp_path) -> None:
    ticker = Ticker()
    async with TraceHarness() as h:
        client = await h.client()
        mgr = make_mgr(tmp_path, client, ticker)
        try:
            res = await mgr.status(view=VIEW, client=client, session_id="trc-9999")
        finally:
            await client.close()
    assert res["ok"] is False and res["kind"] == "not_found"


async def test_audit_reports_residue_and_is_not_clean(tmp_path) -> None:
    ticker = Ticker()
    async with TraceHarness() as h:
        h.agent.add_session(events=[ev(1, "proc", "create", "C:\\a.exe")])
        client = await h.client()
        mgr = make_mgr(tmp_path, client, ticker)
        try:
            res = await mgr.audit(view=VIEW, client=client)
        finally:
            await client.close()
    assert res["ok"] is True and res["clean"] is False and res["coverage"] == "complete"
    assert any(r.startswith("armed:") for r in res["residue"])


async def test_audit_is_never_clean_when_the_target_cannot_answer_in_full(tmp_path) -> None:
    ticker = Ticker()
    async with TraceHarness() as h:
        h.agent.purge_error = "purge preview broke"
        client = await h.client()
        mgr = make_mgr(tmp_path, client, ticker)
        try:
            res = await mgr.audit(view=VIEW, client=client)
        finally:
            await client.close()
    assert res["clean"] is False and res["coverage"] == "unknown"
    assert "purge preview unavailable" in res["residue"]


async def test_audit_without_a_connected_view_is_unknown_not_clean(tmp_path) -> None:
    ticker = Ticker()
    mgr = make_mgr(tmp_path, None, ticker, views={})
    res = await mgr.audit(view=VIEW, client=None)
    assert res["clean"] is False and res["coverage"] == "unknown"


async def test_audit_of_an_empty_target_is_clean(tmp_path) -> None:
    ticker = Ticker()
    async with TraceHarness() as h:
        client = await h.client()
        mgr = make_mgr(tmp_path, client, ticker)
        try:
            res = await mgr.audit(view=VIEW, client=client)
        finally:
            await client.close()
    assert res["clean"] is True and res["residue"] == []


# ------------------------------------------------------------- bookkeeping --

async def test_sweep_removes_only_finished_sessions_past_retention(tmp_path) -> None:
    ticker = Ticker()
    now = [1_000_000.0]
    async with TraceHarness() as h:
        client = await h.client()
        mgr = make_mgr(tmp_path, client, ticker, clock=lambda: now[0])
        try:
            done = (await start_ok(mgr, client))["session"]
            await mgr.stop(session_id=done, client=client, keep=True)
            live = (await start_ok(mgr, client))["session"]
            now[0] += 8 * 86400.0
            out = mgr.sweep_local(retention_days=7)
            await mgr.shutdown()
        finally:
            await client.close()
    assert out["removed"] == [done]
    assert (tmp_path / "trace" / live).is_dir() and not (tmp_path / "trace" / done).exists()


@pytest.mark.parametrize("bad", ["../escape", "a/b", "a\\b", "..", ".hidden", ""])
async def test_hostile_session_ids_never_touch_the_disk(tmp_path, bad) -> None:
    ticker = Ticker()
    async with TraceHarness() as h:
        client = await h.client()
        mgr = make_mgr(tmp_path, client, ticker)
        try:
            res = await mgr.stop(session_id=bad, client=client, keep=True)
            assert res["ok"] is False and res["kind"] == "bad_arg"
            assert mgr.load_meta(bad) is None
            with pytest.raises(ValueError):
                mgr.session_dir(bad)
        finally:
            await client.close()
    assert not (tmp_path / "escape").exists()
