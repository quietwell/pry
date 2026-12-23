"""Debugger sessions and traces must not outlive whoever set them up.

A chat that ends has its debugger session detached (target left running)
before its lease goes, and while the orchestrator uses a view's debugger or
traces it renews the agent's ``Debug.KeepAlive`` lease, so that the agent
cleans up once the orchestrator is gone.
"""

from __future__ import annotations

import asyncio
import inspect
import json
import logging
import time
import types

import grpc
import pytest
from test_debug_state_loop import _connect, _FakeAgentClient, _server

from pry import caller
from pry.agent_client import AgentClient
from pry.agent_client.events import EventBus
from pry.caller import CLIENT_ID
from pry.generated import pry_pb2 as pb
from pry.mcp.tools.debug import access_trace as at
from pry.mcp.tools.debug import keepalive
from pry.mcp.tools.mem import watch as mem_watch

DEAD, DEAD2 = "claude-code@111.aaaaa", "claude-code@333.ccccc"
ALIVE = "claude-code@222.bbbbb"
WATCH = 0x7FFE_0000


class _Agent(_FakeAgentClient):
    """One agent: its single debugger session, its hardware watchpoints and
    what it is asked to do about them."""

    def __init__(self, host="127.0.0.1", port=1, token="", timeout_ms=1000,
                 max_inflight=16):
        super().__init__(host, port, token, timeout_ms, max_inflight)
        self.bus = EventBus()
        self.pid = 0
        self.watches: set[int] = set()
        self.lease_version = 1
        self.log: list[tuple] = []
        self.renew_errors = 0
        self.detach_error = ""
        self.remove_error = ""
        self.detach_gate: asyncio.Event | None = None
        self.on_detach = lambda: None

    def renewals(self) -> list[int]:
        return [v for op, v in self.log if op == "keep_alive"]

    def detaches(self) -> list[bool]:
        return [v for op, v in self.log if op == "detach"]

    def _now(self):
        return {"active": bool(self.pid), "stopped": False, "pid": self.pid,
                "tid": 1, "seq": 0, "rip": "0x0"}

    async def debug_status(self, include_context=False):
        return {"ok": True, "state": self._now()}

    async def debug_launch(self, cmdline, workdir="", break_on_entry=True,
                           monitor=False):
        self.pid = 4321
        return {"pid": 4321, "tid": 1}

    async def debug_attach(self, pid, monitor=False):
        if self.pid not in (0, pid):
            return {"ok": False, "state": self._now(),
                    "error": "debug session already active; detach first"}
        self.pid = pid
        return {"ok": True, "state": self._now()}

    async def debug_detach(self, kill=False):
        self.on_detach()
        self.log.append(("detach", kill))
        if self.detach_gate is not None:
            await self.detach_gate.wait()
        if self.detach_error:
            return {"ok": False, "error": self.detach_error}
        self.pid = 0
        return {"ok": True}

    async def debug_cancel(self, pid=0):
        return {"ok": True, "state": self._now()}

    async def debug_keep_alive(self, lease_ms, timeout_s=8.0):
        self.log.append(("keep_alive", lease_ms))
        if not self.lease_version:
            return None
        if self.renew_errors:
            self.renew_errors -= 1
            raise RuntimeError("DEADLINE_EXCEEDED")
        return {"ok": True, "attached": bool(self.pid), "pid": self.pid,
                "watchpoints": len(self.watches)}

    async def feature_version(self, field):
        return self.lease_version if field == "debug_lease_version" else 0

    async def bp_add(self, kind, address, slot=0, size=1, access="exec",
                     pid=0, tid=0, via_debugger=False, match_tid=0):
        return {"bp_id": 7}

    async def bp_remove(self, bp_id):
        return {"ok": not self.remove_error, "error": self.remove_error}

    async def debug_events(self, from_seq=0):
        await asyncio.Event().wait()
        yield {}

    async def bp_hw_watch_add(self, *, pid, tid=0, address, size,
                              access="write", slot=0xFF, preempt_ok=False,
                              tag=""):
        self.watches.add(0x42)
        return {"ok": True, "watch_cookie": 0x42, "slot": 0}

    async def bp_hw_watch_remove(self, watch_cookie):
        if self.remove_error:
            return {"ok": False, "error": self.remove_error}
        self.watches.discard(watch_cookie)
        return {"ok": True}

    def events_stream(self, kinds_mask=0, interval_ms=250, duration_s=0,
                      max_events=0, dangerous_ok=False):
        class _Call:
            def __aiter__(self):
                return self

            async def __anext__(self):
                await asyncio.Event().wait()

            def cancel(self):
                pass

        return _Call()


@pytest.fixture
async def lab(tmp_path, monkeypatch):
    monkeypatch.setattr(keepalive, "RENEW_S", 0.02)
    # the chats' pids are made up: they end when a test says so
    monkeypatch.setattr(caller, "chat_ended", lambda cid: False)
    at._reset_for_tests()
    ctx, server = await _server(tmp_path, monkeypatch, client_cls=_Agent)
    await _connect(server)
    ctx.cfg.security.allow_hw_bp_hook = True
    ctx.cfg.leases.attach_timeout_s = 0.05
    view = ctx.session.resolve_view_name("")
    yield types.SimpleNamespace(ctx=ctx, server=server, view=view,
                                agent=ctx.session.clients[view])
    for job in list(at._ATJOBS.values()):
        job["task"].cancel()
    keepalive.sessions_of(ctx).abandon()
    at._reset_for_tests()
    mem_watch._WATCHES.clear()


async def _tool(lab, chat, tool="debug_manage", **args) -> dict:
    token = CLIENT_ID.set(chat)
    try:
        result = await lab.server.call_tool(tool, args)
    finally:
        CLIENT_ID.reset(token)
    body = getattr(result, "structured_content", None)
    if body is None:
        body = json.loads(result.content[0].text)
    out = {}
    for part in ("data", "error"):
        if isinstance(body.get(part), dict):
            out.update(body[part])
    return {**{k: v for k, v in body.items() if k not in ("data", "error")},
            **out}


async def _attach(lab, chat, pid=100, **kw) -> dict:
    out = await _tool(lab, chat, action="attach", pid=pid, **kw)
    assert out["ok"] is True, out
    return out


async def _trace(lab, chat, driver="watchhw", pid=100) -> dict:
    return await _tool(lab, chat, action="access_trace_start", pid=pid,
                       address=WATCH, size=8, driver=driver, symbolize=False,
                       stackwalk=False, force=True)


async def _stop(lab, chat, job_id) -> None:
    out = await _tool(lab, chat, action="access_trace_stop", job_id=job_id)
    assert out["ok"] is True, out


def _holder(lab, pid=100, view=None):
    return lab.ctx.leases.who_holds(f"debug:{view or lab.view}:pid={pid}")


async def _until(cond, timeout=3.0) -> None:
    deadline = time.monotonic() + timeout
    while not cond():
        assert time.monotonic() < deadline, "never happened"
        await asyncio.sleep(0.005)


async def _renewed(agent, more=3) -> None:
    n = len(agent.renewals()) + more
    await _until(lambda: len(agent.renewals()) >= n)


async def _quiet(agent) -> None:
    await asyncio.sleep(0.06)
    n = len(agent.renewals())
    await asyncio.sleep(0.1)
    assert len(agent.renewals()) == n, agent.renewals()


# --------------------------------------------------------------------------- #
# A chat that ends
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("how", [
    {"action": "attach", "pid": 100},
    {"action": "launch", "cmdline": r"C:\lab\t.exe"}])
async def test_a_dead_chat_is_detached_before_its_lease_goes(lab, how) -> None:
    out = await _tool(lab, DEAD, **how)
    assert out["ok"] is True, out
    pid = lab.agent.pid
    holders: list = []
    lab.agent.on_detach = lambda: holders.append(_holder(lab, pid))

    await lab.ctx.forget_chat(DEAD)

    assert lab.agent.detaches() == [False]          # the target runs on
    assert holders == [DEAD]                        # nobody got in between
    assert _holder(lab, pid) is None and lab.ctx._attach_leases == {}
    await _until(lambda: 0 in lab.agent.renewals())
    await _quiet(lab.agent)


async def test_another_chats_session_is_left_alone(lab) -> None:
    await _attach(lab, DEAD, pid=100)
    await _tool(lab, ALIVE, action="detach", force=True)
    await _attach(lab, ALIVE, pid=200)

    await lab.ctx.forget_chat(DEAD)

    assert lab.agent.detaches() == [False] and lab.agent.pid == 200
    assert _holder(lab, 100) is None and _holder(lab, 200) == ALIVE


async def test_the_pid_the_agent_reports_decides(lab) -> None:
    await _attach(lab, DEAD)
    lab.agent.pid = 999

    await lab.ctx.forget_chat(DEAD)

    assert lab.agent.detaches() == []
    assert _holder(lab) is None


async def test_a_session_taken_over_after_expiry_stays(lab) -> None:
    await _attach(lab, DEAD)
    await lab.ctx.leases.release_by_owner(DEAD)
    await _attach(lab, ALIVE)

    await lab.ctx.forget_chat(DEAD)

    assert lab.agent.detaches() == []
    assert _holder(lab) == ALIVE


async def test_a_dead_chat_that_had_cancelled_is_still_detached(lab) -> None:
    await _attach(lab, DEAD)
    assert (await _tool(lab, DEAD, action="cancel"))["ok"] is True
    assert _holder(lab) is None

    await lab.ctx.forget_chat(DEAD)

    assert lab.agent.detaches() == [False]


async def test_an_idle_chat_keeps_its_session(lab) -> None:
    """Renewals are not activity, so the lease expires; the chat lives, so
    its session stays."""
    await _attach(lab, ALIVE)
    handle = lab.ctx._attach_leases[(lab.view, 100)]
    handle.last_touched_at -= 1000
    await _renewed(lab.agent)

    reaped = await lab.ctx.leases.reap_expired(idle_ttl_s=600, hard_max_s=0)

    assert [r for r, _ in reaped] == [f"debug:{lab.view}:pid=100"]
    await _renewed(lab.agent)
    assert lab.agent.detaches() == [] and lab.agent.pid == 100
    await lab.ctx.forget_chat(ALIVE)                # and when it does end
    assert lab.agent.detaches() == [False]


@pytest.mark.parametrize("failure", ["refused", "raised"])
async def test_a_failed_detach_still_releases_the_lease(
        lab, caplog, failure) -> None:
    await _attach(lab, DEAD)
    await _renewed(lab.agent, 1)
    if failure == "refused":
        lab.agent.detach_error = "engine busy"
    else:
        async def boom(kill=False):
            raise RuntimeError("engine busy")
        lab.agent.debug_detach = boom
    caplog.set_level(logging.WARNING)

    await lab.ctx.forget_chat(DEAD)

    assert _holder(lab) is None and lab.ctx._attach_leases == {}
    assert "engine busy" in caplog.text
    # the agent's lease is left to run out: it detaches by itself then
    await _quiet(lab.agent)
    assert 0 not in lab.agent.renewals()


async def test_a_hung_detach_is_given_up_in_time(lab) -> None:
    await _attach(lab, DEAD)
    lab.agent.detach_gate = asyncio.Event()
    started = time.monotonic()

    out = await lab.ctx.drop_debug_state(owner=DEAD, reason="chat ended",
                                         budget_s=0.2)

    assert time.monotonic() - started < 2
    assert out["detach_failed"][0].startswith(f"{lab.view}:100: no answer")
    assert "detached" not in out
    assert _holder(lab) is None


async def test_one_hung_dead_chat_does_not_hold_up_the_others(
        lab, monkeypatch) -> None:
    second = _Agent()
    lab.ctx.session.clients["lab2.kernel"] = second
    await _attach(lab, DEAD, name=lab.view)
    await _attach(lab, DEAD2, pid=200, name="lab2.kernel")
    lab.agent.detach_gate = asyncio.Event()
    ended = [[DEAD, DEAD2]]
    monkeypatch.setattr(caller, "ended_chats",
                        lambda: ended.pop(0) if ended else [])
    watch = asyncio.create_task(lab.ctx.watch_chats(interval_s=0.01))
    try:
        await _until(lambda: _holder(lab, 200, "lab2.kernel") is None
                     and second.pid == 0, timeout=2)
        assert _holder(lab) == DEAD                 # still being detached
        lab.agent.detach_gate.set()
        await _until(lambda: _holder(lab) is None)
    finally:
        watch.cancel()


async def test_release_peer_detaches_the_peers_session(lab) -> None:
    await _attach(lab, ALIVE)

    out = await _tool(lab, DEAD, "target_manage", action="release_peer",
                      peer_id=ALIVE, force=True)

    assert out["ok"] is True, out
    assert out["detached"] == [f"{lab.view}:100"]
    assert lab.agent.detaches() == [False] and _holder(lab) is None


async def test_a_chat_that_ends_while_attaching_is_cleaned_up(
        lab, monkeypatch) -> None:
    monkeypatch.setattr(caller, "chat_ended", lambda cid: cid == DEAD)

    await _tool(lab, DEAD, action="attach", pid=100)

    assert lab.agent.detaches() == [False] and _holder(lab) is None


# --------------------------------------------------------------------------- #
# The agent's lease
# --------------------------------------------------------------------------- #


async def test_renewal_lasts_as_long_as_the_session(lab) -> None:
    await _quiet(lab.agent)
    assert lab.agent.renewals() == []

    await _attach(lab, ALIVE)
    await _renewed(lab.agent, 4)
    assert set(lab.agent.renewals()) == {45000}

    await _tool(lab, ALIVE, action="detach")
    await _until(lambda: lab.agent.renewals()[-1] == 0)
    await _quiet(lab.agent)
    assert lab.agent.renewals().count(0) == 1


async def test_failed_renewals_are_tolerated(lab) -> None:
    lab.agent.renew_errors = 2
    await _attach(lab, ALIVE)
    await _renewed(lab.agent, 5)
    assert set(lab.agent.renewals()) == {45000}


async def test_a_session_that_ended_on_its_own_stops_the_renewal(lab) -> None:
    await _attach(lab, ALIVE)
    await _renewed(lab.agent, 1)
    lab.agent.pid = 0                               # the target exited
    await _until(lambda: lab.agent.renewals()[-1] == 0)
    await _quiet(lab.agent)


async def test_an_agent_without_the_lease_is_not_renewed(lab) -> None:
    lab.agent.lease_version = 0
    await _attach(lab, ALIVE)
    await _quiet(lab.agent)
    assert len(lab.agent.renewals()) <= 1           # at most the one probe
    await lab.ctx.forget_chat(ALIVE)
    assert lab.agent.detaches() == [False]          # still cleaned up by us


async def test_each_view_has_its_own_renewal(lab) -> None:
    second = _Agent()
    lab.ctx.session.clients["lab2.kernel"] = second
    await _attach(lab, ALIVE, name=lab.view)
    await _attach(lab, ALIVE, pid=200, name="lab2.kernel")
    await _renewed(lab.agent)
    await _renewed(second)

    await _tool(lab, ALIVE, action="detach", name=lab.view)

    await _until(lambda: lab.agent.renewals()[-1] == 0)
    await _renewed(second)
    assert 0 not in second.renewals()
    await _quiet(lab.agent)


@pytest.mark.parametrize("first", ["trace_stop", "detach"])
async def test_a_trace_and_an_attach_keep_one_lease(lab, first) -> None:
    await _attach(lab, ALIVE)
    job_id = (await _trace(lab, ALIVE))["job_id"]
    steps = [lambda: _stop(lab, ALIVE, job_id),
             lambda: _tool(lab, ALIVE, action="detach")]
    if first == "detach":
        steps.reverse()

    await steps[0]()
    await _renewed(lab.agent)
    assert 0 not in lab.agent.renewals()

    await steps[1]()
    await _until(lambda: lab.agent.renewals()[-1] == 0)
    await _quiet(lab.agent)


@pytest.mark.parametrize("driver", ["watchhw", "dbgeng"])
async def test_a_trace_alone_is_renewed_while_it_runs(lab, driver) -> None:
    r = await _trace(lab, ALIVE, driver=driver)
    assert r["ok"] is True, r
    await _renewed(lab.agent)
    assert set(lab.agent.renewals()) == {45000}

    await _stop(lab, ALIVE, r["job_id"])

    await _until(lambda: lab.agent.renewals()[-1] == 0)
    await _quiet(lab.agent)


async def test_a_refused_trace_does_not_extend_a_leftover_session(lab) -> None:
    lab.agent.pid = 999
    r = await _trace(lab, ALIVE, driver="dbgeng")
    assert r["ok"] is False and r["kind"] == "busy", r
    await _quiet(lab.agent)
    assert lab.agent.renewals() == []


async def test_what_this_process_did_not_set_up_is_left_to_lapse(lab) -> None:
    lab.agent.pid = 999                             # an earlier orchestrator's
    job_id = (await _trace(lab, ALIVE))["job_id"]
    await _renewed(lab.agent, 1)

    await _stop(lab, ALIVE, job_id)

    await _quiet(lab.agent)
    assert 0 not in lab.agent.renewals()


async def test_a_failed_disarm_is_left_to_the_agent(lab) -> None:
    job_id = (await _trace(lab, ALIVE))["job_id"]
    await _renewed(lab.agent, 1)
    lab.agent.remove_error = "driver busy"
    lab.agent.watches.clear()       # even when the agent no longer lists it

    await _stop(lab, ALIVE, job_id)

    await _quiet(lab.agent)
    assert 0 not in lab.agent.renewals()


@pytest.mark.parametrize("how", ["reboot", "disconnect"])
async def test_losing_the_view_leaves_the_lease_to_run_out(lab, how) -> None:
    await _attach(lab, ALIVE)
    await _renewed(lab.agent, 1)

    if how == "reboot":
        await lab.ctx.sweep_view_state(lab.view)
    else:
        await lab.ctx.session.disconnect(lab.view)

    await _quiet(lab.agent)
    assert 0 not in lab.agent.renewals()
    assert lab.agent.detaches() == []


async def test_orchestrator_shutdown(lab) -> None:
    await _attach(lab, ALIVE)
    await _trace(lab, ALIVE)
    await _renewed(lab.agent, 1)

    await lab.ctx.sweep_script_cleanup()

    assert lab.agent.watches == set()               # traces disarmed at once
    await _quiet(lab.agent)
    assert 0 not in lab.agent.renewals()            # the agent ends the rest
    assert not [t for t in asyncio.all_tasks()
                if t.get_name().startswith("pry-debuglease-")]


async def test_renewal_follows_the_view_to_a_new_client(lab) -> None:
    await _attach(lab, ALIVE)
    await _renewed(lab.agent, 1)
    new = _Agent()
    new.pid = 100
    lab.ctx.session.clients[lab.view] = new

    await _renewed(new)


async def test_a_lost_arm_reply_is_left_to_the_agent(lab) -> None:
    """WatchHw.Add may have armed the slot: the lease is taken and not
    dropped, so that the agent removes it."""
    async def lost(**kw):
        lab.agent.watches.add(0x42)
        raise RuntimeError("DEADLINE_EXCEEDED")

    lab.agent.bp_hw_watch_add = lost

    out = await _trace(lab, ALIVE)

    await _until(lambda: lab.agent.renewals())
    await _quiet(lab.agent)
    assert 0 not in lab.agent.renewals(), (out, lab.agent.renewals())


async def test_a_memory_watch_is_not_lost_when_the_debugger_session_ends(
    lab,
) -> None:
    """The agent's lapse removes every WatchHw slot, memory_manage's too."""
    await _attach(lab, ALIVE)
    armed = json.loads(await mem_watch._handle_watch_hw(
        lab.ctx, lab.agent, pid=100, tid=0, addr=WATCH, size=4,
        access="write", slot=0xFF, preempt_ok=False, tag="", name=""))
    assert armed["ok"] is True, armed

    await _tool(lab, ALIVE, action="detach")
    await _renewed(lab.agent, 5)
    assert 0 not in lab.agent.renewals()

    # one unanswered renewal must not end it either
    lab.agent.renew_errors = 1
    await _renewed(lab.agent, 5)

    await mem_watch.handle_watch_stop_async(
        lab.ctx, module=armed["watch_id"], filter="")
    await _until(lambda: lab.agent.renewals()[-1:] == [0])
    await _quiet(lab.agent)


async def test_a_call_cancelled_under_us_does_not_end_the_renewal(lab) -> None:
    """Closing a channel (link heal, reconnect) raises CancelledError in the
    calls waiting on it, though nobody cancelled their task."""
    await _attach(lab, ALIVE)
    await _renewed(lab.agent, 1)
    real = lab.agent.debug_keep_alive
    hits: list = []

    async def closed_once(lease_ms, timeout_s=8.0):
        if not hits:
            hits.append(1)
            raise asyncio.CancelledError
        return await real(lease_ms, timeout_s)

    lab.agent.debug_keep_alive = closed_once

    await _until(lambda: hits)
    await _renewed(lab.agent)


async def test_a_detach_cancelled_under_us_still_lets_go(lab) -> None:
    await _attach(lab, DEAD)

    async def closed(kill=False):
        raise asyncio.CancelledError

    lab.agent.debug_detach = closed

    await lab.ctx.forget_chat(DEAD)

    assert _holder(lab) is None and lab.ctx._attach_leases == {}


async def test_a_trace_says_when_the_agent_may_have_given_up(
        lab, monkeypatch) -> None:
    monkeypatch.setattr(keepalive, "LEASE_MS", 50)
    job_id = (await _trace(lab, ALIVE))["job_id"]
    await _renewed(lab.agent, 2)
    lab.agent.renew_errors = 6                      # well over 50 ms

    job = at._get_job_for_tests(job_id)
    await _until(lambda: job.get("warning"))
    assert "stop it and start again" in job["warning"]


# --------------------------------------------------------------------------- #
# What the caller is told
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("driver", ["watchhw", "dbgeng"])
async def test_a_current_agent_needs_no_manual_clean_up(lab, driver) -> None:
    r = await _trace(lab, ALIVE, driver=driver)
    note = r["if_orphaned"]
    assert "45 s" in note and "bp_manage" not in note and len(note) < 100, note


@pytest.mark.parametrize("driver", ["watchhw", "dbgeng"])
async def test_an_old_agent_keeps_the_manual_instructions(lab, driver) -> None:
    lab.agent.lease_version = 0
    r = await _trace(lab, ALIVE, driver=driver)
    assert "bp_manage(action=" in r["if_orphaned"], r


async def test_status_says_when_nobody_holds_the_session(lab) -> None:
    lab.agent.pid = 999
    out = await _tool(lab, ALIVE, action="status")
    assert "45 s" in out["note"] and "detach" in out["note"], out
    await _quiet(lab.agent)
    assert lab.agent.renewals() == []               # it is not adopted

    lab.agent.lease_version = 0
    out = await _tool(lab, ALIVE, action="status")
    assert "detach" in out["note"] and "45 s" not in out["note"], out


async def test_status_of_a_held_session_has_no_note(lab) -> None:
    await _attach(lab, ALIVE)
    assert "note" not in await _tool(lab, ALIVE, action="status")
    assert "note" not in await _tool(lab, DEAD, action="status")


async def test_attach_to_another_pid_names_the_leftover_session(lab) -> None:
    lab.agent.pid = 999
    out = await _tool(lab, ALIVE, action="attach", pid=100)
    assert out["ok"] is False
    assert "pid 999" in out["hint"] and "detach" in out["hint"], out
    assert _holder(lab) is None

    out = await _attach(lab, ALIVE, pid=999)        # taking it over is fine
    await _renewed(lab.agent)


# --------------------------------------------------------------------------- #
# The RPC itself
# --------------------------------------------------------------------------- #


def test_the_fake_matches_the_real_client() -> None:
    for name in ("debug_keep_alive", "feature_version", "debug_cancel",
                 "debug_attach", "debug_detach", "bp_hw_watch_add"):
        real = inspect.signature(getattr(AgentClient, name)).parameters
        assert not set(inspect.signature(getattr(_Agent, name)).parameters) \
            - set(real), name


async def test_a_renewal_is_not_user_activity_and_never_queues() -> None:
    seen: list = []

    async def keep_alive(request, metadata=(), timeout=None):
        seen.append((request.lease_ms, timeout))
        return pb.DebugKeepAliveResponse(
            status=pb.OpStatus(ok=True), attached=True, pid=7, watchpoints=2)

    client = AgentClient("127.0.0.1", 1, "", max_inflight=1)
    client.debug = types.SimpleNamespace(KeepAlive=keep_alive)
    await client._sem.acquire()                     # long calls hold it all

    out = await asyncio.wait_for(client.debug_keep_alive(45000, timeout_s=3), 1)

    assert seen == [(45000, 3)]
    assert (out["ok"], out["attached"], out["pid"], out["watchpoints"]) == (
        True, True, 7, 2)
    assert client.recent_ops() == [] and client.last_op_ts == 0.0


async def test_an_agent_without_the_rpc_answers_none() -> None:
    async def keep_alive(request, metadata=(), timeout=None):
        raise grpc.aio.AioRpcError(
            grpc.StatusCode.UNIMPLEMENTED, grpc.aio.Metadata(),
            grpc.aio.Metadata(), details="no such method")

    client = AgentClient("127.0.0.1", 1, "")
    client.debug = types.SimpleNamespace(KeepAlive=keep_alive)
    assert await client.debug_keep_alive(45000) is None
