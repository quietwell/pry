"""Regression tests for the debug / events / watchdog / crash-dump fixes.

The fakes here are checked against ``AgentClient``'s real method names and
parameters: a fake that offers something the real client lacks hid a driver
that could never run.
"""

from __future__ import annotations

import asyncio
import inspect
import json
import time
import types

import pytest
from test_debug_state_loop import _connect, _FakeAgentClient, _server
from test_e_1_watchdog_hygiene import _call as _wdg_call
from test_e_1_watchdog_hygiene import _flatten, _mk_ctx
from test_gap02b_crash_verbs import _Client

from pry.agent_client import AgentClient
from pry.agent_client.events import Event, EventBus
from pry.caller import CLIENT_ID
from pry.clients import ClientRegistry
from pry.config import PryConfig, TargetConfig
from pry.findings import FindingsLedger
from pry.ida_bridge import IdaBridge, IdaConfigLite
from pry.leases import LeaseManager
from pry.mcp.tools import Context
from pry.mcp.tools import dump_crash as DC
from pry.mcp.tools import events as ev_mod
from pry.mcp.tools.debug import access_trace as at
from pry.mcp.tools.follow import _auto_kick_start, _auto_kick_status
from pry.mcp.tools.target.peers import do_release_peer
from pry.ownership import OwnershipRegistry
from pry.session import Session

WATCH = 0x7FFE_0000


# --------------------------------------------------------------------------- #
# Fakes
# --------------------------------------------------------------------------- #


def _debug_event(seq, *, bp_id=7, pid=100, tid=200, address=WATCH,
                 kind="BREAKPOINT_HW"):
    """A DebugEvent exactly as ``proto_to_dict`` renders it."""
    return {"seq": seq, "kind": kind, "tid": tid, "address": address,
            "pid": pid, "bp_id": bp_id, "exception_code": 0,
            "description": "", "timestamp_unix": 0, "first_chance": False,
            "module_base": 0}


class _DbgFake:
    def __init__(self, events=(), *, endless=False, active_pid=0,
                 stop_seq=10, rip=0, code=b"", regs_error="",
                 bp_add_error="", bp_remove_reply=None, bp_remove_delay=0.0):
        self.bus = EventBus()
        self._events = list(events)
        self._endless = endless
        self.active_pid = active_pid
        self.stop_seq = stop_seq
        self.rip = rip
        self._code = code
        self._regs_error = regs_error
        self._bp_add_error = bp_add_error
        self._bp_remove_reply = bp_remove_reply or {"ok": True}
        self._bp_remove_delay = bp_remove_delay
        self.calls: list[tuple] = []

    def names(self):
        return [c[0] for c in self.calls]

    def _state(self):
        return {"active": bool(self.active_pid), "stopped": False,
                "pid": self.active_pid, "tid": 200, "seq": self.stop_seq,
                "rip": f"0x{self.rip:x}"}

    async def debug_status(self, include_context=False):
        return {"ok": True, "error": "", "state": self._state()}

    async def debug_attach(self, pid, monitor=False):
        self.calls.append(("debug_attach", pid, monitor))
        self.active_pid = pid
        return {"ok": True, "error": "", "state": self._state()}

    async def debug_detach(self, kill=False):
        self.calls.append(("debug_detach", kill))
        self.active_pid = 0
        return {"ok": True, "error": ""}

    async def bp_add(self, kind, address, slot=0, size=1, access="exec",
                     pid=0, tid=0, via_debugger=False, match_tid=0):
        if self._bp_add_error:
            raise RuntimeError(self._bp_add_error)
        self.calls.append(("bp_add", kind, via_debugger, match_tid))
        return {"bp_id": 7}

    async def bp_remove(self, bp_id):
        if self._bp_remove_delay:
            await asyncio.sleep(self._bp_remove_delay)
        self.calls.append(("bp_remove", bp_id))
        return dict(self._bp_remove_reply)

    async def debug_events(self, from_seq=0):
        for d in self._events:
            self.bus.publish(Event(kind="debug", data=d))
            yield d
        if self._endless:
            await asyncio.Event().wait()

    async def debug_regs(self, tid=0):
        if self._regs_error:
            raise RuntimeError(self._regs_error)
        return {"rdi": str(WATCH), "rax": "42"}

    async def mem_read(self, pid, address, size, space="user"):
        return self._code[:size]

    async def stack_walk(self, *, tid, max_frames=0):
        return {"kernel_frames": [], "user_frames": []}

    async def watchdog_arm(self, *args, **kwargs):
        self.calls.append(("watchdog_arm",))
        return {"ok": True}

    async def watchdog_kick(self, *args, **kwargs):
        return {"ok": True}

    async def watchdog_disarm(self, *args, **kwargs):
        self.calls.append(("watchdog_disarm",))
        return {"ok": True}


def _assert_matches_real_client(cls, skip=()):
    for name, fn in vars(cls).items():
        if name.startswith("_") or name in skip or not inspect.isfunction(fn):
            continue
        real = getattr(AgentClient, name, None)
        assert real is not None, f"AgentClient has no {name}"
        params = inspect.signature(real).parameters
        extra = [p.name for p in inspect.signature(fn).parameters.values()
                 if p.name not in params
                 and p.kind not in (p.VAR_POSITIONAL, p.VAR_KEYWORD)]
        assert not extra, f"{name}: AgentClient takes no {extra}"


class _Ctx:
    """The slice of Context the access-trace verbs reach for."""

    def __init__(self, client):
        self.cfg = types.SimpleNamespace(
            security=types.SimpleNamespace(allow_hw_bp_hook=False),
            leases=types.SimpleNamespace(attach_timeout_s=0.05))
        self.session = types.SimpleNamespace(
            require_client=lambda name="": client,
            resolve_view_name=lambda name="": name or "lab.user")
        self.leases = LeaseManager(publish_event=lambda ev: None)
        self._attach_leases: dict = {}
        self.clients = None

    def lease_holder(self, pid=100):
        return self.leases.who_holds(f"debug:lab.user:pid={pid}")


async def _start(ctx, c, *, driver="dbgeng", disasm=False, timeout_s=5,
                 owner="tests", tid=0, view="lab.user"):
    return await at.at_start(
        ctx, c=c, view=view, owner=owner, name=view, pid=100,
        address=WATCH, size=8, access="rw", tid=tid, driver=driver,
        max_hits=64, symbolize=False, disasm=disasm, stackwalk=False,
        timeout_s=timeout_s, redact_regs=False)


async def _finished(job_id, timeout=3.0):
    job = at._get_job_for_tests(job_id)
    await asyncio.wait({job["task"]}, timeout=timeout)
    assert job["task"].done(), f"job still {job['state']}"
    return job


def _status(job_id):
    return at.at_status(job_id=job_id, limit=0, offset=0,
                        verbosity="full", redact_regs=False)


@pytest.fixture(autouse=True)
def _reset():
    at._reset_for_tests()
    ev_mod._SUBS.clear()
    yield
    for job in list(at._ATJOBS.values()):
        task = job.get("task")
        if task is not None and not task.done():
            task.cancel()
    at._reset_for_tests()
    ev_mod._SUBS.clear()


# --------------------------------------------------------------------------- #
# Items 1 and 2 - access_trace
# --------------------------------------------------------------------------- #


def test_dbgeng_fake_matches_the_real_client():
    _assert_matches_real_client(_DbgFake, skip=("names",))


async def test_dbgeng_trace_records_hits_then_cleans_up():
    c = _DbgFake([
        _debug_event(11, bp_id=12345),
        _debug_event(12),
        _debug_event(13, kind="EXCEPTION"),
        _debug_event(14, pid=999),
        _debug_event(15),
    ])
    ctx = _Ctx(c)
    r = await _start(ctx, c, tid=200)
    assert r["ok"] is True, r
    assert r["bp_id"] == 7
    job = await _finished(r["job_id"])
    assert job["state"] == "ready", job.get("error")
    assert [h["seq"] for h in job["hits"]] == [12, 15]
    assert ("debug_attach", 100, True) in c.calls
    assert ("bp_add", "hw", True, 200) in c.calls
    assert c.names()[-2:] == ["bp_remove", "debug_detach"]
    assert ("debug_detach", False) in c.calls
    assert ctx.lease_holder() is None
    assert ctx._attach_leases == {}
    assert not [n for n in c.names() if n.startswith("watchdog")]


async def test_dbgeng_trace_ignores_events_from_before_the_arm():
    # bp ids are recycled: an unread event of an earlier breakpoint.
    c = _DbgFake([_debug_event(4), _debug_event(11)])
    r = await _start(_Ctx(c), c)
    job = await _finished(r["job_id"])
    assert [h["seq"] for h in job["hits"]] == [11]


async def test_dbgeng_rip_is_not_the_watched_address():
    class _Moving(_DbgFake):
        def _state(self):
            return {**super()._state(),
                    "seq": 11 if "bp_add" in self.names() else 10}

    c = _Moving([_debug_event(11), _debug_event(12)], rip=0x1400)
    r = await _start(_Ctx(c), c)
    await _finished(r["job_id"])
    first, second = _status(r["job_id"])["hits"]
    assert first["rip"] == 0x1400
    assert second["rip"] is None
    assert first["watch_address"] == second["watch_address"] == WATCH


async def test_hit_without_registers_has_no_effective_address():
    # mov [rdi], rax ending at rip, but the register read is refused.
    code = b"\x90" * 12 + b"\x48\x89\x07" + b"\xc3" * 4

    class _AtHit(_DbgFake):
        def _state(self):
            return {**super()._state(),
                    "seq": 11 if "bp_add" in self.names() else 10}

    c = _AtHit([_debug_event(11)], rip=0x1400, code=code,
               regs_error="target not stopped")
    r = await _start(_Ctx(c), c, disasm=True)
    await _finished(r["job_id"])
    hit = _status(r["job_id"])["hits"][0]
    assert hit["memop"]["base_reg"] == "rdi"
    assert hit["memop"]["effective_address"] is None


async def test_dbgeng_stop_cleans_up():
    c = _DbgFake(endless=True)
    ctx = _Ctx(c)
    r = await _start(ctx, c)
    assert r["state"] == "running" and r["bp_id"] == 7
    assert ctx.lease_holder() == "tests"
    status = _status(r["job_id"])
    assert status["bp_id"] == 7
    stop = await at.at_cancel(ctx, c=c, job_id=r["job_id"])
    assert stop["state"] == "cancelled"
    assert c.names()[-2:] == ["bp_remove", "debug_detach"]
    assert ctx.lease_holder() is None
    assert not [n for n in c.names() if n.startswith("watchdog")]


async def test_a_second_stop_does_not_interrupt_cleanup():
    c = _DbgFake(endless=True, bp_remove_delay=0.3)
    ctx = _Ctx(c)
    r = await _start(ctx, c)
    await asyncio.gather(at.at_cancel(ctx, c=c, job_id=r["job_id"]),
                         at.at_cancel(ctx, c=c, job_id=r["job_id"]))
    await _finished(r["job_id"])
    assert c.names()[-2:] == ["bp_remove", "debug_detach"]
    assert ctx.lease_holder() is None


@pytest.mark.parametrize("driver", ["dbgeng", "watchhw"])
async def test_stop_during_the_final_disarm_lets_it_finish(driver):
    removing = asyncio.Event()

    class _SlowRemove(_WatchFake):
        async def bp_remove(self, bp_id):
            removing.set()
            return await super().bp_remove(bp_id)

        async def bp_hw_watch_remove(self, watch_cookie):
            removing.set()
            await asyncio.sleep(0.3)
            return await super().bp_hw_watch_remove(watch_cookie)

        def events_stream(self, **kwargs):
            call = super().events_stream(**kwargs)

            async def _ends(_self):      # as at the end of duration_s
                await asyncio.sleep(0.2)
                raise StopAsyncIteration

            type(call).__anext__ = _ends
            return call

    c = _SlowRemove(endless=True, bp_remove_delay=0.3)
    ctx = _Ctx(c)
    ctx.cfg.security.allow_hw_bp_hook = True
    r = await _start(ctx, c, driver=driver, timeout_s=1)
    # the trace ends by itself and is disarming when the stop arrives
    await asyncio.wait_for(removing.wait(), 5)
    out = await at.at_cancel(ctx, c=c, job_id=r["job_id"])
    await _finished(r["job_id"])
    assert out["state"] in ("ready", "cancelled"), out
    if driver == "dbgeng":
        assert c.names()[-2:] == ["bp_remove", "debug_detach"]
        assert ctx.lease_holder() is None
    else:
        assert c.names()[-1] == "bp_hw_watch_remove"
        assert c.stream_cancelled


async def test_dbgeng_trace_ends_at_its_timeout_without_events():
    c = _DbgFake(endless=True)
    ctx = _Ctx(c)
    r = await _start(ctx, c, timeout_s=1)
    job = await _finished(r["job_id"])
    assert job["state"] == "ready", job.get("error")
    assert c.names()[-2:] == ["bp_remove", "debug_detach"]
    assert ctx.lease_holder() is None


async def test_dbgeng_trace_detaches_when_the_breakpoint_fails():
    c = _DbgFake(bp_add_error="no free slot")
    ctx = _Ctx(c)
    r = await _start(ctx, c)
    assert r["ok"] is False
    assert r["kind"] == "dbgeng_bp_add_failed"
    assert "no free slot" in r["error"]
    await _finished(r["job_id"])
    assert c.names()[-1] == "debug_detach"
    assert ctx.lease_holder() is None


async def test_dbgeng_trace_refuses_a_pid_another_chat_holds():
    c = _DbgFake(endless=True)
    ctx = _Ctx(c)
    await ctx.leases.acquire("debug:lab.user:pid=100", "peer-X", wait_s=0)
    r = await _start(ctx, c)
    assert r["ok"] is False
    assert r["kind"] == "busy" and r["held_by"] == "peer-X"
    assert c.calls == []
    assert ctx.lease_holder() == "peer-X"


async def test_dbgeng_trace_keeps_the_callers_own_session():
    c = _DbgFake([_debug_event(11)], active_pid=100)
    ctx = _Ctx(c)
    handle = await ctx.leases.acquire("debug:lab.user:pid=100", "tests",
                                      wait_s=0)
    ctx._attach_leases[("lab.user", 100)] = handle
    r = await _start(ctx, c)
    assert r["ok"] is True, r
    job = await _finished(r["job_id"])
    assert job["hits_so_far"] == 1
    assert c.names() == ["bp_add", "bp_remove"]
    assert ctx.lease_holder() == "tests"
    assert ("lab.user", 100) in ctx._attach_leases
    assert job.get("warning")


async def test_dbgeng_trace_leaves_another_pids_session_alone():
    c = _DbgFake(active_pid=999)
    ctx = _Ctx(c)
    r = await _start(ctx, c)
    assert r["ok"] is False and r["kind"] == "busy"
    assert c.calls == []
    assert ctx.lease_holder() is None


async def test_second_dbgeng_trace_on_a_view_is_refused():
    c = _DbgFake(endless=True)
    ctx = _Ctx(c)
    first = await _start(ctx, c)
    second = await _start(ctx, c)
    assert second["ok"] is False and second["kind"] == "busy"
    assert first["job_id"] in second["error"]
    assert c.names() == ["debug_attach", "bp_add"]
    await at.at_cancel(ctx, c=c, job_id=first["job_id"])


async def test_dbgeng_trace_does_not_detach_a_session_it_no_longer_owns():
    c = _DbgFake(endless=True)
    ctx = _Ctx(c)
    r = await _start(ctx, c)
    # What debug_manage(action='detach') does, followed by a fresh attach.
    await ctx.leases.release(ctx._attach_leases.pop(("lab.user", 100)))
    again = await ctx.leases.acquire("debug:lab.user:pid=100", "tests",
                                     wait_s=0)
    ctx._attach_leases[("lab.user", 100)] = again
    await at.at_cancel(ctx, c=c, job_id=r["job_id"])
    assert "debug_detach" not in c.names()
    assert ctx.lease_holder() == "tests"


async def test_dbgeng_cleanup_failure_is_reported():
    c = _DbgFake(bp_remove_reply={"ok": False, "error": "nope"})
    r = await _start(_Ctx(c), c)
    await _finished(r["job_id"])
    status = _status(r["job_id"])
    assert "nope" in status["disarm_error"]
    assert "bp_manage" in status["cleanup_hint"]


class _WatchFake(_DbgFake):
    """The hardware-watchpoint path."""

    def __init__(self, **kw):
        super().__init__(**kw)
        self.stream_cancelled = False

    async def bp_hw_watch_add(self, *, pid, tid=0, address, size,
                              access="write", slot=0xFF, preempt_ok=False,
                              tag=""):
        return {"ok": True, "watch_cookie": 0x42, "slot": 2,
                "hvci_fallback": False, "threads_patched": 3}

    async def bp_hw_watch_remove(self, watch_cookie):
        self.calls.append(("bp_hw_watch_remove", watch_cookie))
        return {"ok": True}

    def events_stream(self, kinds_mask=0, interval_ms=250, duration_s=0,
                      max_events=0, dangerous_ok=False):
        fake = self

        class _Call:
            def __aiter__(self):
                return self

            async def __anext__(self):
                await asyncio.Event().wait()

            def cancel(self):
                fake.stream_cancelled = True

        return _Call()


async def test_watchhw_trace_never_arms_a_watchdog():
    _assert_matches_real_client(_WatchFake, skip=("names",))
    c = _WatchFake()
    ctx = _Ctx(c)
    ctx.cfg.security.allow_hw_bp_hook = True
    r = await _start(ctx, c, driver="watchhw")
    assert r["ok"] is True and r["state"] == "running"
    assert r["watch_cookie"] == 0x42 and r["threads_patched"] == 3
    assert _status(r["job_id"])["watch_cookie"] == 0x42
    await at.at_cancel(ctx, c=c, job_id=r["job_id"])
    assert c.calls == [("bp_hw_watch_remove", 0x42)]
    assert c.stream_cancelled


async def test_an_arm_that_raises_is_the_starts_answer():
    class _Lost(_WatchFake):
        async def bp_hw_watch_add(self, **kwargs):
            raise RuntimeError("deadline exceeded")

    class _NoStatus(_DbgFake):
        async def debug_status(self, include_context=False):
            raise RuntimeError("link down")

    ctx = _Ctx(_Lost())
    ctx.cfg.security.allow_hw_bp_hook = True
    r = await _start(ctx, ctx.session.require_client(), driver="watchhw")
    assert r["ok"] is False and r["kind"] == "watchhw_arm_failed", r
    assert "bp_manage" in r["hint"]

    ctx = _Ctx(_NoStatus())
    r = await _start(ctx, ctx.session.require_client())
    assert r["ok"] is False and "link down" in r["error"], r
    assert ctx.lease_holder() is None


def test_access_trace_help_says_what_can_be_left_behind():
    text = at.ACCESS_TRACE_HELP["access_trace_start"]["one_liner"]
    assert "1000000" in text and "detach" in text


# --------------------------------------------------------------------------- #
# Item 3 - another chat's debug session
# --------------------------------------------------------------------------- #


async def _call_as(server, peer, tool, args):
    token = CLIENT_ID.set(peer)
    try:
        result = await server.call_tool(tool, args)
    finally:
        CLIENT_ID.reset(token)
    body = getattr(result, "structured_content", None)
    if body is None:
        body = json.loads(result.content[0].text)
    out: dict = {}
    for part in (body.get("data"), body.get("error")):
        if isinstance(part, dict):
            out.update(part)
    out["ok"] = body.get("ok")
    return out


async def _dbg(server, peer, **args):
    return await _call_as(server, peer, "debug_manage", args)


@pytest.mark.parametrize("args", [
    {"action": "continue"},
    {"action": "step_into"},
    {"action": "set_regs", "regs_json": '{"rax": 1}'},
    {"action": "write", "address": 0x1000, "data_hex": "90"},
    {"action": "cmd", "command": ".detach"},
    {"action": "detach"},
    {"action": "detach", "kill": True},
    {"action": "continue", "pid": 999},
    {"action": "detach", "pid": 999},
])
async def test_another_chats_session_is_refused(tmp_path, monkeypatch, args):
    ctx, server = await _server(tmp_path, monkeypatch)
    await _connect(server)
    assert (await _dbg(server, "peer-B", action="attach", pid=1111))["ok"]
    body = await _dbg(server, "peer-A", **args)
    assert body["ok"] is False, body
    assert body["kind"] == "foreign_owned", body
    assert body["owner"] == "peer-B" and body["pid"] == 1111
    state = await _dbg(server, "peer-A", action="status")
    assert state["state"]["active"] is True


async def test_force_and_the_owner_still_get_through(tmp_path, monkeypatch):
    ctx, server = await _server(tmp_path, monkeypatch)
    await _connect(server)
    await _dbg(server, "peer-B", action="attach", pid=1111)
    assert (await _dbg(server, "peer-B", action="continue"))["ok"]
    assert (await _dbg(server, "peer-A", action="threads"))["ok"]
    assert (await _dbg(server, "peer-A", action="continue", force=True))["ok"]
    assert (await _dbg(server, "peer-A", action="detach", force=True))["ok"]


async def test_without_a_lease_nothing_changes(tmp_path, monkeypatch):
    ctx, server = await _server(tmp_path, monkeypatch)
    await _connect(server)
    assert (await _dbg(server, "peer-A", action="continue"))["ok"]
    assert (await _dbg(server, "peer-A", action="detach"))["ok"]
    ctx.leases = None
    assert (await _dbg(server, "peer-A", action="detach"))["ok"]


class _TraceClient(_FakeAgentClient):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.bus = EventBus()

    async def debug_status(self, include_context=False):
        return {"ok": True, "state": {
            "active": self._session["active"],
            "pid": self._session.get("pid", 0), "seq": 1, "rip": "0x0"}}

    async def bp_add(self, kind, address, slot=0, size=1, access="exec",
                     pid=0, tid=0, via_debugger=False, match_tid=0):
        return {"bp_id": 7}

    async def bp_remove(self, bp_id):
        return {"ok": True}

    async def debug_events(self, from_seq=0):
        await asyncio.Event().wait()
        yield {}


async def test_access_trace_stop_respects_the_owner(tmp_path, monkeypatch):
    ctx, server = await _server(tmp_path, monkeypatch, _TraceClient)
    await _connect(server)
    started = await _dbg(server, "peer-B", action="access_trace_start",
                         pid=1111, address=WATCH, size=8, symbolize=False)
    assert started["ok"] is True, started
    job_id = started["job_id"]
    refused = await _dbg(server, "peer-A", action="access_trace_stop",
                         job_id=job_id)
    assert refused["ok"] is False and refused["kind"] == "foreign_owned"
    busy = await _dbg(server, "peer-A", action="continue")
    assert busy["kind"] == "foreign_owned"
    stopped = await _dbg(server, "peer-B", action="access_trace_stop",
                         job_id=job_id)
    assert stopped["state"] == "cancelled"
    assert (await _dbg(server, "peer-A", action="continue"))["ok"]


# --------------------------------------------------------------------------- #
# Item 4 - regs / set_regs
# --------------------------------------------------------------------------- #


class _RegsClient(_FakeAgentClient):
    seen: list = []

    async def debug_regs(self, tid=0):
        self.seen.append(("regs", tid))
        return {"rax": 1}

    async def debug_set_regs(self, tid=0, **kwargs):
        self.seen.append(("set_regs", tid, kwargs))
        return {"ok": True}


async def _regs_server(tmp_path, monkeypatch):
    _RegsClient.seen = []
    ctx, server = await _server(tmp_path, monkeypatch, _RegsClient)
    await _connect(server)
    return server


async def test_regs_and_set_regs_forward_tid(tmp_path, monkeypatch):
    _assert_matches_real_client(_RegsClient)
    server = await _regs_server(tmp_path, monkeypatch)
    await _dbg(server, "peer-A", action="regs", tid=5678)
    await _dbg(server, "peer-A", action="set_regs", tid=5678,
               regs_json='{"rax": 1}')
    assert _RegsClient.seen == [("regs", 5678),
                                ("set_regs", 5678, {"rax": 1})]


async def test_set_regs_takes_any_case_and_hex_strings(tmp_path, monkeypatch):
    server = await _regs_server(tmp_path, monkeypatch)
    body = await _dbg(server, "peer-A", action="set_regs",
                      regs_json='{"RIP": "0x10", "Rax": "5", "DR7": 0}')
    assert body["ok"] is True, body
    assert _RegsClient.seen == [("set_regs", 0,
                                 {"rip": 16, "rax": 5, "dr7": 0})]


@pytest.mark.parametrize("regs_json, mentions", [
    ('{"eax": 5, "RIP": "0x10"}', "eax"),
    ('{"gs_base": 1}', "gs_base"),
    ('{"rax": "zz"}', "rax"),
    ('{"rax": null}', "rax"),
    ('{"rax": 1.5}', "rax"),
    ('{"rax": 1, "RAX": 2}', "rax"),
    ("", "regs_json"),
    ("{}", "regs_json"),
    ("[1]", "regs_json"),
    ("{rax: 1", "regs_json"),
])
async def test_set_regs_refuses_what_it_cannot_apply(
        tmp_path, monkeypatch, regs_json, mentions):
    server = await _regs_server(tmp_path, monkeypatch)
    body = await _dbg(server, "peer-A", action="set_regs",
                      regs_json=regs_json)
    assert body["ok"] is False and body["kind"] == "bad_arg", body
    assert mentions in json.dumps(body)
    assert _RegsClient.seen == []


# --------------------------------------------------------------------------- #
# Item 5 - event_manage
# --------------------------------------------------------------------------- #


async def _events_server(tmp_path, monkeypatch, client_cls=_FakeAgentClient):
    ctx, server = await _server(tmp_path, monkeypatch, client_cls)
    await _connect(server)
    return ctx, server


def _sub(events, **extra):
    state = {"id": "ev9000", "events": events, "task": None,
             "kinds_mask": 6, "dropped_total": 0, "gap": False,
             "last_seq": events[-1]["seq"] if events else 0, "target": ""}
    state.update(extra)
    ev_mod._SUBS["ev9000"] = state
    return state


async def _poll(server, **args):
    return await _call_as(server, "peer-A", "event_manage",
                          {"action": "poll", "subscription_id": "ev9000",
                           **args})


async def test_poll_delivers_every_buffered_event(tmp_path, monkeypatch):
    ctx, server = await _events_server(tmp_path, monkeypatch)
    _sub([{"seq": i} for i in range(1, 26)])
    got, since = [], 0
    for _ in range(10):
        r = await _poll(server, since_seq=since, limit=10)
        got += [e["seq"] for e in r["events"]]
        since = r["last_seq"]
        assert r["newest_seq"] == 25
        assert r["has_more"] is (since < 25)
        assert r["remaining"] == 25 - since
        if not r["has_more"]:
            break
    assert got == list(range(1, 26))
    empty = await _poll(server, since_seq=25)
    assert empty["events"] == [] and empty["last_seq"] == 25


async def test_poll_reports_a_gap_for_evicted_events(tmp_path, monkeypatch):
    class _Streaming(_FakeAgentClient):
        def events_stream(self, kinds_mask=0, interval_ms=250, duration_s=0,
                          max_events=0, dangerous_ok=False):
            async def gen():
                yield types.SimpleNamespace(dropped=0, done=False, events=[
                    types.SimpleNamespace(seq=i, kind=1, pid=1, parent_pid=0,
                                          tid=1, image="", dropped=False)
                    for i in range(1, 9)])
            return gen()

    ctx, server = await _events_server(tmp_path, monkeypatch, _Streaming)
    ctx.cfg.security.allow_event_stream = True
    monkeypatch.setattr(ev_mod, "_SUB_CAP", 3)
    sub = await _call_as(server, "peer-A", "event_manage",
                         {"action": "subscribe", "kinds_mask": 6})
    state = ev_mod._SUBS[sub["subscription_id"]]
    await asyncio.wait_for(state["task"], 2)
    assert state["evicted_seq"] == 5
    ev_mod._SUBS["ev9000"] = state
    state["gap"] = False  # the ring alone must still tell
    assert (await _poll(server, since_seq=2))["gap"] is True
    assert (await _poll(server, since_seq=5))["gap"] is False


class _EtwClient(_FakeAgentClient):
    etw = object()      # the service stub the verbs check for
    buffered = 0        # what the last drain left in the ring

    async def etw_tail(self, session_name, since_seq=0, limit=0):
        have = [{"seq": s, "pid": 1} for s in range(since_seq + 1, 6)]
        rows = have[:limit or None]
        type(self).buffered = len(have) - len(rows)
        return {"ok": True, "error": "", "events": rows,
                "last_seq": rows[-1]["seq"] if rows else 0, "dropped": 0}

    async def etw_events(self, session_name, max_events=0, timeout_ms=0):
        rows = [{"seq": s, "pid": 1} for s in range(1, (max_events or 256) + 1)]
        return {"ok": True, "error": "", "events": rows,
                "last_seq": rows[-1]["seq"], "dropped": 0}

    async def etw_stats(self, session_name):
        return {"ok": True, "error": "", "ring_used": self.buffered}


async def test_etw_drains_keep_the_cursor_and_admit_loss(
        tmp_path, monkeypatch):
    _assert_matches_real_client(_EtwClient)
    ctx, server = await _events_server(tmp_path, monkeypatch, _EtwClient)

    async def call(**args):
        return await _call_as(server, "peer-A", "event_manage",
                              {"etw_session_name": "s", **args})

    empty = await call(action="etw_tail", etw_since_seq=5)
    assert empty["events"] == [] and empty["last_seq"] == 5
    assert "limit_reached" not in empty and empty["has_more"] is False
    full = await call(action="etw_tail", etw_limit=2)
    assert full["last_seq"] == 2 and full["limit_reached"] is True
    assert full["has_more"] is True and full["ring_used"] == 3
    short = await call(action="etw_tail", etw_limit=50)
    assert "limit_reached" not in short and short["has_more"] is False
    pulled = await call(action="etw_events", etw_max_events=3)
    assert pulled["limit_reached"] is True
    # right for both agents: a current one keeps the rest, an older one not
    note = pulled["limit_note"]
    assert "stay buffered" in note and "older agent" in note

    async def no_stats(self, session_name):
        raise RuntimeError("stats unavailable")

    monkeypatch.setattr(_EtwClient, "etw_stats", no_stats)
    blind = await call(action="etw_tail", etw_limit=2)
    assert blind["limit_reached"] is True and "has_more" not in blind


# --------------------------------------------------------------------------- #
# Item 6 - disarming crash dumps
# --------------------------------------------------------------------------- #

_KEY = DC._key_for("target.exe")
_ROOT = DC._LOCALDUMPS


def _dump_ctx():
    return types.SimpleNamespace(
        _crash_arm={},
        session=types.SimpleNamespace(
            resolve_view_name=lambda name="": name or "lab.user"))


async def _arm(ctx, reg, image="target.exe"):
    return json.loads(await DC.do_arm(ctx, reg, image=image))


async def _disarm(ctx, reg, image="target.exe", **kw):
    return json.loads(await DC.do_disarm(ctx, reg, image=image, **kw))


def test_registry_fake_matches_the_real_client():
    _assert_matches_real_client(_Client, skip=("names", "sets"))


async def test_disarm_restores_the_operators_values_and_types():
    reg = _Client()
    reg.put(_KEY, "DumpFolder", 1, DC._sz(r"D:\operator"))   # REG_SZ
    reg.put(_KEY, "DumpCount", 4, DC._u32(50))
    before = reg.values(_KEY)
    ctx = _dump_ctx()
    assert (await _arm(ctx, reg))["prior"]["dump_count"] == 50
    out = await _disarm(ctx, reg)
    assert out["ok"] is True, out
    assert reg.values(_KEY) == before          # DumpType gone, types intact
    assert out["removed"] == ["DumpType"]


async def test_arm_refuses_when_the_prior_state_cannot_be_read():
    for denied in ("Enum", "Get"):
        reg = _Client()
        reg.put(_KEY, "DumpCount", 4, DC._u32(50))
        reg.denied.add(denied)
        ctx = _dump_ctx()
        out = await _arm(ctx, reg)
        assert out["ok"] is False and out["kind"] == "read_failed", out
        assert "reg_set" not in reg.names()
        assert ctx._crash_arm == {}


@pytest.mark.parametrize("denied", ["Delete", "Set", "Enum"])
async def test_a_refused_restore_can_be_retried(denied):
    reg = _Client()
    if denied == "Set":
        reg.put(_KEY, "DumpCount", 4, DC._u32(50))
    before = reg.values(_KEY)
    ctx = _dump_ctx()
    await _arm(ctx, reg)
    reg.denied.add(denied)
    out = await _disarm(ctx, reg)
    assert out["ok"] is False and out["kind"] == "write_failed", out
    reg.denied.clear()
    assert (await _disarm(ctx, reg))["ok"] is True
    assert reg.values(_KEY) == before


async def test_disarm_removes_the_parent_only_when_arm_created_it():
    reg, ctx = _Client(), _dump_ctx()
    await _arm(ctx, reg, "a.exe")
    await _arm(ctx, reg, "b.exe")
    await _disarm(ctx, reg, "a.exe")
    assert reg.values(_ROOT) is not None       # b.exe is still armed
    await _disarm(ctx, reg, "b.exe")
    # an empty LocalDumps key would leave dumps on for every process
    assert reg.values(_ROOT) is None

    reg, ctx = _Client(), _dump_ctx()
    reg.create(_ROOT)
    await _arm(ctx, reg)
    await _disarm(ctx, reg)
    assert reg.values(_ROOT) == {} and reg.values(_KEY) is None


async def test_disarm_keeps_settings_added_after_the_arm():
    reg, ctx = _Client(), _dump_ctx()
    await _arm(ctx, reg)
    reg.put(_KEY, "CustomDumpFlags", 4, DC._u32(1))
    out = await _disarm(ctx, reg)
    assert out["ok"] is True
    assert reg.values(_KEY) == {"CustomDumpFlags": (4, DC._u32(1))}


async def test_rearm_keeps_the_original_prior_state():
    reg, ctx = _Client(), _dump_ctx()
    reg.put(_KEY, "DumpCount", 4, DC._u32(50))
    before = reg.values(_KEY)
    await _arm(ctx, reg)
    await _arm(ctx, reg)
    assert (await _disarm(ctx, reg))["ok"] is True
    assert reg.values(_KEY) == before


async def test_disarm_resolves_the_image_from_a_pid():
    reg, ctx = _Client(), _dump_ctx()
    await _arm(ctx, reg)
    out = await _disarm(ctx, reg, "", pid=7312)
    assert out["ok"] is True and out["image"] == "target.exe"


# --------------------------------------------------------------------------- #
# Item 7 - a refused arm leaves the watchdog alone
# --------------------------------------------------------------------------- #


async def _wdg(server, **args):
    return _flatten(await _wdg_call(server, "watchdog_manage",
                                    {"name": "kernel", **args}))


async def test_refused_rearm_leaves_the_armed_watchdog(tmp_path):
    ctx, server, fake = await _mk_ctx(tmp_path)
    await _wdg(server, action="arm", id=5, unsafe_without_kicker=True)
    slot = dict(fake.armed_ids[5])

    hit = await _wdg(server, action="arm", id=5, deadline_ms=9000)
    assert hit["kind"] == "watchdog_collision"
    assert "replace=true" in hit["hint"] and "auto_kick" in hit["hint"]

    out = await _wdg(server, action="arm", id=5, replace=True,
                     deadline_ms=9000)
    assert out["kind"] == "watchdog_no_kicker", out
    assert fake.armed_ids[5] == slot
    assert await ctx.ownership.owner_of("watchdog:kernel", "5") == "peer-E"


async def test_the_collision_hint_works(tmp_path):
    ctx, server, fake = await _mk_ctx(tmp_path)
    fake.armed_ids[5] = {"id": 5, "deadline_ms": 1000}
    out = await _wdg(server, action="auto_kick", id=5, replace=True,
                     deadline_ms=9000, interval_ms=4000)
    try:
        assert out["ok"] is True, out
        # with that kicker running, the hint is to reset or restart it
        hit = await _wdg(server, action="arm", id=5)
        assert hit["kind"] == "watchdog_collision"
        assert "auto_stop" in hit["hint"]
        again = await _wdg(server, action="arm", id=5, replace=True)
        assert again["ok"] is True, again
    finally:
        await _wdg(server, action="auto_stop", id=5)


async def test_a_dead_kicker_does_not_count(tmp_path):
    ctx, server, fake = await _mk_ctx(tmp_path)
    task = asyncio.create_task(asyncio.sleep(0))
    await task
    ctx._auto_kicks["kernel:5"] = {"id": 5, "task": task, "stopped": True}
    out = await _wdg(server, action="arm", id=5)
    assert out["kind"] == "watchdog_no_kicker"
    assert 5 not in fake.armed_ids


# --------------------------------------------------------------------------- #
# Reboot, disconnect, peer release and shutdown let go of debug state
# --------------------------------------------------------------------------- #


def _bare_ctx(tmp_path):
    """A real Context and Session without building the MCP server."""
    cfg = PryConfig()
    cfg.security.authorized_targets = ["127.0.0.0/8"]
    cfg.target = TargetConfig(host="127.0.0.1", port=1)
    cfg.artifacts.dir = str(tmp_path)
    cfg.leases.attach_timeout_s = 0.05
    cfg.security.allow_hw_bp_hook = True
    return Context(
        cfg=cfg, session=Session(cfg),
        ledger=FindingsLedger(tmp_path / "findings.db"),
        bridge=IdaBridge(IdaConfigLite.from_config(cfg.ida), tmp_path),
        clients=ClientRegistry(),
        leases=LeaseManager(publish_event=lambda ev: None),
        ownership=OwnershipRegistry())


async def _hold_attach(ctx, owner, view="lab.user", pid=4):
    """What ``debug_manage(action='attach')`` leaves behind."""
    await ctx.clients.register(owner)
    handle = await ctx.leases.acquire(
        f"debug:{view}:pid={pid}", owner, wait_s=0)
    ctx._attach_leases[(view, pid)] = handle
    await ctx.clients.held_attach_add(owner, view, pid)


async def _held(ctx, owner):
    return (await ctx.clients.get(owner)).held_attach


class _Closable(_DbgFake):
    async def close(self):
        self.calls.append(("close",))


_CLEANUP = {"bp_remove", "debug_detach", "bp_hw_watch_remove"}


async def test_sweep_releases_the_views_attach_leases(tmp_path):
    ctx = _bare_ctx(tmp_path)
    await _hold_attach(ctx, "peer-B")
    await _hold_attach(ctx, "peer-B", "box.user", 5)
    swept = await ctx.sweep_view_state("lab.user")
    assert swept["attach_leases"] == ["lab.user:4"]
    assert list(ctx.leases.snapshot()) == ["debug:box.user:pid=5"]
    assert await _held(ctx, "peer-B") == {("box.user", 5)}


@pytest.mark.parametrize("driver", ["dbgeng", "watchhw"])
async def test_sweep_ends_traces_without_calling_the_dead_session(
        tmp_path, driver):
    ctx = _bare_ctx(tmp_path)
    await ctx.clients.register("tests")
    c = _WatchFake(endless=True)
    r = await _start(ctx, c, driver=driver)
    swept = await ctx.sweep_view_state("lab.user")
    job = at._get_job_for_tests(r["job_id"])
    assert job["task"].done() and job["state"] == "cancelled"
    assert swept["access_traces"] == [r["job_id"]]
    assert "reboot" in _status(r["job_id"])["ended_by"]
    assert not _CLEANUP & set(c.names())
    assert ctx.leases.snapshot() == {}
    assert not await _held(ctx, "tests")
    assert driver == "dbgeng" or c.stream_cancelled


@pytest.mark.parametrize("teardown", ["disconnect", "release_by_owner"])
async def test_releasing_a_view_disarms_before_its_client_closes(
        tmp_path, teardown):
    ctx = _bare_ctx(tmp_path)
    c = _Closable(endless=True)
    ctx.session.clients["lab.user"] = c
    ctx.session.refs["lab.user"] = {"peer-B": 1}
    await _hold_attach(ctx, "peer-B")            # a plain attach, pid 4
    await _start(ctx, c, owner="peer-B")         # a trace, pid 100
    if teardown == "disconnect":
        await ctx.session.disconnect("lab.user")
    else:
        await ctx.session.release_by_owner("peer-B")
    assert c.names()[-3:] == ["bp_remove", "debug_detach", "close"]
    assert ctx.leases.snapshot() == {}
    assert not await _held(ctx, "peer-B")


async def test_releasing_a_view_without_traces_still_releases(tmp_path):
    ctx = _bare_ctx(tmp_path)
    ctx.session.clients["lab.user"] = _Closable()
    await _hold_attach(ctx, "peer-B")
    await ctx.session.disconnect("lab.user")
    await asyncio.sleep(0.05)
    assert ctx.leases.snapshot() == {}
    assert not await _held(ctx, "peer-B")


async def test_release_peer_ends_its_dbgeng_trace(tmp_path):
    ctx = _bare_ctx(tmp_path)
    await ctx.clients.register("peer-B")
    c = _DbgFake(endless=True)
    r = await _start(ctx, c, owner="peer-B")
    await do_release_peer(ctx, peer_id="peer-B", force=True)
    job = await _finished(r["job_id"])
    assert c.names()[-2:] == ["bp_remove", "debug_detach"]
    assert job["ended_by"] == "peer released"
    assert ctx._attach_leases == {} and not await _held(ctx, "peer-B")


async def test_losing_the_lease_ends_a_dbgeng_trace(tmp_path):
    """The lease can go without release_peer: the idle reaper frees it."""
    ctx = _bare_ctx(tmp_path)
    await ctx.clients.register("peer-B")
    c = _DbgFake(endless=True)
    r = await _start(ctx, c, owner="peer-B")
    await ctx.leases.release_by_owner("peer-B")
    job = await _finished(r["job_id"])
    assert c.names()[-2:] == ["bp_remove", "debug_detach"]
    assert "released" in job["warning"]


async def test_drop_debug_state_by_owner(tmp_path):
    ctx = _bare_ctx(tmp_path)
    await _hold_attach(ctx, "peer-B")
    await _hold_attach(ctx, "peer-C", pid=5)
    c = _WatchFake()
    r = await _start(ctx, c, owner="peer-B", driver="watchhw")
    out = await ctx.drop_debug_state(owner="peer-B", reason="peer released")
    assert out["access_traces"] == [r["job_id"]]
    assert c.names()[-1] == "bp_hw_watch_remove"
    assert list(ctx.leases.snapshot()) == ["debug:lab.user:pid=5"]


async def test_shutdown_stops_running_traces(tmp_path):
    ctx = _bare_ctx(tmp_path)
    a, b = _DbgFake(endless=True), _WatchFake()
    r1 = await _start(ctx, a)
    r2 = await _start(ctx, b, driver="watchhw", view="lab.kernel")
    await ctx.sweep_script_cleanup("lab.user")       # a per-view sweep
    assert at._get_job_for_tests(r1["job_id"])["state"] == "running"
    await ctx.sweep_script_cleanup()                 # the shutdown path
    assert a.names()[-2:] == ["bp_remove", "debug_detach"]
    assert b.names()[-1] == "bp_hw_watch_remove"
    assert at._get_job_for_tests(r2["job_id"])["state"] == "cancelled"


async def test_shutdown_does_not_wait_for_a_hung_target(tmp_path):
    ctx = _bare_ctx(tmp_path)
    c = _DbgFake(endless=True, bp_remove_delay=60)
    r = await _start(ctx, c)
    started = time.monotonic()
    await ctx.drop_debug_state(reason="orchestrator shutdown", budget_s=0.2)
    assert time.monotonic() - started < 2
    task = at._get_job_for_tests(r["job_id"])["task"]
    task.cancel()
    await asyncio.wait({task})


# --------------------------------------------------------------------------- #
# Auto-kickers must not outlive their watchdog
# --------------------------------------------------------------------------- #

_BOOT = 1_700_000_000_000
# what the agent really answers for an id the driver does not hold
_KICK_NOT_FOUND = "WATCHDOG_KICK nt=0xc0000225"


class _KickFake:
    def __init__(self, boot=_BOOT, kick_error="", agent="i-1"):
        self.boot, self.kick_error = boot, kick_error
        self.agent_id = agent
        self.kicks = 0

    async def status(self):
        return {"ok": True, "boot_epoch_ms": self.boot,
                "agent_instance_id": self.agent_id,
                "driver_state": "DRIVER_SERVICE"}

    async def watchdog_arm(self, wid, deadline_ms, *, bugcheck_code=0,
                           flags=0, cookie=0, label=""):
        return {"ok": True, "id": wid}

    async def watchdog_kick(self, wid, *, deadline_ms=0, cookie=0):
        self.kicks += 1
        if self.kick_error:
            return {"ok": False, "error": self.kick_error, "id": wid}
        return {"ok": True, "id": wid}


def _note_boot(ctx, view, boot, inst="i-2"):
    ctx.session.note_boot_identity(
        view, {"boot_epoch_ms": boot, "agent_instance_id": inst})


async def _kicker(ctx, c, view="lab.kernel", wid=1):
    ctx.session.clients[view] = c
    r = await _auto_kick_start(
        ctx, c, view, wid, deadline_ms=400, interval_ms=100,
        bugcheck_code=0, cookie=0, label="", replace=False)
    assert r["ok"] is True, r
    return ctx._auto_kicks[f"{view}:{wid}"]


async def _kill_kickers(ctx):
    tasks = [s["task"] for s in ctx._auto_kicks.values()]
    for task in tasks:
        task.cancel()
    await asyncio.wait(tasks) if tasks else None


def test_kick_fake_matches_the_real_client():
    _assert_matches_real_client(_KickFake)


async def test_kicker_stops_on_the_agents_not_found(tmp_path):
    ctx = _bare_ctx(tmp_path)
    state = await _kicker(ctx, _KickFake(kick_error=_KICK_NOT_FOUND))
    await asyncio.sleep(0.35)
    assert state["task"].done()
    row = _auto_kick_status(ctx)["auto_kickers"][0]
    assert row["stopped"] is True
    assert row["stopped_reason"] == "watchdog_not_found"
    assert row["last_error"] == _KICK_NOT_FOUND


async def test_kicker_stops_when_the_target_rebooted(tmp_path):
    ctx = _bare_ctx(tmp_path)
    c = _KickFake(kick_error="driver not loaded")
    state = await _kicker(ctx, c)
    _note_boot(ctx, "lab.kernel", _BOOT + 60_000)
    await asyncio.sleep(0.35)
    assert state["stopped_reason"] == "target_rebooted"
    assert c.kicks == 0


async def test_kicker_survives_an_agent_restart_and_a_reconnect(tmp_path):
    ctx = _bare_ctx(tmp_path)
    _note_boot(ctx, "lab.kernel", _BOOT - 60_000)    # not polled since a boot
    old, new = _KickFake(), _KickFake()
    state = await _kicker(ctx, old)
    await asyncio.sleep(0.25)
    assert old.kicks and not state.get("stopped")
    _note_boot(ctx, "lab.kernel", _BOOT + 900, "i-2")    # same boot
    ctx.session.clients["lab.kernel"] = new
    await asyncio.sleep(0.25)
    assert new.kicks and not state.get("stopped")
    await _kill_kickers(ctx)


async def test_kicker_survives_a_clock_step(tmp_path):
    ctx = _bare_ctx(tmp_path)
    _note_boot(ctx, "lab.kernel", _BOOT, "i-1")
    _note_boot(ctx, "lab.user", _BOOT, "u-1")
    ctx.session.clients["lab.user"] = _KickFake(agent="u-1")
    state = await _kicker(ctx, _KickFake())
    for view, agent in (("lab.kernel", "i-1"), ("lab.user", "u-1")):
        _note_boot(ctx, view, _BOOT + 60_000, agent)    # same agents
        swept = await ctx.sweep_view_state(view)
        assert swept["auto_kicks"] == [], view
    await asyncio.sleep(0.25)
    assert not state.get("stopped") and not state["task"].done()
    await _kill_kickers(ctx)


async def test_sweeping_a_sibling_view_drops_the_rebooted_kickers(tmp_path):
    ctx = _bare_ctx(tmp_path)
    await _kicker(ctx, _KickFake())
    await _kicker(ctx, _KickFake(), "box.kernel")
    _note_boot(ctx, "lab.user", _BOOT + 60_000)
    swept = await ctx.sweep_view_state("lab.user")
    assert swept["auto_kicks"] == ["lab.kernel:1"]
    assert list(ctx._auto_kicks) == ["box.kernel:1"]
    await _kill_kickers(ctx)


async def test_sweeping_the_kickers_own_view_after_a_reboot(tmp_path):
    ctx = _bare_ctx(tmp_path)
    await _kicker(ctx, _KickFake())
    _note_boot(ctx, "lab.kernel", _BOOT + 60_000)
    swept = await ctx.sweep_view_state("lab.kernel")
    assert swept["auto_kicks"] == ["lab.kernel:1"]
    assert ctx._auto_kicks == {}


async def test_sweep_keeps_a_kicker_whose_watchdog_is_still_armed(tmp_path):
    ctx = _bare_ctx(tmp_path)
    state = await _kicker(ctx, _KickFake())
    _note_boot(ctx, "lab.kernel", _BOOT + 900, "i-2")    # agent restart
    swept = await ctx.sweep_view_state("lab.kernel")
    assert swept["auto_kicks"] == []
    assert swept["auto_kicks_kept"] == ["lab.kernel:1"]
    assert not state["task"].done()
    await _kill_kickers(ctx)


async def test_sweep_without_a_boot_identity_drops_only_its_own_view(tmp_path):
    ctx = _bare_ctx(tmp_path)
    await _kicker(ctx, _KickFake(boot=0))              # pre-v14 agent
    await _kicker(ctx, _KickFake(boot=0), "lab.user")
    swept = await ctx.sweep_view_state("lab.kernel")
    assert swept["auto_kicks"] == ["lab.kernel:1"]
    await _kill_kickers(ctx)


async def test_tool_keys_the_kicker_on_the_resolved_view(tmp_path):
    ctx, server, fake = await _mk_ctx(tmp_path)
    out = await _wdg(server, action="auto_kick", id=3, name="")
    assert out["ok"] is True, out
    assert [k.endswith(".kernel:3") or k == "kernel:3"
            for k in ctx._auto_kicks] == [True]
    await _kill_kickers(ctx)


async def test_disarm_on_disconnect_can_still_reach_the_sibling_view(tmp_path):
    """The session cuts ``client.fallback`` before it closes the client; a
    call the sibling view serves must still get there while disarming."""
    seen = []

    class _Routed(_Closable):
        fallback = "sibling"

        async def bp_remove(self, bp_id):
            seen.append(self.fallback)
            return await super().bp_remove(bp_id)

    ctx = _bare_ctx(tmp_path)
    c = _Routed(endless=True)
    ctx.session.clients["lab.user"] = c
    await _start(ctx, c)
    await ctx.session.disconnect("lab.user")
    assert seen == ["sibling"] and c.fallback is None


# ------------------------------------------ one debugger behind two views --

@pytest.mark.parametrize("first,second", [("user", "kernel"),
                                          ("kernel", "user"), ("user", "user")])
async def test_the_views_of_a_machine_share_one_session(
        tmp_path, monkeypatch, first, second):
    """The usermode agent has no debugger, so '.user' debug calls run on the
    kernel agent: its lease has to protect the session from either name."""
    ctx, server = await _server(tmp_path, monkeypatch)
    await _connect(server)
    (view, kern), = ctx.session.clients.items()
    user_view = view.replace(".kernel", ".user")
    user = type(kern)("127.0.0.1", 2, "", 1000)
    ctx.session.clients[user_view] = user
    user.fallback, kern.fallback = kern, user
    user.auto_fallback = kern.auto_fallback = True
    names = {"user": user_view, "kernel": view}
    assert ctx.debug_host_view(user_view) == view == ctx.debug_host_view(view)

    assert (await _dbg(server, "peer-B", action="attach", pid=1111,
                       name=names[first]))["ok"]
    assert kern._session["active"] and not user._session["active"]
    for action in ("detach", "continue"):
        body = await _dbg(server, "peer-A", action=action, name=names[second])
        assert body["kind"] == "foreign_owned", body
    assert (await _dbg(server, "peer-B", action="detach",
                       name=names[second]))["ok"]
    assert ctx.leases.snapshot() == {} and ctx._attach_leases == {}


async def test_a_lone_user_view_hosts_itself(tmp_path, monkeypatch):
    ctx, server = await _server(tmp_path, monkeypatch)
    await _connect(server)
    (view, client), = ctx.session.clients.items()
    ctx.session.clients = {"m.user": client}
    assert ctx.debug_host_view("m.user") == "m.user"
    assert ctx.debug_host_view("gone.user") == "gone.user"
