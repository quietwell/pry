"""proc_trace status honesty: an unknown lease is never a zero lease, the syscall slot is always
reported (disarmed when empty), and the agent's "driver stats unavailable" answer is its own
retryable kind, never classes_unavailable.

Driven through the real tool path and the fake agent (knobs: driver_stats_fail,
driver_stats_as_classes, FakeSession.lease_unknown and FakeSession.syscall).
"""
from __future__ import annotations

from pathlib import Path

from pry.config import TraceConfig
from pry.trace import models as M
from pry.trace.session import TraceSessionManager

from .fake_trace import TraceHarness
from .test_trace_verbs import call, err, finish, mk, start_session


async def test_a_running_session_with_no_reported_lease_says_unknown(tmp_path) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        try:
            sid = (await start_session(srv, classes=["proc"]))["session"]
            h.agent.sessions[sid].lease_unknown = True
            st = await call(srv, {"action": "status", "session_id": sid})
        finally:
            await finish(ctx, client)
    view = st["data"]["sessions"][0]
    assert view["lease_remaining_ms"] is None and view["lease_known"] is False
    assert "lease unknown" in st["data"]["hint"] and "not a zero lease" in st["data"]["hint"]


async def test_a_running_session_with_a_reported_lease_keeps_its_value(tmp_path) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        try:
            sid = (await start_session(srv, classes=["proc"]))["session"]
            st = await call(srv, {"action": "status", "session_id": sid})
        finally:
            await finish(ctx, client)
    view = st["data"]["sessions"][0]
    assert view["lease_remaining_ms"] == 30000 and view["lease_known"] is True


def test_a_stopped_sessions_zero_lease_is_a_real_zero() -> None:
    from pry.trace.session import _session_view
    view = _session_view({"session_id": "trc-9", "state": "stopped", "lease_remaining_ms": 0},
                         None)
    assert view["lease_remaining_ms"] == 0 and view["lease_known"] is True


async def test_status_says_the_slot_is_disarmed_when_the_agent_state_is_empty(tmp_path) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        try:
            sid = (await start_session(srv, classes=["proc"]))["session"]
            st = await call(srv, {"action": "status", "session_id": sid})
        finally:
            await finish(ctx, client)
    assert st["data"]["sessions"][0]["syscall"]["state"] == "disarmed"
    assert st["data"]["syscall"]["state"] == "disarmed"


async def test_an_armed_slot_is_reported_even_though_no_syscall_class_was_asked(tmp_path) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        try:
            sid = (await start_session(srv, classes=["proc"]))["session"]
            h.agent.sessions[sid].syscall = {"syscall_state": "armed"}
            st = await call(srv, {"action": "status", "session_id": sid})
        finally:
            await finish(ctx, client)
    session_block = st["data"]["sessions"][0]["syscall"]
    assert session_block["reported"] is True and session_block["state"] == "armed"
    assert session_block["requested"] is False
    slot = st["data"]["syscall"]
    assert slot["state"] == "armed" and slot["reported"] is True
    assert slot["armed_sessions"] == [sid]


async def test_the_status_slot_is_present_with_no_session(tmp_path) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        try:
            st = await call(srv, {"action": "status"})
        finally:
            await finish(ctx, client)
    assert st["ok"] is True
    assert st["data"]["syscall"]["state"] == "disarmed"
    assert st["data"]["syscall"]["reported"] is False
    assert st["data"]["syscall"]["session_count"] == 0


def test_the_slot_summary_reads_the_states_it_is_given() -> None:
    armed = {"session": "trc-1", "syscall": {"reported": True, "state": "armed"}}
    stopped = {"session": "trc-2", "syscall": {"reported": True, "state": "lease_expired",
                                               "refuse_reason": "logger_or_pmc_busy",
                                               "refuse_hint": "retry"}}
    assert M.syscall_slot([armed])["state"] == "armed"
    assert M.syscall_slot([armed])["armed_sessions"] == ["trc-1"]
    slot = M.syscall_slot([stopped])
    assert slot["state"] == "lease_expired" and slot["refuse_reason"] == "logger_or_pmc_busy"
    assert M.syscall_slot([{"session": "trc-3", "syscall": {"reported": False}}])["state"] == \
        M.SYSCALL_STATE_UNKNOWN


def test_an_empty_syscall_state_is_disarmed_and_an_unreported_one_is_unknown() -> None:
    assert M.session_loss({"syscall_state": ""})["syscall"]["state"] == "disarmed"
    assert M.session_loss({})["syscall"] == {"reported": False, "state": "unknown"}


# ------------------------------------------------------------ driver stats --

async def test_start_answers_driver_stats_unavailable_not_classes_unavailable(tmp_path) -> None:
    async with TraceHarness() as h:
        h.agent.driver_stats_fail = "0xC0000001"
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        try:
            body = await call(srv, {"action": "start", "target": {"pids": [4242]}})
        finally:
            await finish(ctx, client)
    assert body["ok"] is False
    assert err(body)["kind"] == "driver_stats_unavailable"
    assert err(body)["class"] == "transient" and err(body)["retryable"] is True
    assert err(body)["error"] == "driver stats unavailable: 0xC0000001"
    assert "classes_unavailable" not in str(body)
    assert "not classes_unavailable" in err(body)["hint"] or "classes were not checked" in err(body)["hint"]
    assert h.agent.sessions == {} or all(s.state != "running" for s in h.agent.sessions.values())


async def test_an_agent_that_folds_it_into_classes_still_gets_driver_stats(tmp_path) -> None:
    async with TraceHarness() as h:
        h.agent.driver_stats_fail = "0xC0000005"
        h.agent.driver_stats_as_classes = True
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        try:
            body = await call(srv, {"action": "start", "target": {"pids": [4242]}})
        finally:
            await finish(ctx, client)
    assert err(body)["kind"] == "driver_stats_unavailable" and err(body)["retryable"] is True
    assert "classes_unavailable" not in str(body)


async def test_status_answers_driver_stats_unavailable(tmp_path) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        try:
            sid = (await start_session(srv, classes=["proc"]))["session"]
            h.agent.driver_stats_fail = "0xC0000002"
            body = await call(srv, {"action": "status", "session_id": sid})
        finally:
            await finish(ctx, client)
    assert body["ok"] is False and err(body)["kind"] == "driver_stats_unavailable"
    assert err(body)["retryable"] is True


async def test_a_successful_start_with_driver_stats_in_its_answer_is_rolled_back(tmp_path) -> None:
    class StatsClient:
        """A start that arms, reports classes_unavailable and the driver-stats message."""

        def __init__(self) -> None:
            self.stopped: list[str] = []

        async def trace_start(self, **kwargs):
            return {"ok": True, "error": "driver stats unavailable: 0xC0000001",
                    "agent_kind": "", "errno_code": 0, "session_id": "trc-stats",
                    "driver_session": 1, "start_seq": 1, "adopted_existing": 0,
                    "classes_registered": [], "classes_unavailable": ["file"]}

        async def trace_stop(self, session_id, *, keep_ring=True, reason=""):
            self.stopped.append(session_id)
            return {"ok": True, "error": "", "agent_kind": ""}

        async def trace_purge(self, session_id="", *, dry_run=False):
            return {"ok": True, "error": "", "agent_kind": "", "session_ids": [session_id]}

    client = StatsClient()
    mgr = TraceSessionManager(cfg=TraceConfig(), base_dir=Path(tmp_path) / "trace",
                              client_for=lambda view: client, gate=lambda machine: None)
    res = await mgr.start(view="lab.kernel", client=client, machine="lab",
                          target={"pids": [4242]})
    assert res["ok"] is False and res["kind"] == "driver_stats_unavailable"
    assert res["class"] == "transient" and res["retryable"] is True
    assert res["rolled_back"] is True and client.stopped == ["trc-stats"]
    assert res["residue"] == []
    await mgr.shutdown()


async def test_a_genuinely_unsupported_class_is_still_classes_unavailable(tmp_path) -> None:
    async with TraceHarness() as h:
        h.agent.unavailable_classes = {"reg"}
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        try:
            body = await call(srv, {"action": "start", "target": {"pids": [4242]},
                                    "classes": ["proc", "reg"]})
        finally:
            await finish(ctx, client)
    assert err(body)["kind"] == "classes_unavailable" and body["data"]["classes_unavailable"] == ["reg"]


# -------------------------------------- the agent's capability-query wording --

CAPABILITY_ERROR = "driver capability query failed (TRACE_STATS): comm error nt=0xC0000022 gle=5"
CAPABILITY_NOTE = "driver stats unavailable (TRACE_STATS): comm error nt=0xC0000022 gle=5"


async def test_start_capability_failure_is_driver_stats_unavailable(tmp_path) -> None:
    async with TraceHarness() as h:
        h.agent.driver_stats_reply = ("unavailable", CAPABILITY_ERROR)
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        try:
            body = await call(srv, {"action": "start", "target": {"pids": [4242]}})
        finally:
            await finish(ctx, client)
    assert body["ok"] is False
    assert err(body)["kind"] == "driver_stats_unavailable"
    assert err(body)["class"] == "transient" and err(body)["retryable"] is True
    assert err(body)["error"] == CAPABILITY_ERROR
    assert "nt=0xC0000022" in err(body)["hint"] and "gle=5" in err(body)["hint"]
    assert "classes_unavailable" not in str(body)
    assert h.agent.sessions == {} or all(s.state != "running" for s in h.agent.sessions.values())


async def test_status_capability_failure_is_driver_stats_unavailable(tmp_path) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        try:
            sid = (await start_session(srv, classes=["proc"]))["session"]
            h.agent.driver_stats_reply = ("unavailable", CAPABILITY_ERROR)
            body = await call(srv, {"action": "status", "session_id": sid})
        finally:
            await finish(ctx, client)
    assert body["ok"] is False and err(body)["kind"] == "driver_stats_unavailable"
    assert err(body)["retryable"] is True and err(body)["error"] == CAPABILITY_ERROR
    assert "nt=0xC0000022" in err(body)["hint"]


async def test_the_coverage_note_is_surfaced_with_its_detail(tmp_path) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        try:
            sid = (await start_session(srv, classes=["proc"]))["session"]
            h.agent.sessions[sid].coverage_notes.append(CAPABILITY_NOTE)
            st = await call(srv, {"action": "status", "session_id": sid})
        finally:
            await finish(ctx, client)
    view = st["data"]["sessions"][0]
    assert CAPABILITY_NOTE in view["coverage_notes"]
    assert st["data"]["coverage"] == "partial"
    assert "driver stats unavailable (retryable)" in st["data"]["hint"]
    assert "nt=0xC0000022" in st["data"]["hint"] and "gle=5" in st["data"]["hint"]


def test_matching_is_case_insensitive_and_only_the_driver_wording() -> None:
    assert M.is_driver_stats_unavailable({"kind": "unavailable",
                                          "error": "Driver Capability Query Failed (TRACE_STATS): x"})
    assert M.is_driver_stats_unavailable({"kind": "driver_stats_unavailable", "error": ""})
    assert M.is_driver_stats_unavailable({"kind": "", "error": "DRIVER STATS UNAVAILABLE: 0x1"})
    assert not M.is_driver_stats_unavailable({"kind": "unavailable", "error": "comm error nt=0x1"})
    assert not M.is_driver_stats_unavailable({"kind": "classes_unavailable",
                                              "error": "reg is not provided"})
    assert not M.is_driver_stats_unavailable(None)
    assert M.driver_stats_message(CAPABILITY_NOTE)
    assert not M.driver_stats_message("coverage is partial: 2 record(s) were lost")


def test_the_hint_carries_the_agents_nt_and_gle_detail() -> None:
    hint = M.driver_stats_hint("driver capability query failed (TRACE_STATS): comm error "
                               "NT=0xC0000022 GLE=5")
    assert hint.startswith(M.DRIVER_STATS_HINT)
    assert hint.endswith("Agent detail: nt=0xC0000022, gle=5")
    assert M.driver_stats_hint("driver stats unavailable: 0xC0000001") == M.DRIVER_STATS_HINT
