"""proc_trace: the driver block (IRQL skips, lock fallbacks, ring, proc variant, class masks).

The newer TraceSessionStatus fields are read defensively, so these run whether or not
the proto has them yet. The end-to-end cases inject the fields into the status dicts the
client returns (the fake agent only sets them once the generated proto carries them).
"""
from __future__ import annotations

import pytest

from pry.generated import pry_pb2 as pb
from pry.trace import models as M

from .fake_trace import TraceHarness, ev
from .test_trace_verbs import call, finish, mk, start_session

PROTO_HAS_DRIVER_FIELDS = "irql_skips" in pb.TraceSessionStatus.DESCRIPTOR.fields_by_name
FILE_BIT = 1 << 4
REG_BIT = 1 << 5
HANDLE_BIT = 1 << 6
PROC_BIT = 1 << 1
IRQL_WARNING = "WARN: driver hooks ran above APC_LEVEL: events lost"


def inject_driver(client, fields: dict) -> None:
    """Add driver fields to every session dict the client's Status returns."""
    original = client.trace_status

    async def with_driver(session_id: str = "") -> dict:
        res = await original(session_id)
        for s in res.get("sessions") or []:
            s.update(fields)
        return res

    client.trace_status = with_driver


# ----------------------------------------------------------------- decoders --

def test_class_masks_decode_bit_c_to_class_c() -> None:
    assert M.decode_class_mask(FILE_BIT | HANDLE_BIT) == ["file", "handle"]
    assert M.decode_class_mask(0) == []
    assert M.decode_class_mask(1 << 9) == ["meta"]
    assert M.decode_class_mask("not a mask") == []
    assert M.decode_class_mask(PROC_BIT) == ["proc"]


def test_a_status_without_driver_fields_is_not_reported() -> None:
    block = M.driver_block({"session_id": "trc-1", "state": "running"})
    assert block == {"reported": False, "notes": []}
    assert M.session_loss({"session_id": "trc-1"})["driver"] == {"reported": False, "notes": []}


def test_driver_block_decodes_names_masks_ring_and_variant() -> None:
    block = M.driver_block({
        "state": "stopped", "classes_registered": ["proc", "file", "reg"],
        "irql_skips": 0, "locked_fallbacks": 4, "proc_variant": 1,
        "supported_class_mask": PROC_BIT | FILE_BIT | REG_BIT | HANDLE_BIT,
        "active_informer_mask": FILE_BIT | REG_BIT,
        "informer_partial_mask": FILE_BIT,
        "ring_dropped_records": 5, "ring_dropped_bytes": 300, "ring_capacity": 16384,
        "ring_used": 12,
    })
    assert block["reported"] is True and block["irql_skips"] == 0
    assert block["locked_fallbacks"] == 4
    assert block["proc_variant"] == {"code": 1, "name": "Ex"}
    assert block["supported_classes"] == ["proc", "file", "reg", "handle"]
    assert block["active_informers"] == ["file", "reg"]
    assert block["informer_partial"] == ["file"]
    assert block["ring"] == {"dropped_records": 5, "dropped_bytes": 300, "capacity": 16384,
                             "used": 12}
    assert block["notes"] == []


@pytest.mark.parametrize("code, name", [(0, "none"), (2, "classic"), (7, "unknown(7)")])
def test_proc_variant_names(code, name) -> None:
    assert M.driver_block({"proc_variant": code})["proc_variant"] == {"code": code, "name": name}


def test_no_process_notify_variant_is_noted_only_while_running() -> None:
    running = M.driver_block({"state": "running", "proc_variant": 0})
    stopped = M.driver_block({"state": "stopped", "proc_variant": 0})
    assert any("proc_variant 0" in n for n in running["notes"])
    assert stopped["notes"] == []


def test_partial_informers_are_only_those_the_session_registered() -> None:
    registered = M.driver_block({"classes_registered": ["reg"],
                                 "informer_partial_mask": FILE_BIT})
    assert registered["informer_partial"] == []                   # the driver-wide mask
    session = M.session_loss({"classes_registered": ["file", "reg"],
                              "informer_partial_mask": FILE_BIT})
    assert session["coverage_notes"] == ["driver reports partial coverage for: file"]


def test_irql_skips_put_the_warning_first_in_the_coverage_notes() -> None:
    loss = M.session_loss({"irql_skips": 2, "coverage_notes": ["a note from the agent"]})
    assert loss["coverage_notes"][0] == IRQL_WARNING
    assert "a note from the agent" in loss["coverage_notes"]
    status, limits = M.coverage_status("complete", loss=loss)
    assert status == "partial" and "coverage_notes" in limits
    assert M.session_loss({"irql_skips": 0})["coverage_notes"] == []
    assert M.coverage_status("complete", loss=M.session_loss({"irql_skips": 0}))[0] == "complete"


def test_the_irql_warning_survives_the_note_cap() -> None:
    notes = [f"note {i}" for i in range(40)]
    loss = M.session_loss({"irql_skips": 1, "coverage_notes": notes})
    assert len(loss["coverage_notes"]) == M.COVERAGE_NOTES_MAX
    assert loss["coverage_notes"][0] == IRQL_WARNING


# -------------------------------------------------------------- tool, injected --

async def test_status_carries_the_decoded_driver_block(tmp_path) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        try:
            await start_session(srv, classes=["proc", "file", "reg"])
            inject_driver(client, {
                "irql_skips": 0, "locked_fallbacks": 4, "proc_variant": 1,
                "supported_class_mask": PROC_BIT | FILE_BIT | REG_BIT | HANDLE_BIT,
                "active_informer_mask": FILE_BIT | REG_BIT, "informer_partial_mask": FILE_BIT,
                "ring_dropped_records": 5, "ring_dropped_bytes": 300,
                "ring_capacity": 16384, "ring_used": 12})
            status = await call(srv, {"action": "status"})
        finally:
            await finish(ctx, client)
    driver = status["data"]["driver"]
    assert driver["reported"] is True and driver["proc_variant"]["name"] == "Ex"
    assert driver["active_informers"] == ["file", "reg"]
    assert driver["supported_classes"] == ["proc", "file", "reg", "handle"]
    assert driver["informer_partial"] == ["file"]
    assert driver["ring"]["dropped_records"] == 5 and driver["locked_fallbacks"] == 4
    assert status["data"]["sessions"][0]["driver"]["reported"] is True


async def test_irql_skips_make_events_summary_and_status_partial(tmp_path) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        try:
            sid = (await start_session(srv, classes=["proc"]))["session"]
            h.agent.sessions[sid].events.append(ev(1, "proc", "create", "C:\\a.exe"))
            inject_driver(client, {"irql_skips": 3})
            events = await call(srv, {"action": "events", "session_id": sid, "profile": "full"})
            summary = await call(srv, {"action": "summary", "session_id": sid})
            status = await call(srv, {"action": "status", "session_id": sid})
        finally:
            await finish(ctx, client)
    for body in (events, summary, status):
        assert body["data"]["coverage"] == "partial" and body["coverage"]["status"] == "partial"
    assert IRQL_WARNING in events["data"]["coverage_notes"]
    assert IRQL_WARNING in summary["data"]["coverage_notes"]
    assert events["data"]["driver"]["irql_skips"] == 3
    assert events["data"]["driver"]["ring_source"] == "status response (driver-wide)"
    assert status["data"]["partial_sessions"] == [sid]


async def test_a_running_session_without_a_variant_gets_a_status_hint(tmp_path) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        try:
            await start_session(srv, classes=["proc"])
            inject_driver(client, {"proc_variant": 0})
            status = await call(srv, {"action": "status"})
        finally:
            await finish(ctx, client)
    assert status["data"]["driver"]["proc_variant"] == {"code": 0, "name": "none"}
    assert "proc_variant 0" in status["data"]["hint"]


def strip_driver(client) -> None:
    """Remove the driver fields from every session dict: an older agent's answer, whether or
    not the generated proto has the fields."""
    original = client.trace_status

    async def older(session_id: str = "") -> dict:
        res = await original(session_id)
        for s in res.get("sessions") or []:
            for key in M.DRIVER_FIELDS:
                s.pop(key, None)
        return res

    client.trace_status = older


async def test_an_older_agent_reports_the_driver_as_not_reported(tmp_path) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        strip_driver(client)
        try:
            sid = (await start_session(srv, classes=["proc"]))["session"]
            events = await call(srv, {"action": "events", "session_id": sid, "profile": "full"})
            status = await call(srv, {"action": "status"})
        finally:
            await finish(ctx, client)
    assert events["data"]["driver"] == {"reported": False, "notes": []}
    assert events["data"]["coverage"] == "complete"
    assert status["data"]["driver"] == {"reported": False, "notes": []}


@pytest.mark.skipif(not PROTO_HAS_DRIVER_FIELDS,
                    reason="the generated proto has no driver fields yet")
async def test_the_fake_agent_sends_the_driver_fields_once_the_proto_has_them(tmp_path) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        try:
            sid = (await start_session(srv, classes=["file"]))["session"]
            h.agent.sessions[sid].driver = {"irql_skips": 1, "active_informer_mask": FILE_BIT,
                                            "proc_variant": 2}
            h.agent.ring_used = 7
            h.agent.ring_dropped = 3
            status = await call(srv, {"action": "status", "session_id": sid})
        finally:
            await finish(ctx, client)
    driver = status["data"]["driver"]
    assert driver["irql_skips"] == 1 and driver["active_informers"] == ["file"]
    assert driver["proc_variant"] == {"code": 2, "name": "classic"}
    assert driver["ring"] == {"dropped_records": 3, "dropped_bytes": 0, "capacity": 16 * 1024**2,
                              "used": 7}
    assert driver["ring_source"] == "status response (driver-wide)"
