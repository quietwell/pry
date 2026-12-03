"""proc_trace: AgentClient Trace wrappers against the in-process fake service.

The wrappers must send the contract's explicit presence (follow_children and
match_existing are always set), return plain dicts with int64 as Python ints and
bytes as bytes, flatten OpStatus, and turn streams into chunk dicts.
"""
from __future__ import annotations

import hashlib

import pytest

from pry.agent_client import AgentClient
from pry.agent_client.trace import profile_msg, trace_msg_dict
from pry.generated import pry_pb2 as pb

from .fake_trace import BUILTIN, FT_BASE, TraceHarness, ev


async def test_start_always_sends_explicit_presence_and_returns_plain_dict() -> None:
    async with TraceHarness() as h:
        c = await h.client()
        try:
            res = await c.trace_start(image_globs=["notepad*.exe"], pids=[4242],
                                      classes=["proc", "thread", "image"], lease_ms=30000,
                                      max_events=1000, max_bytes=4096, label="unit")
        finally:
            await c.close()
    req = h.agent.start_requests[0]
    assert req.HasField("follow_children") and req.follow_children is True
    assert req.HasField("match_existing") and req.match_existing is True
    assert list(req.image_globs) == ["notepad*.exe"] and list(req.pids) == [4242]
    assert req.max_events == 1000 and req.max_bytes == 4096 and req.label == "unit"
    assert res["ok"] is True and res["agent_kind"] == ""
    assert res["session_id"].startswith("trc-") and res["classes_unavailable"] == []
    assert isinstance(res["start_seq"], int) and res["start_seq"] == 1
    assert isinstance(res, dict) and "status" not in res


async def test_explicit_false_presence_is_sent_as_false() -> None:
    async with TraceHarness() as h:
        c = await h.client()
        try:
            await c.trace_start(pids=[7], follow_children=False, match_existing=False)
        finally:
            await c.close()
    req = h.agent.start_requests[0]
    assert req.HasField("follow_children") and req.follow_children is False
    assert req.HasField("match_existing") and req.match_existing is False


async def test_classes_unavailable_is_returned_not_hidden() -> None:
    async with TraceHarness() as h:
        h.agent.unavailable_classes = {"image"}
        c = await h.client()
        try:
            res = await c.trace_start(image_globs=["x.exe"])
        finally:
            await c.close()
    assert res["classes_unavailable"] == ["image"]
    assert res["classes_registered"] == ["proc", "thread"]


async def test_status_stop_heartbeat_purge_round_trip() -> None:
    async with TraceHarness() as h:
        sess = h.agent.add_session(events=[ev(1, "proc", "create", "C:\\a.exe")], lease_ms=9000)
        c = await h.client()
        try:
            st = await c.trace_status("")
            one = await c.trace_status(sess.sid)
            hb = await c.trace_heartbeat(sess.sid, lease_ms=9000)
            stopped = await c.trace_stop(sess.sid, keep_ring=True, reason="unit")
            purged = await c.trace_purge(sess.sid)
        finally:
            await c.close()
    assert st["sessions"][0]["session_id"] == sess.sid
    assert isinstance(st["sessions"][0]["events_stored"], int)
    assert st["sessions"][0]["caps"]["max_events"] == 5_000_000
    assert st["sessions"][0]["start_time"] == FT_BASE and isinstance(st["sessions"][0]["start_time"], int)
    assert one["sessions"][0]["lease_remaining_ms"] == 9000
    assert hb["ok"] is True and hb["remaining_ms"] == 9000
    assert stopped["ok"] is True and stopped["reason_stopped"] == "unit"
    assert purged["ok"] is True and purged["session_ids"] == [sess.sid]
    assert h.agent.heartbeat_log == [(sess.sid, 9000)]


async def test_agent_refusal_is_ok_false_with_agent_kind() -> None:
    async with TraceHarness() as h:
        c = await h.client()
        try:
            res = await c.trace_stop("trc-missing")
        finally:
            await c.close()
    assert res["ok"] is False and res["agent_kind"] == "not_found" and res["error"]


async def test_query_projects_rows_with_int64_and_bytes() -> None:
    async with TraceHarness() as h:
        events = [ev(1, "proc", "create", "C:\\a.exe"),
                  ev(2, "handle", "close", "H"),
                  ev(3, "file", "write", "C:\\x.bin", preview=b"hello\x00", payload=b"hello" * 10)]
        sess = h.agent.add_session(events=events)
        c = await h.client()
        try:
            res = await c.trace_query(sess.sid, filter={"from_seq": 1}, profile="overview",
                                      limit=10)
        finally:
            await c.close()
    assert res["ok"] is True and res["total_matching"] == 2
    assert res["suppressed"] == [{"reason": "handle-benign", "count": 1}]
    rows = res["rows"]
    assert [r["id"] for r in rows] == [1, 3]
    assert isinstance(rows[0]["time_100ns"], int) and rows[0]["time_100ns"] > FT_BASE
    assert rows[1]["preview"] == b"hello\x00" and isinstance(rows[1]["preview"], bytes)
    assert rows[1]["has_payload"] is True and rows[1]["payload_len"] == 50
    assert res["coverage"] == "complete" and res["gaps"] == []


async def test_query_filter_fields_and_cursor_reach_the_wire() -> None:
    async with TraceHarness() as h:
        sess = h.agent.add_session(events=[ev(i, "file", "write", f"C:\\f{i}") for i in range(1, 8)])
        c = await h.client()
        try:
            first = await c.trace_query(sess.sid, filter={"classes": ["file"], "from_seq": 2,
                                                          "pids": [4242], "text": "f"},
                                        limit=3, fields=["id", "path"])
            second = await c.trace_query(sess.sid, filter={"classes": ["file"], "from_seq": 2,
                                                           "text": "f"},
                                        cursor=first["next_cursor"], limit=3)
        finally:
            await c.close()
    sent = h.agent.query_requests[0]
    assert list(sent.filter.classes) == ["file"] and sent.filter.from_seq == 2
    assert list(sent.filter.pids) == [4242] and sent.filter.text == "f"
    assert list(sent.fields) == ["id", "path"] and sent.limit == 3
    assert [r["id"] for r in first["rows"]] == [2, 3, 4]
    assert first["next_cursor"] == "4"          # the agent's cursor: the last seq of the page
    assert [r["id"] for r in second["rows"]] == [5, 6, 7]


async def test_summary_only_sends_no_rows() -> None:
    async with TraceHarness() as h:
        sess = h.agent.add_session(events=[ev(1, "proc", "create", "C:\\a.exe")])
        c = await h.client()
        try:
            res = await c.trace_query(sess.sid, summary_only=True)
        finally:
            await c.close()
    assert res["rows"] == [] and res["total_matching"] == 1
    assert h.agent.query_requests[0].summary_only is True


async def test_payload_stream_yields_chunk_dicts_with_bytes_and_eof() -> None:
    blob = bytes(range(256)) * 40          # 10240 bytes -> three 4096-byte chunks
    async with TraceHarness() as h:
        h.agent.payload_chunk = 4096
        sess = h.agent.add_session(events=[ev(9, "file", "write", "C:\\p", payload=blob)])
        c = await h.client()
        try:
            chunks = [ch async for ch in c.trace_payload(sess.sid, 9)]
        finally:
            await c.close()
    assert len(chunks) == 3
    assert chunks[0]["ok"] is True and chunks[1]["ok"] is None
    assert [ch["offset"] for ch in chunks] == [0, 4096, 8192]
    assert all(isinstance(ch["data"], bytes) for ch in chunks)
    assert b"".join(ch["data"] for ch in chunks) == blob
    assert chunks[-1]["eof"] is True and chunks[0]["eof"] is False
    assert chunks[0]["name"] == hashlib.sha256(blob).hexdigest()


async def test_payload_error_chunk_carries_ok_false() -> None:
    async with TraceHarness() as h:
        sess = h.agent.add_session(events=[ev(1, "proc", "create", "C:\\a.exe")])
        c = await h.client()
        try:
            chunks = [ch async for ch in c.trace_payload(sess.sid, 1)]
        finally:
            await c.close()
    assert chunks[0]["ok"] is False and chunks[0]["agent_kind"] == "not_found"
    assert chunks[0]["eof"] is True


async def test_export_stream_names_and_data() -> None:
    async with TraceHarness() as h:
        h.agent.export_files = {"events.jsonl": b'{"a":1}\n'}
        sess = h.agent.add_session(events=[ev(1, "proc", "create", "C:\\a.exe")])
        c = await h.client()
        try:
            chunks = [ch async for ch in c.trace_export(sess.sid, format="jsonl")]
        finally:
            await c.close()
    assert chunks[0]["ok"] is True and chunks[0]["name"] == "events.jsonl"
    assert b"".join(ch["data"] for ch in chunks) == b'{"a":1}\n'


async def test_profile_round_trip_and_builtin_refusal() -> None:
    async with TraceHarness() as h:
        c = await h.client()
        try:
            set_ok = await c.trace_profile_set({
                "name": "mine", "rules": [{"action": "exclude", "cls": "reg", "ops": ["query"],
                                           "reason": "noisy-reg"}],
                "collapse_window_ms": 500, "dedupe_keys": ["cls", "op"]})
            listed = await c.trace_profile_list()
            builtin = await c.trace_profile_set({"name": "overview", "rules": []})
            deleted = await c.trace_profile_delete("mine")
            gone = await c.trace_profile_delete("mine")
        finally:
            await c.close()
    assert set_ok["ok"] is True
    names = [p["name"] for p in listed["profiles"]]
    assert names[: len(BUILTIN)] == BUILTIN and "mine" in names
    mine = next(p for p in listed["profiles"] if p["name"] == "mine")
    assert mine["rules"][0]["reason"] == "noisy-reg" and mine["collapse_window_ms"] == 500
    assert builtin["ok"] is False and builtin["agent_kind"] == "builtin"
    assert deleted["ok"] is True and gone["agent_kind"] == "not_found"


async def test_profile_msg_maps_every_rule_field() -> None:
    msg = profile_msg({"name": "p", "rules": [{"action": "collapse", "cls": "file",
                                               "ops": ["write"], "path_glob": "*.tmp",
                                               "result": "success", "reason": "r"}],
                       "collapse_window_ms": 250, "dedupe_keys": ["path"]})
    assert isinstance(msg, pb.TraceProfile)
    rule = msg.rules[0]
    assert (rule.action, rule.cls, list(rule.ops), rule.path_glob, rule.result, rule.reason) == (
        "collapse", "file", ["write"], "*.tmp", "success", "r")
    assert msg.collapse_window_ms == 250 and list(msg.dedupe_keys) == ["path"]


async def test_trace_msg_dict_keeps_scalar_types() -> None:
    msg = pb.TraceQueryResponse(status=pb.OpStatus(ok=True), total_matching=2**40,
                                rows=[pb.TraceRow(id=2**41, preview=b"\x01")])
    d = trace_msg_dict(msg)
    assert d["total_matching"] == 2**40 and isinstance(d["total_matching"], int)
    assert d["rows"][0]["id"] == 2**41 and d["rows"][0]["preview"] == b"\x01"


async def test_client_without_trace_service_answers_agent_version() -> None:
    c = AgentClient("127.0.0.1", 1, "x")
    c.trace = None
    res = await c.trace_status("")
    assert res["ok"] is False and res["kind"] == "agent_version"
    chunks = [ch async for ch in c.trace_payload("trc-1", 1)]
    assert chunks[0]["ok"] is False and chunks[0]["kind"] == "agent_version"


async def test_unreachable_agent_raises_a_normalised_error_for_the_manager() -> None:
    from pry.agent_client._errors import AgentRpcError
    async with TraceHarness() as h:
        h.agent.dead = True
        c = await h.client()
        try:
            with pytest.raises(AgentRpcError):
                await c.trace_status("")
        finally:
            await c.close()
