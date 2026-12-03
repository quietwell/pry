"""proc_trace M3: every trace_manage verb against the in-process fake Trace service.

These run the real tool path (FastMCP -> surface -> guard -> envelope) with a
connected kernel view, so the response shapes, redaction, reveal logging, coverage
wording, paging clamps, payload and export files, and cleanup are checked as the
agent will see them.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import logging
from pathlib import Path

import pytest
from fastmcp import FastMCP

from pry.config import PryConfig
from pry.findings import FindingsLedger
from pry.ida_bridge import IdaBridge, IdaConfigLite
from pry.mcp.tools import Context
from pry.mcp.tools import trace as trace_tool
from pry.mcp.tools._runtime import surface

from .fake_trace import FT_BASE, FakeEvent, TraceHarness, ev

SECRET_PATH = "C:\\cache\\app.dat?token=s3cr3tvalue"
SECRET_DETAIL = '{"password": "pw-secret-9", "cmdline": "app.exe -pHunter9"}'


class LiveSession:
    """Session stand-in with one connected kernel view (``lab.kernel``)."""

    def __init__(self, client, focus: str = "lab.kernel") -> None:
        self.clients = {"lab.kernel": client} if client is not None else {}
        self.focus = focus

    def resolve_view_name(self, name: str = "", client_id: str = "") -> str:
        return (name or "").strip().lower() or self.focus

    def machine_of(self, view: str) -> str:
        return view.rsplit(".", 1)[0]

    def assert_allowed(self, tool, action, args):
        return None

    def stamp_needed(self, view):
        return False

    def target_stamp(self, name=""):
        return None

    def record_tool_call(self, *a, **k):
        return None


class FakeRegistry:
    def __init__(self, trust: str) -> None:
        self.trust = trust

    def trust_for(self, machine: str) -> str:
        return self.trust


def mk(tmp_path: Path, client, *, trust: str = "lab", allow_reveal: bool = True,
       default_profile: str = "overview", **trace_cfg: object) -> tuple[FastMCP, Context]:
    cfg = PryConfig()
    cfg.security.allow_trace = True
    cfg.security.allow_event_stream = True
    cfg.artifacts.dir = str(tmp_path / "artifacts")
    cfg.trace.allow_reveal = allow_reveal
    cfg.trace.default_profile = default_profile
    for key, value in trace_cfg.items():          # e.g. max_payload_bytes=4096
        setattr(cfg.trace, key, value)
    (tmp_path / "artifacts").mkdir(parents=True, exist_ok=True)
    ledger = FindingsLedger(tmp_path / "artifacts" / "findings.db")
    bridge = IdaBridge(IdaConfigLite.from_config(cfg.ida), tmp_path / "artifacts")
    ctx = Context(cfg=cfg, session=LiveSession(client), ledger=ledger, bridge=bridge)  # type: ignore[arg-type]
    setattr(ctx, "_registry", FakeRegistry(trust))
    srv = FastMCP("t")
    trace_tool.register(srv, ctx)
    surface.install(srv, ctx)
    return srv, ctx


async def call(srv: FastMCP, args: dict) -> dict:
    res = await srv.call_tool("trace_manage", args)
    body = getattr(res, "structured_content", None)
    if body is None:
        text = getattr(res.content[0], "text", "") if res.content else ""
        body = json.loads(text) if text else {}
    return body


def err(body: dict) -> dict:
    error = body.get("error")
    return error if isinstance(error, dict) else {}


async def finish(ctx: Context, client) -> None:
    mgr = getattr(ctx, "_trace_manager", None)
    if mgr is not None:
        await mgr.shutdown()
    await client.close()


async def start_session(srv: FastMCP, **extra) -> dict:
    args = {"action": "start", "target": {"image": ["notepad*.exe"]}}
    args.update(extra)
    body = await call(srv, args)
    assert body["ok"] is True, body
    return body["data"]


# ------------------------------------------------------------------ start --

async def test_start_arms_with_explicit_flags_and_default_classes(tmp_path) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        try:
            data = await start_session(srv)
        finally:
            await finish(ctx, client)
    req = h.agent.start_requests[0]
    assert req.follow_children is True and req.match_existing is True
    assert list(req.classes) == ["proc", "thread", "image", "file", "reg", "handle"]
    assert data["classes"] == ["proc", "thread", "image", "file", "reg", "handle"]
    assert data["capture"] == {}
    assert data["lease"] == {"lease_ms": 30000, "heartbeat_every_ms": 10000}
    assert data["state"] == "running"
    assert (tmp_path / "artifacts" / "trace" / data["session"] / "meta.json").is_file()


async def test_start_refuses_named_unavailable_classes_with_a_clean_error(tmp_path) -> None:
    async with TraceHarness() as h:
        h.agent.unavailable_classes = {"thread"}
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        try:
            body = await call(srv, {"action": "start", "target": {"pids": [4242]},
                                    "classes": ["proc", "thread"]})
        finally:
            await finish(ctx, client)
    assert body["ok"] is False and err(body)["kind"] == "classes_unavailable"
    assert err(body)["class"] == "unavailable"
    assert body["data"]["classes_unavailable"] == ["thread"]
    assert body["data"]["rolled_back"] is True


async def test_start_with_default_classes_warns_and_traces_the_rest(tmp_path) -> None:
    async with TraceHarness() as h:
        h.agent.unavailable_classes = {"handle"}
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        try:
            body = await call(srv, {"action": "start", "target": {"pids": [4242]}})
        finally:
            await finish(ctx, client)
    assert body["ok"] is True
    assert "handle" not in body["data"]["classes"] and "reg" in body["data"]["classes"]
    assert any("handle" in w for w in body["warnings"]), body["warnings"]
    # the first Start named handle; the one that stuck (the last) does not
    assert "handle" in list(h.agent.start_requests[0].classes)
    assert list(h.agent.start_requests[-1].classes) == body["data"]["classes"]


async def test_start_without_target_or_with_bad_classes_is_bad_arg(tmp_path) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        try:
            no_target = await call(srv, {"action": "start"})
            bad_class = await call(srv, {"action": "start", "target": {"pids": [1]},
                                         "classes": ["network"]})
        finally:
            await finish(ctx, client)
    assert err(no_target)["kind"] == "bad_arg" and err(bad_class)["kind"] == "bad_arg"
    assert h.agent.start_requests == []


async def test_start_is_still_gated_by_trust(tmp_path) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client, trust="restricted")
        try:
            body = await call(srv, {"action": "start", "target": {"pids": [1]}})
        finally:
            await finish(ctx, client)
    assert err(body)["kind"] == "trust_too_low" and h.agent.start_requests == []


# -------------------------------------------------------------- events & paging --

async def test_events_default_is_compact_and_pages_with_a_cursor(tmp_path) -> None:
    async with TraceHarness() as h:
        sess = h.agent.add_session(events=[ev(i, "file", "write", f"C:\\f\\{i}.txt")
                                           for i in range(1, 121)])
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        try:
            first = await call(srv, {"action": "events", "session_id": sess.sid, "limit": 50})
            second = await call(srv, {"action": "events", "session_id": sess.sid, "limit": 50,
                                      "cursor": first["data"]["next_cursor"]})
        finally:
            await finish(ctx, client)
    d = first["data"]
    assert first["ok"] is True and first["kind"] == "events"
    assert d["shown"] == 50 and d["total"] == 120 and d["next_cursor"] == "50"
    assert first["summary"]["next_cursor"] == "50" and first["summary"]["item_total"] == 120
    assert set(d["rows"][0]) == {"id", "t", "pid", "tid", "cls", "op", "res", "path", "repeat"}
    assert d["rows"][0]["t"].endswith("Z") and d["rows"][0]["res"] == "SUCCESS"
    assert [r["id"] for r in second["data"]["rows"]][0] == 51


async def test_limit_is_clamped_to_the_page_ceiling(tmp_path) -> None:
    async with TraceHarness() as h:
        sess = h.agent.add_session(events=[ev(1, "proc", "create", "C:\\a.exe")])
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        try:
            body = await call(srv, {"action": "events", "session_id": sess.sid, "limit": 10**6})
        finally:
            await finish(ctx, client)
    assert body["ok"] is True
    assert h.agent.query_requests[-1].limit == trace_tool._ROWS_MAX


async def test_fields_projection_and_unknown_field_warning(tmp_path) -> None:
    async with TraceHarness() as h:
        sess = h.agent.add_session(events=[ev(1, "file", "write", "C:\\x.bin")])
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        try:
            body = await call(srv, {"action": "events", "session_id": sess.sid,
                                    "fields": ["path", "bogus"]})
        finally:
            await finish(ctx, client)
    assert body["data"]["fields"] == ["path"]
    assert set(body["data"]["rows"][0]) == {"id", "path"}
    assert any("bogus" in w for w in body["warnings"])


async def test_suppressed_rows_are_counted_and_the_hint_says_how_to_widen(tmp_path) -> None:
    async with TraceHarness() as h:
        sess = h.agent.add_session(events=[ev(1, "proc", "create", "C:\\a.exe"),
                                           ev(2, "handle", "close", "H"),
                                           ev(3, "handle", "close", "H")])
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        try:
            body = await call(srv, {"action": "events", "session_id": sess.sid})
        finally:
            await finish(ctx, client)
    assert body["data"]["suppressed"] == [{"reason": "handle-benign", "count": 2}]
    assert "profile='full'" in body["data"]["hint"]


@pytest.mark.parametrize("status, wording", [
    ("partial", "NOT the whole"),
    ("unknown", "could not be established"),
])
async def test_coverage_other_than_complete_is_never_described_as_complete(
        tmp_path, status, wording) -> None:
    async with TraceHarness() as h:
        sess = h.agent.add_session(events=[ev(1, "proc", "create", "C:\\a.exe")],
                                   coverage=status, dropped=3 if status == "partial" else 0)
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        try:
            body = await call(srv, {"action": "events", "session_id": sess.sid})
        finally:
            await finish(ctx, client)
    assert body["coverage"]["status"] in ("partial", "unknown")
    assert body["coverage"]["scope"] == "event-window"
    assert body["data"]["coverage"] == body["coverage"]["status"]
    hint = body["data"]["hint"]
    assert wording in hint and "complete" not in hint.lower()


async def test_empty_coverage_word_becomes_unknown(tmp_path) -> None:
    async with TraceHarness() as h:
        sess = h.agent.add_session(events=[], coverage="")
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        try:
            body = await call(srv, {"action": "events", "session_id": sess.sid})
        finally:
            await finish(ctx, client)
    assert body["coverage"]["status"] == "unknown"
    assert "coverage_not_established" in body["coverage"]["limits"]


async def test_offset_is_refused_in_favour_of_the_cursor(tmp_path) -> None:
    async with TraceHarness() as h:
        sess = h.agent.add_session(events=[])
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        try:
            body = await call(srv, {"action": "events", "session_id": sess.sid, "offset": 5})
        finally:
            await finish(ctx, client)
    assert err(body)["kind"] == "bad_arg" and "cursor=" in err(body)["error"]


async def test_unknown_session_is_not_found(tmp_path) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        try:
            body = await call(srv, {"action": "events", "session_id": "trc-9999"})
        finally:
            await finish(ctx, client)
    assert err(body)["class"] == "not_found"


async def test_session_ids_that_look_like_paths_are_refused(tmp_path) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        try:
            body = await call(srv, {"action": "payload", "session_id": "..\\..\\x", "id": 1})
        finally:
            await finish(ctx, client)
    assert err(body)["kind"] == "bad_arg"


# -------------------------------------------------------- redaction & reveal --

async def test_secrets_are_redacted_by_default_and_revealed_only_on_request(
        tmp_path, caplog) -> None:
    caplog.set_level(logging.DEBUG)
    async with TraceHarness() as h:
        sess = h.agent.add_session(events=[
            FakeEvent(seq=1, cls="reg", op="set", path=SECRET_PATH, detail=SECRET_DETAIL,
                      t_offset=1)])
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        try:
            hidden = await call(srv, {"action": "events", "session_id": sess.sid,
                                      "fields": ["path", "detail"], "verbosity": "full"})
            shown = await call(srv, {"action": "events", "session_id": sess.sid,
                                     "fields": ["path", "detail"], "verbosity": "full",
                                     "reveal": ["paths", "detail"]})
        finally:
            await finish(ctx, client)
    text = json.dumps(hidden)
    for secret in ("s3cr3tvalue", "pw-secret-9", "Hunter9"):
        assert secret not in text
    assert hidden["data"]["redacted"] >= 3 and "reveal=" in hidden["data"]["hint"]
    assert "s3cr3tvalue" in json.dumps(shown)
    # the reveal is logged by category and event id only
    logged = "\n".join(r.getMessage() for r in caplog.records)
    assert "categories" in logged and "ids=[1]" in logged
    for secret in ("s3cr3tvalue", "pw-secret-9", "Hunter9"):
        assert secret not in logged


async def test_reveal_can_be_switched_off_by_config(tmp_path) -> None:
    async with TraceHarness() as h:
        sess = h.agent.add_session(events=[ev(1, "file", "write", "C:\\x")])
        client = await h.client()
        srv, ctx = mk(tmp_path, client, allow_reveal=False)
        try:
            body = await call(srv, {"action": "events", "session_id": sess.sid,
                                    "reveal": ["paths"]})
        finally:
            await finish(ctx, client)
    assert err(body)["kind"] == "not_allowed" and err(body)["class"] == "denied"


async def test_unknown_reveal_category_is_bad_arg(tmp_path) -> None:
    async with TraceHarness() as h:
        sess = h.agent.add_session(events=[])
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        try:
            body = await call(srv, {"action": "events", "session_id": sess.sid,
                                    "reveal": ["passwords"]})
        finally:
            await finish(ctx, client)
    assert err(body)["kind"] == "bad_arg"


# ----------------------------------------------------------- event / tree / summary --

async def test_event_detail_carries_process_stack_and_redacted_values(tmp_path) -> None:
    async with TraceHarness() as h:
        sess = h.agent.add_session(events=[
            FakeEvent(seq=7, cls="proc", op="create", path="C:\\Tools\\app.exe",
                      detail='{"cmdline": "app.exe -pHunter9"}', pid=900, t_offset=7,
                      payload=b"hello world", preview=b"hello world")])
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        try:
            body = await call(srv, {"action": "event", "session_id": sess.sid, "id": 7})
            missing = await call(srv, {"action": "event", "session_id": sess.sid})
        finally:
            await finish(ctx, client)
    d = body["data"]
    assert d["row"]["id"] == 7 and d["row"]["preview_text"] == "hello world"
    assert d["row"]["preview_hex"] == "" and d["payload_sha256"] == hashlib.sha256(b"hello world").hexdigest()
    assert d["process"]["pid"] == 900 and d["process"]["image"] == "C:\\Tools\\app.exe"
    assert "Hunter9" not in json.dumps(d)
    assert "payload available" in d["hint"]
    assert err(missing)["kind"] == "bad_arg"


async def test_tree_summary_and_timeline_roll_up_the_session(tmp_path) -> None:
    async with TraceHarness() as h:
        sess = h.agent.add_session(events=[
            FakeEvent(seq=1, cls="proc", op="create", path="C:\\a.exe", pid=100, t_offset=1),
            FakeEvent(seq=2, cls="proc", op="create", path="C:\\b.exe", pid=101, t_offset=2),
            FakeEvent(seq=3, cls="file", op="write", path="C:\\out\\x.bin", pid=100, t_offset=3),
            FakeEvent(seq=4, cls="reg", op="set", path="HKCU\\Run\\svc", pid=100, t_offset=4)])
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        try:
            tree = await call(srv, {"action": "tree", "session_id": sess.sid})
            summary = await call(srv, {"action": "summary", "session_id": sess.sid,
                                       "profile": "full"})
            timeline = await call(srv, {"action": "timeline", "session_id": sess.sid})
        finally:
            await finish(ctx, client)
    assert {r["pid"] for r in tree["data"]["roots"]} == {100, 101}
    assert tree["data"]["coverage"] == "complete"
    rollups = summary["data"]
    assert rollups["total_events"] == 4
    assert rollups["files_written"] == [{"key": "C:\\out\\x.bin", "count": 1}]
    assert {c["key"]: c["count"] for c in rollups["counts_by_class"]}["proc"] == 2
    assert any("profile= is not applied" in w for w in summary["warnings"])
    assert timeline["data"]["bucket_ms"] == 10000
    assert sum(sum(b["counts"].values()) for b in timeline["data"]["buckets"]) == 4


async def test_find_needs_text_and_returns_matching_rows(tmp_path) -> None:
    async with TraceHarness() as h:
        sess = h.agent.add_session(events=[ev(1, "file", "write", "C:\\report.docx"),
                                           ev(2, "file", "write", "C:\\other.txt")])
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        try:
            hit = await call(srv, {"action": "find", "session_id": sess.sid,
                                   "filter": "report"})
            no_text = await call(srv, {"action": "find", "session_id": sess.sid})
        finally:
            await finish(ctx, client)
    assert [r["id"] for r in hit["data"]["rows"]] == [1]
    assert err(no_text)["kind"] == "bad_arg"


async def test_filter_json_sets_trace_filter_fields(tmp_path) -> None:
    async with TraceHarness() as h:
        sess = h.agent.add_session(events=[ev(1, "file", "write", "C:\\a"),
                                           ev(2, "reg", "set", "HKCU\\x")])
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        try:
            body = await call(srv, {"action": "events", "session_id": sess.sid,
                                    "filter": json.dumps({"classes": ["reg"]})})
            bad = await call(srv, {"action": "events", "session_id": sess.sid,
                                   "filter": json.dumps({"nope": 1})})
        finally:
            await finish(ctx, client)
    assert [r["id"] for r in body["data"]["rows"]] == [2]
    assert list(h.agent.query_requests[-1].filter.classes) == ["reg"]
    assert err(bad)["kind"] == "bad_arg"


# -------------------------------------------------------------------- tail --

async def test_tail_returns_after_since_seq_and_times_out_bounded(tmp_path) -> None:
    async with TraceHarness() as h:
        sess = h.agent.add_session(events=[ev(i, "file", "write", f"C:\\{i}") for i in range(1, 6)])
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        try:
            after = await call(srv, {"action": "tail", "session_id": sess.sid, "since_seq": 3})
            quiet = await call(srv, {"action": "tail", "session_id": sess.sid, "since_seq": 5,
                                     "wait_ms": 300})
        finally:
            await finish(ctx, client)
    assert [r["id"] for r in after["data"]["rows"]] == [4, 5]
    assert after["data"]["last_seq"] == 5 and after["data"]["timed_out"] is False
    assert quiet["data"]["rows"] == [] and quiet["data"]["timed_out"] is True
    assert quiet["data"]["last_seq"] == 5


async def test_tail_long_poll_returns_as_soon_as_rows_arrive(tmp_path) -> None:
    async with TraceHarness() as h:
        sess = h.agent.add_session(events=[])
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        loop = asyncio.get_running_loop()
        try:
            # a row lands while the poll is waiting; the poll must return with it
            loop.call_later(0.2, sess.events.append, ev(1, "file", "write", "C:\\late"))
            started = loop.time()
            body = await call(srv, {"action": "tail", "session_id": sess.sid, "since_seq": 0,
                                    "wait_ms": 5000})
            elapsed = loop.time() - started
        finally:
            await finish(ctx, client)
    assert [r["id"] for r in body["data"]["rows"]] == [1] and body["data"]["timed_out"] is False
    assert elapsed < 4.0


# ---------------------------------------------------------------- payload --

async def test_payload_is_written_under_artifacts_and_verified(tmp_path) -> None:
    blob = bytes(range(256)) * 40
    async with TraceHarness() as h:
        h.agent.payload_chunk = 4096
        sess = h.agent.add_session(events=[ev(9, "file", "write", "C:\\p.bin", payload=blob)])
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        try:
            body = await call(srv, {"action": "payload", "session_id": sess.sid, "id": 9})
        finally:
            await finish(ctx, client)
    d = body["data"]
    path = Path(d["path"])
    assert path.is_file() and path.read_bytes() == blob
    assert path.parent == tmp_path / "artifacts" / "trace" / sess.sid / "payloads"
    assert d["verified"] is True and d["sha256"] == hashlib.sha256(blob).hexdigest()
    assert d["bytes"] == len(blob) and d["truncated"] is False
    assert "data from the target" in d["note"]


async def test_payload_preview_only_writes_nothing(tmp_path) -> None:
    async with TraceHarness() as h:
        sess = h.agent.add_session(events=[ev(3, "file", "write", "C:\\p",
                                              payload=b"token=abcdef123456 tail",
                                              preview=b"token=abcdef123456 tail")])
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        try:
            body = await call(srv, {"action": "payload", "session_id": sess.sid, "id": 3,
                                    "preview_only": True})
        finally:
            await finish(ctx, client)
    assert body["data"]["path"] is None
    assert "abcdef123456" not in body["data"]["preview_text"]
    assert not (tmp_path / "artifacts" / "trace" / sess.sid / "payloads").exists()


async def test_payload_over_the_capture_cap_is_flagged_truncated(tmp_path) -> None:
    async with TraceHarness() as h:
        sess = h.agent.add_session(events=[ev(4, "file", "write", "C:\\big",
                                              payload=b"x" * 5000)])
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        ctx.cfg.trace.max_payload_bytes = 1000
        try:
            body = await call(srv, {"action": "payload", "session_id": sess.sid, "id": 4})
        finally:
            await finish(ctx, client)
    assert body["data"]["truncated"] is True and body["data"]["bytes"] == 1000
    assert body["data"]["verified"] is False and body["data"]["cap_bytes"] == 1000
    assert "max_payload_bytes" in body["data"]["hint"]


async def test_payload_with_bad_offsets_is_an_error_and_leaves_no_file(tmp_path) -> None:
    async with TraceHarness() as h:
        h.agent.corrupt_offsets = True
        h.agent.payload_chunk = 4
        sess = h.agent.add_session(events=[ev(5, "file", "write", "C:\\x", payload=b"0123456789")])
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        try:
            body = await call(srv, {"action": "payload", "session_id": sess.sid, "id": 5})
        finally:
            await finish(ctx, client)
    assert body["ok"] is False and err(body)["kind"] == "integrity"
    payloads = tmp_path / "artifacts" / "trace" / sess.sid / "payloads"
    assert not any(payloads.glob("*.bin")) if payloads.exists() else True


async def test_payload_for_an_event_without_one(tmp_path) -> None:
    async with TraceHarness() as h:
        sess = h.agent.add_session(events=[ev(6, "proc", "exit", "")])
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        try:
            body = await call(srv, {"action": "payload", "session_id": sess.sid, "id": 6})
        finally:
            await finish(ctx, client)
    assert body["data"]["has_payload"] is False


# ----------------------------------------------------------------- export --

async def test_export_writes_bundle_with_sha256_and_status_coverage(tmp_path) -> None:
    async with TraceHarness() as h:
        sess = h.agent.add_session(events=[ev(1, "proc", "create", "C:\\a.exe")], dropped=4)
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        try:
            body = await call(srv, {"action": "export", "session_id": sess.sid,
                                    "format": "jsonl"})
        finally:
            await finish(ctx, client)
    f = body["data"]["files"][0]
    written = Path(f["path"])
    assert written.parent == tmp_path / "artifacts" / "trace" / sess.sid / "export"
    assert written.read_bytes() and hashlib.sha256(written.read_bytes()).hexdigest() == f["sha256"]
    assert f["bytes"] == written.stat().st_size and body["data"]["format"] == "jsonl"
    assert body["data"]["coverage"] == "partial" and body["data"]["dropped"] == 4
    assert "NOT the whole" in body["data"]["hint"]


async def test_hostile_export_names_are_confined_to_the_export_directory(tmp_path) -> None:
    async with TraceHarness() as h:
        h.agent.export_files = {"../../evil.txt": b"data"}
        sess = h.agent.add_session(events=[ev(1, "proc", "create", "C:\\a.exe")])
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        try:
            body = await call(srv, {"action": "export", "session_id": sess.sid,
                                    "format": "csv"})
        finally:
            await finish(ctx, client)
    export_dir = tmp_path / "artifacts" / "trace" / sess.sid / "export"
    assert body["ok"] is True
    assert [p.name for p in export_dir.iterdir()] == ["evil.txt"]
    assert not (tmp_path / "evil.txt").exists() and not (tmp_path / "artifacts" / "evil.txt").exists()
    assert any("stored as 'evil.txt'" in w for w in body["warnings"])


async def test_export_refuses_unknown_formats(tmp_path) -> None:
    async with TraceHarness() as h:
        sess = h.agent.add_session(events=[])
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        try:
            body = await call(srv, {"action": "export", "session_id": sess.sid,
                                    "format": "pml"})
        finally:
            await finish(ctx, client)
    assert err(body)["kind"] == "bad_arg" and "jsonl, csv, sqlite or payloads" in err(body)["error"]


# ------------------------------------------------- stop, purge, list, audit --

async def test_stop_keeps_data_by_default_then_purge_and_audit_is_clean(tmp_path) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        try:
            sid = (await start_session(srv))["session"]
            h.agent.sessions[sid].events.append(ev(1, "proc", "create", "C:\a.exe"))
            armed_audit = await call(srv, {"action": "audit"})
            stopped = await call(srv, {"action": "stop", "session_id": sid})
            stored_audit = await call(srv, {"action": "audit"})
            purged = await call(srv, {"action": "purge", "session_id": sid})
            clean = await call(srv, {"action": "audit"})
        finally:
            await finish(ctx, client)
    assert stopped["data"]["state"] == "stopped" and stopped["data"]["kept"] is True
    assert stopped["data"]["purged"] is False and stopped["data"]["verified"] is True
    assert armed_audit["data"]["clean"] is False
    assert any(r.startswith("armed:") for r in armed_audit["data"]["residue"])
    assert stored_audit["data"]["clean"] is False
    assert any(r.startswith("store:") for r in stored_audit["data"]["residue"])
    assert purged["data"]["session_ids"] == [sid]
    assert clean["data"]["clean"] is True and clean["data"]["residue"] == []


async def test_stop_with_keep_false_purges_in_one_step(tmp_path) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        try:
            sid = (await start_session(srv))["session"]
            body = await call(srv, {"action": "stop", "session_id": sid, "keep": False})
        finally:
            await finish(ctx, client)
    assert body["data"]["purged"] is True and body["data"]["kept"] is False


async def test_stop_without_the_target_says_the_lease_will_lapse(tmp_path) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        try:
            sid = (await start_session(srv))["session"]
            ctx.session.clients.clear()                  # the view went away
            body = await call(srv, {"action": "stop", "session_id": sid})
        finally:
            await finish(ctx, client)
    assert body["ok"] is False and err(body)["kind"] == "unreachable"
    assert err(body)["class"] == "transient" and "lapses" in err(body)["hint"]
    assert body["data"]["verified"] is False


async def test_stop_refuses_a_path_like_session_id(tmp_path) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        try:
            body = await call(srv, {"action": "stop", "session_id": "../etc"})
        finally:
            await finish(ctx, client)
    assert err(body)["kind"] == "bad_arg"


async def test_list_shows_sessions_this_orchestrator_knows(tmp_path) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        try:
            empty = await call(srv, {"action": "list"})
            sid = (await start_session(srv))["session"]
            listed = await call(srv, {"action": "list"})
        finally:
            await finish(ctx, client)
    assert empty["data"]["count"] == 0
    row = listed["data"]["sessions"][0]
    assert row["session"] == sid and row["state"] == "running" and row["machine"] == "lab"


async def test_status_reports_lease_loss_and_adoption(tmp_path) -> None:
    async with TraceHarness() as h:
        adopted_sess = h.agent.add_session(lease_ms=9000)
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        try:
            body = await call(srv, {"action": "status"})
            mine = next(s for s in body["data"]["sessions"] if s["session"] == adopted_sess.sid)
            assert mine["adopted"] is True and mine["lease_remaining_ms"] == 9000
            getattr(ctx, "_trace_manager").get(adopted_sess.sid).state = "lease_lost"
            lost = await call(srv, {"action": "status", "session_id": adopted_sess.sid})
        finally:
            await finish(ctx, client)
    assert "lease_lost" in lost["data"]["hint"]


async def test_audit_is_unknown_not_clean_when_the_view_is_not_connected(tmp_path) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        ctx.session.clients.clear()
        try:
            body = await call(srv, {"action": "audit"})
        finally:
            await client.close()
    assert body["ok"] is False and err(body)["kind"] == "not_connected"


# ---------------------------------------------------------------- diff & profiles --

async def test_diff_profile_counts_what_the_profile_hid(tmp_path) -> None:
    async with TraceHarness() as h:
        sess = h.agent.add_session(events=[ev(1, "proc", "create", "C:\\a.exe"),
                                           ev(2, "handle", "close", "H"),
                                           ev(3, "handle", "close", "H")])
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        try:
            body = await call(srv, {"action": "diff_profile", "session_id": sess.sid,
                                    "profile": "overview"})
        finally:
            await finish(ctx, client)
    d = body["data"]
    assert d["matching_full"] == 3 and d["matching_profile"] == 1
    assert d["hidden_by_profile"] == 2
    assert d["suppressed_by_profile"] == [{"reason": "handle-benign", "count": 2}]
    assert d["suppressed_by_full"] == []


async def test_profile_create_list_delete_round_trip_and_refusals(tmp_path) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        try:
            created = await call(srv, {"action": "profile_create", "profile": "mine",
                                       "profile_json": json.dumps({"rules": [
                                           {"action": "exclude", "cls": "reg",
                                            "reason": "noisy"}]})})
            listed = await call(srv, {"action": "profile_list"})
            builtin = await call(srv, {"action": "profile_create", "profile": "overview",
                                       "profile_json": "{\"rules\": []}"})
            not_json = await call(srv, {"action": "profile_create", "profile": "x",
                                        "profile_json": "{nope"})
            deleted = await call(srv, {"action": "profile_delete", "profile": "mine"})
            no_builtin_delete = await call(srv, {"action": "profile_delete",
                                                 "profile": "full"})
        finally:
            await finish(ctx, client)
    assert created["ok"] is True and created["data"]["rules"] == 1
    names = [p["name"] for p in listed["data"]["profiles"]]
    assert "overview" in names and "mine" in names
    assert err(builtin)["kind"] == "bad_arg" and err(not_json)["kind"] == "bad_arg"
    assert deleted["data"]["deleted"] is True
    assert err(no_builtin_delete)["kind"] == "bad_arg"


async def test_profile_verbs_need_a_connected_machine_but_never_refuse_the_user_view(tmp_path) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        ctx.session.clients.clear()
        try:
            body = await call(srv, {"action": "profile_list", "name": "lab.user"})
        finally:
            await client.close()
    assert err(body)["kind"] == "not_connected"


# ------------------------------------------------------------ file_reconstruct --

async def test_file_reconstruct_needs_a_path_and_a_session_with_capture(tmp_path) -> None:
    srv, ctx = mk(tmp_path, None)
    no_path = await call(srv, {"action": "file_reconstruct", "session_id": "trc-1"})
    unknown = await call(srv, {"action": "file_reconstruct", "session_id": "trc-1",
                               "path": "C:\\a.bin"})
    assert err(no_path)["kind"] == "bad_arg" and "path=" in err(no_path)["error"]
    assert err(unknown)["kind"] == "capture_unknown" and err(unknown)["class"] == "denied"


async def test_agent_without_a_trace_service_is_agent_version_not_a_failure(tmp_path) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        client.trace = None                      # a pre-M2 agent build
        srv, ctx = mk(tmp_path, client)
        try:
            started = await call(srv, {"action": "start", "target": {"pids": [1]}})
            read = await call(srv, {"action": "events", "session_id": "trc-1"})
        finally:
            await finish(ctx, client)
    assert err(started)["kind"] == "agent_version" and err(started)["class"] == "unavailable"
    assert err(read)["kind"] == "agent_version" and err(read)["class"] == "unavailable"
    assert h.agent.start_requests == []
