"""proc_trace: payload capture options, the payload verb for file writes, and file_reconstruct.

Runs the real tool path against the in-process fake agent. The fake keeps the bytes of
each file write and rebuilds images the way the agent does (writes applied in event
order, zeros in holes), so the hostile-name, hole and cap cases check the orchestrator's
handling of what the agent returns.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from pry.config import TraceConfig
from pry.trace.models import FILE_CAPTURE_DRIVER_MAX
from pry.trace.session import resolve_capture

from .fake_trace import TraceHarness, ev
from .test_trace_verbs import call, err, finish, mk, start_session

SESSION_DIR = "artifacts/trace"


# ---------------------------------------------------------------- capture= forms --

def test_capture_forms_and_defaults() -> None:
    c = TraceConfig()                                   # 1 MiB default, 64 MiB hard
    assert resolve_capture(None, c) == ({}, "", [])
    assert resolve_capture("", c) == ({}, "", [])
    assert resolve_capture("off", c) == ({}, "", [])
    assert resolve_capture("file_write", c) == ({"file_write": 1024**2}, "", [])
    assert resolve_capture(["file_write"], c)[0] == {"file_write": 1024**2}
    assert resolve_capture({"file_write": True}, c)[0] == {"file_write": 1024**2}
    assert resolve_capture({"file_write": 0}, c)[0] == {}
    assert resolve_capture({"file_write": False}, c)[0] == {}
    assert resolve_capture({"file_write": "4096"}, c) == ({"file_write": 4096}, "", [])


def test_capture_sizes_are_clamped_to_the_config_and_the_driver_and_say_so() -> None:
    c = TraceConfig()
    got, problem, warnings = resolve_capture({"file_write": 10 * 1024**2}, c)
    assert got == {"file_write": 1024**2} and problem == ""
    assert any("clamped" in w and "max_payload_bytes" in w for w in warnings), warnings
    c.max_payload_bytes = 8 * 1024**2
    c.hard_max_payload_bytes = 2 * 1024**2
    assert resolve_capture({"file_write": 8 * 1024**2}, c)[0] == {"file_write": 2 * 1024**2}
    c.max_payload_bytes = 64 * 1024**2
    c.hard_max_payload_bytes = 64 * 1024**2
    assert resolve_capture("file_write", c)[0] == {"file_write": FILE_CAPTURE_DRIVER_MAX}


@pytest.mark.parametrize("raw", [
    {"reg_set": True}, "reg_set", ["file_write", "net"], {"file_write": -1},
    {"file_write": "lots"}, {"file_write": 1.5}, 42,
])
def test_capture_refusals_name_the_problem(raw) -> None:
    got, problem, _warnings = resolve_capture(raw, TraceConfig())
    assert got == {} and problem, raw


# --------------------------------------------------------- start with capture --

async def test_capture_is_sent_as_the_agent_option_and_recorded(tmp_path) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client, max_payload_bytes=4096)
        try:
            body = await call(srv, {"action": "start", "target": {"image": ["a.exe"]},
                                    "classes": ["proc", "file"],
                                    "capture": {"file_write": 2048}})
        finally:
            await finish(ctx, client)
    assert body["ok"] is True and body["data"]["capture"] == {"file_write": 2048}
    assert h.agent.start_options == [{"capture_file_write": "2048"}]
    meta = json.loads((tmp_path / "artifacts" / "trace" / body["data"]["session"]
                       / "meta.json").read_text(encoding="utf-8"))
    assert meta["capture"] == {"file_write": 2048}


async def test_oversized_capture_is_clamped_with_a_warning(tmp_path) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client, max_payload_bytes=4096, hard_max_payload_bytes=8192)
        try:
            body = await call(srv, {"action": "start", "target": {"pids": [4242]},
                                    "classes": ["proc", "file"],
                                    "capture": {"file_write": 10**9}})
        finally:
            await finish(ctx, client)
    assert body["ok"] is True
    assert body["data"]["capture"] == {"file_write": 4096}
    assert h.agent.start_options == [{"capture_file_write": "4096"}]
    assert any("clamped" in w for w in body["warnings"]), body["warnings"]


async def test_capture_string_form_uses_the_configured_default(tmp_path) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client, max_payload_bytes=4096)
        try:
            body = await call(srv, {"action": "start", "target": {"pids": [4242]},
                                    "capture": "file_write"})
        finally:
            await finish(ctx, client)
    assert body["ok"] is True and body["data"]["capture"] == {"file_write": 4096}


async def test_no_capture_sends_no_options(tmp_path) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        try:
            await start_session(srv, classes=["proc"])
        finally:
            await finish(ctx, client)
    assert h.agent.start_options == [{}]


async def test_capture_needs_the_file_class(tmp_path) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        try:
            body = await call(srv, {"action": "start", "target": {"pids": [1]},
                                    "classes": ["proc"], "capture": "file_write"})
        finally:
            await finish(ctx, client)
    assert err(body)["kind"] == "bad_arg" and "file" in err(body)["error"]
    assert h.agent.start_requests == []


async def test_capture_without_the_file_class_on_the_agent_is_a_clean_refusal(tmp_path) -> None:
    async with TraceHarness() as h:
        h.agent.unavailable_classes = {"file"}
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        try:
            body = await call(srv, {"action": "start", "target": {"pids": [4242]},
                                    "capture": "file_write"})
        finally:
            await finish(ctx, client)
    assert body["ok"] is False and err(body)["kind"] == "classes_unavailable"
    assert err(body)["class"] == "unavailable"
    assert "capture_file_write" in err(body)["error"]


async def test_unknown_capture_kind_is_bad_arg(tmp_path) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        try:
            body = await call(srv, {"action": "start", "target": {"pids": [1]},
                                    "capture": {"reg_set": 4096}})
        finally:
            await finish(ctx, client)
    assert err(body)["kind"] == "bad_arg" and "reg_set" in err(body)["error"]
    assert h.agent.start_requests == []


async def test_classes_all_is_the_six_default_classes_and_never_syscall_or_object(tmp_path) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        try:
            body = await call(srv, {"action": "start", "target": {"pids": [4242]},
                                    "classes": "all"})
        finally:
            await finish(ctx, client)
    assert body["ok"] is True
    # 'all' asks the agent for the six default classes only: no syscall source, no cost
    assert body["data"]["classes"] == ["proc", "thread", "image", "file", "reg", "handle"]
    assert body["data"]["classes_unavailable"] == []
    assert list(h.agent.start_requests[0].classes) == body["data"]["classes"]
    assert h.agent.start_options[0] == {}
    assert not any("syscall" in w for w in body.get("warnings", [])), body.get("warnings")


# ----------------------------------------------------------- payload verb --

async def test_payload_of_a_file_write_is_written_and_verified(tmp_path) -> None:
    blob = b"hello payload\x00\xff"
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        try:
            sess = await start_session(srv, classes=["file"], capture="file_write")
            h.agent.sessions[sess["session"]].events.append(
                ev(1, "file", "write", "C:\\out\\a.bin", payload=blob))
            body = await call(srv, {"action": "payload", "session_id": sess["session"], "id": 1})
        finally:
            await finish(ctx, client)
    d = body["data"]
    assert body["ok"] is True and d["verified"] is True and d["bytes"] == len(blob)
    assert Path(d["path"]).read_bytes() == blob
    assert Path(d["path"]).parent.name == "payloads"


async def test_payload_of_a_file_write_without_capture_says_why(tmp_path) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        try:
            sess = await start_session(srv, classes=["file"])
            h.agent.sessions[sess["session"]].events.append(ev(1, "file", "write", "C:\\a.bin"))
            body = await call(srv, {"action": "payload", "session_id": sess["session"], "id": 1})
        finally:
            await finish(ctx, client)
    assert body["data"]["has_payload"] is False
    assert "capture='file_write'" in body["data"]["note"]


# --------------------------------------------------------- file_reconstruct --

WRITE_PATH = "C:\\out\\report.bin"


async def _session_with_writes(h: TraceHarness, srv, *, capture: bool, events) -> str:
    kwargs = {"capture": "file_write"} if capture else {}
    sess = await start_session(srv, classes=["proc", "file"], **kwargs)
    h.agent.sessions[sess["session"]].events.extend(events)
    return sess["session"]


async def test_reconstruct_applies_writes_in_order_and_reports_holes(tmp_path) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        try:
            sid = await _session_with_writes(h, srv, capture=True, events=[
                ev(1, "file", "write", WRITE_PATH, payload=b"AAAA", offset=0),
                ev(2, "file", "write", WRITE_PATH, payload=b"BB", offset=2),
                ev(3, "file", "write", WRITE_PATH, payload=b"ZZ", offset=10),
            ])
            body = await call(srv, {"action": "file_reconstruct", "session_id": sid,
                                    "path": WRITE_PATH})
        finally:
            await finish(ctx, client)
    d = body["data"]
    image = b"AABB" + b"\x00" * 6 + b"ZZ"
    assert body["ok"] is True and d["found"] is True and d["writes"] == 3
    assert d["size"] == len(image) and d["agent_size"] == len(image)
    assert d["sha256"] == hashlib.sha256(image).hexdigest()
    assert d["holes"] == [{"offset": 4, "length": 6}] and d["holes_total"] == 1
    assert d["coverage"] == "partial" and d["truncated"] is False
    assert Path(d["path"]).read_bytes() == image
    assert "hole" in d["hint"] and body["coverage"]["status"] == "partial"


async def test_reconstruct_with_no_holes_is_complete(tmp_path) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        try:
            sid = await _session_with_writes(h, srv, capture=True, events=[
                ev(1, "file", "write", WRITE_PATH, payload=b"0123", offset=0),
                ev(2, "file", "write", WRITE_PATH, payload=b"4567", offset=4),
            ])
            body = await call(srv, {"action": "file_reconstruct", "session_id": sid,
                                    "path": WRITE_PATH.lower()})   # case-insensitive match
        finally:
            await finish(ctx, client)
    assert body["data"]["coverage"] == "complete" and body["data"]["holes"] == []
    assert Path(body["data"]["path"]).read_bytes() == b"01234567"


async def test_reconstruct_names_hostile_paths_safely(tmp_path) -> None:
    hostile = "C:\\out\\..\\..\\..\\Windows\\evil.exe"
    cases = [
        ("..\\..\\boot.ini", "boot.ini", True),
        ("CON", "_CON", True),
        ("name with spaces & $.txt", "name_with_spaces_.txt", True),
        ("..", "evil.exe", True),
    ]
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        results = []
        try:
            sid = await _session_with_writes(h, srv, capture=True, events=[
                ev(1, "file", "write", hostile, payload=b"MZ", offset=0)])
            default = await call(srv, {"action": "file_reconstruct", "session_id": sid,
                                       "path": hostile})
            for out, _expect, _changed in cases:
                results.append(await call(srv, {"action": "file_reconstruct", "session_id": sid,
                                               "path": hostile, "out": out}))
        finally:
            await finish(ctx, client)
    reco = (tmp_path / "artifacts" / "trace" / sid / "reconstruct").resolve()
    default_path = Path(default["data"]["path"]).resolve()
    assert default_path.parent == reco and default_path.name.endswith("-evil.exe")
    for (out, expect, _changed), body in zip(cases, results):
        assert body["ok"] is True, body
        path = Path(body["data"]["path"]).resolve()
        assert path.parent == reco, (out, path)
        assert path.name == expect, (out, path.name)
        assert path.read_bytes() == b"MZ"
        assert body["warnings"], out                     # every changed name is said so
    assert not (tmp_path / "artifacts" / "trace" / sid / "boot.ini").exists()


async def test_reconstruct_refuses_a_session_without_capture(tmp_path) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        try:
            sid = await _session_with_writes(h, srv, capture=False, events=[
                ev(1, "file", "write", WRITE_PATH, payload=b"x", offset=0)])
            body = await call(srv, {"action": "file_reconstruct", "session_id": sid,
                                    "path": WRITE_PATH})
        finally:
            await finish(ctx, client)
    assert err(body)["kind"] == "capture_disabled" and err(body)["class"] == "denied"
    assert "capture='file_write'" in err(body)["hint"]
    assert h.agent.reconstruct_requests == []


async def test_reconstruct_refuses_a_session_it_has_no_record_of(tmp_path) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        try:
            h.agent.add_session(sid="trc-foreign", events=[ev(1, "file", "write", WRITE_PATH)])
            body = await call(srv, {"action": "file_reconstruct", "session_id": "trc-foreign",
                                    "path": WRITE_PATH})
        finally:
            await finish(ctx, client)
    assert err(body)["kind"] == "capture_unknown"


async def test_reconstruct_of_an_unwritten_path_is_found_false(tmp_path) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        try:
            sid = await _session_with_writes(h, srv, capture=True, events=[
                ev(1, "file", "write", WRITE_PATH, payload=b"x", offset=0)])
            body = await call(srv, {"action": "file_reconstruct", "session_id": sid,
                                    "path": "C:\\elsewhere.bin"})
        finally:
            await finish(ctx, client)
    assert body["ok"] is True and body["data"]["found"] is False
    assert not (tmp_path / "artifacts" / "trace" / sid / "reconstruct").exists()


async def test_reconstruct_reports_a_write_whose_bytes_were_lost(tmp_path) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        try:
            sid = await _session_with_writes(h, srv, capture=True, events=[
                ev(1, "file", "write", WRITE_PATH, payload=b"XX", offset=0, blob_missing=True),
                ev(2, "file", "write", WRITE_PATH, payload=b"YY", offset=2)])
            body = await call(srv, {"action": "file_reconstruct", "session_id": sid,
                                    "path": WRITE_PATH})
        finally:
            await finish(ctx, client)
    d = body["data"]
    assert d["missing_blobs"] == 1 and d["coverage"] == "partial"
    assert "lost their blob" in d["hint"]


async def test_reconstruct_image_is_capped_and_flagged_truncated(tmp_path) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client, hard_max_payload_bytes=8)
        try:
            sid = await _session_with_writes(h, srv, capture=True, events=[
                ev(1, "file", "write", WRITE_PATH, payload=b"0123456789ABCDEF", offset=0)])
            body = await call(srv, {"action": "file_reconstruct", "session_id": sid,
                                    "path": WRITE_PATH})
        finally:
            await finish(ctx, client)
    d = body["data"]
    assert d["truncated"] is True and d["image_cap_bytes"] == 8 and d["size"] == 8
    assert d["agent_size"] == 16 and d["coverage"] == "partial"
    assert Path(d["path"]).read_bytes() == b"01234567"
    assert "image cap" in d["hint"] and "hard_max_payload_bytes" in d["hint"]
    assert h.agent.reconstruct_requests[-1].max_bytes == 8
