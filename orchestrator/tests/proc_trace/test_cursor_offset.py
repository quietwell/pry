"""trace_manage paging: cursor= pages, offset= is refused only when the caller gives a non-zero one.

The surface turns cursor= into offset= for tools that page by offset, and the agent's cursor is
a decimal sequence number, so these tests send numeric cursors the way the agent answers them.
"""
from __future__ import annotations

import pytest

from .fake_trace import TraceHarness, ev
from .test_trace_verbs import call, err, finish, mk, start_session


def _events(h: TraceHarness, sid: str, n: int = 120) -> None:
    h.agent.sessions[sid].events = [ev(i, "file", "write", "C:\\f\\" + str(i) + ".txt")
                                    for i in range(1, n + 1)]


async def test_cursor_only_pages_from_the_agents_numeric_cursor(tmp_path) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        try:
            sid = (await start_session(srv, classes=["file"]))["session"]
            _events(h, sid)
            first = await call(srv, {"action": "events", "session_id": sid, "limit": 50})
            second = await call(srv, {"action": "events", "session_id": sid, "limit": 50,
                                      "cursor": first["data"]["next_cursor"]})
            third = await call(srv, {"action": "events", "session_id": sid, "limit": 50,
                                     "cursor": "100"})
        finally:
            await finish(ctx, client)
    assert first["data"]["next_cursor"] == "50"
    assert second["ok"] is True, second
    assert [r["id"] for r in second["data"]["rows"]][:2] == [51, 52]
    assert [r["id"] for r in third["data"]["rows"]][0] == 101


async def test_offset_alone_is_refused_when_non_zero(tmp_path) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        try:
            sid = (await start_session(srv, classes=["file"]))["session"]
            _events(h, sid, 10)
            body = await call(srv, {"action": "events", "session_id": sid, "offset": 5})
        finally:
            await finish(ctx, client)
    assert body["ok"] is False and err(body)["kind"] == "bad_arg"
    assert "offset is not used" in err(body)["error"] and "cursor=" in err(body)["error"]


async def test_offset_zero_alone_is_the_default_and_is_accepted(tmp_path) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        try:
            sid = (await start_session(srv, classes=["file"]))["session"]
            _events(h, sid, 10)
            body = await call(srv, {"action": "events", "session_id": sid, "offset": 0})
        finally:
            await finish(ctx, client)
    assert body["ok"] is True and [r["id"] for r in body["data"]["rows"]][0] == 1


async def test_offset_zero_with_a_cursor_pages(tmp_path) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        try:
            sid = (await start_session(srv, classes=["file"]))["session"]
            _events(h, sid)
            body = await call(srv, {"action": "events", "session_id": sid, "offset": 0,
                                    "cursor": "50", "limit": 5})
        finally:
            await finish(ctx, client)
    assert body["ok"] is True and [r["id"] for r in body["data"]["rows"]] == [51, 52, 53, 54, 55]


async def test_offset_and_cursor_together_are_refused_when_the_offset_is_non_zero(tmp_path) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        try:
            sid = (await start_session(srv, classes=["file"]))["session"]
            _events(h, sid)
            body = await call(srv, {"action": "events", "session_id": sid, "offset": 7,
                                    "cursor": "50"})
        finally:
            await finish(ctx, client)
    assert body["ok"] is False and "offset is not used" in err(body)["error"]


async def test_find_pages_with_a_cursor_too(tmp_path) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        try:
            sid = (await start_session(srv, classes=["file"]))["session"]
            _events(h, sid)
            first = await call(srv, {"action": "find", "session_id": sid, "filter": "C:",
                                     "limit": 40})
            second = await call(srv, {"action": "find", "session_id": sid, "filter": "C:",
                                      "limit": 40, "cursor": first["data"]["next_cursor"]})
        finally:
            await finish(ctx, client)
    assert second["ok"] is True and [r["id"] for r in second["data"]["rows"]][0] == 41


async def test_a_malformed_cursor_is_a_bad_arg_from_the_agent(tmp_path) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        try:
            sid = (await start_session(srv, classes=["file"]))["session"]
            _events(h, sid)
            body = await call(srv, {"action": "events", "session_id": sid, "cursor": "off:50"})
        finally:
            await finish(ctx, client)
    assert body["ok"] is False and err(body)["class"] == "bad_arg"


@pytest.mark.parametrize("verb", ["events", "find"])
async def test_the_cursor_never_turns_into_an_offset_error(tmp_path, verb) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        try:
            sid = (await start_session(srv, classes=["file"]))["session"]
            _events(h, sid)
            args = {"action": verb, "session_id": sid, "cursor": "10"}
            if verb == "find":
                args["filter"] = "C:"
            body = await call(srv, args)
        finally:
            await finish(ctx, client)
    assert "offset is not used" not in str(body), body
