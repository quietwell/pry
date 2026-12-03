"""proc_trace M3: sdk.trace - thin wrappers over the shared TraceSessionManager."""
from __future__ import annotations

import pytest

from pry.config import TraceConfig
from pry.sdk import PrySDK, PryError
from pry.sdk.reader import PRIMARY_VIEW
from pry.trace.session import TraceSessionManager

from .fake_trace import TraceHarness, ev


def manager(tmp_path, client, *, gate=None, ticker_sleep=None) -> TraceSessionManager:
    kwargs = {"sleep": ticker_sleep} if ticker_sleep is not None else {}
    return TraceSessionManager(
        cfg=TraceConfig(), base_dir=tmp_path / "trace",
        client_for=lambda view: client if view == PRIMARY_VIEW else None,
        gate=gate if gate is not None else (lambda machine: None), **kwargs)


async def _never(seconds: float) -> None:
    """A heartbeat sleep that never wakes: the SDK test needs no beats."""
    import asyncio
    await asyncio.sleep(3600)


async def test_sdk_trace_refuses_without_the_orchestrator_manager(tmp_path) -> None:
    sdk = PrySDK(clients={})
    with pytest.raises(PryError, match="trace manager"):
        await sdk.trace.start(image="notepad*.exe")
    with pytest.raises(PryError, match="trace manager"):
        await sdk.trace.stop("trc-1")


async def test_sdk_start_is_gated_like_the_tool(tmp_path) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        refusal = {"ok": False, "class": "denied", "kind": "trust_too_low", "error": "no"}
        mgr = manager(tmp_path, client, gate=lambda machine: refusal, ticker_sleep=_never)
        sdk = PrySDK(clients={PRIMARY_VIEW: client}, trace_manager=mgr, trace_machine="lab")
        try:
            res = await sdk.trace.start(image="notepad*.exe")
        finally:
            await mgr.shutdown()
            await client.close()
    assert res == refusal and h.agent.start_requests == []


async def test_sdk_start_events_and_stop_share_the_manager(tmp_path) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        mgr = manager(tmp_path, client, ticker_sleep=_never)
        sdk = PrySDK(clients={PRIMARY_VIEW: client}, trace_manager=mgr, trace_machine="lab")
        try:
            started = await sdk.trace.start(image=["notepad*.exe"], pids=[4242])
            sid = started["session"]
            h.agent.sessions[sid].events.extend([
                ev(1, "file", "write", "C:\\out\\a.txt"),
                ev(2, "file", "write", "C:\\app.dat?token=s3cr3tvalue"),
                ev(3, "reg", "set", "HKCU\\Run\\x")])
            rows = [r async for r in sdk.trace.events(sid, limit=2)]
            stopped = await sdk.trace.stop(sid, keep=True)
            page = await sdk.trace.query(sid, limit=1)
        finally:
            await mgr.shutdown()
            await client.close()
    assert started["ok"] is True and started["state"] == "running"
    assert [r["id"] for r in rows] == [1, 2, 3]
    assert "s3cr3tvalue" not in str(rows)          # redacted by default, as the tool does
    assert rows[0]["path"] == "C:\\out\\a.txt"
    assert stopped["ok"] is True and stopped["state"] == "stopped" and stopped["kept"] is True
    assert page["ok"] is True and page["shown"] == 1


async def test_sdk_events_reveal_is_explicit(tmp_path) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        mgr = manager(tmp_path, client, ticker_sleep=_never)
        sdk = PrySDK(clients={PRIMARY_VIEW: client}, trace_manager=mgr, trace_machine="lab")
        try:
            started = await sdk.trace.start(pids=[7])
            sid = started["session"]
            h.agent.sessions[sid].events.append(ev(1, "file", "write", "C:\\app.dat?token=abc999x"))
            rows = [r async for r in sdk.trace.events(sid, reveal=["paths"])]
        finally:
            await mgr.shutdown()
            await client.close()
    assert "abc999x" in rows[0]["path"]


async def test_sdk_events_surfaces_agent_errors(tmp_path) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        mgr = manager(tmp_path, client, ticker_sleep=_never)
        sdk = PrySDK(clients={PRIMARY_VIEW: client}, trace_manager=mgr, trace_machine="lab")
        try:
            with pytest.raises(PryError):
                _ = [r async for r in sdk.trace.events("trc-404")]
        finally:
            await mgr.shutdown()
            await client.close()
