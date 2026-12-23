"""Review fixes: symbols_manage and knowledge_manage.

* resolve accepts module!name in name= / symbol= / names=
* a bare module name picks the most recently dumped image
* knowledge update keeps severity, unknown ids are not_found
* mark_stale ANDs every selector it was given
"""
from __future__ import annotations

import asyncio
import json as _json
import os
from pathlib import Path
from typing import Any

import pytest

from pry import symbols as _sym
from pry.caller import CLIENT_ID
from pry.clients import ClientRegistry
from pry.config import PryConfig, TargetConfig
from pry.findings import FindingsLedger
from pry.ida_bridge import IdaBridge, IdaConfigLite
from pry.leases import LeaseManager
from pry.mcp.tools import Context, build_server
from pry.mcp.tools.symbols import _resolve_image
from pry.ownership import OwnershipRegistry
from pry.session import Session


async def _server(tmp_path, monkeypatch):
    cfg = PryConfig()
    cfg.security.authorized_targets = ["127.0.0.0/8"]
    cfg.target = TargetConfig(host="127.0.0.1", port=1)
    art = tmp_path / "artifacts"
    art.mkdir(parents=True, exist_ok=True)
    cfg.artifacts.dir = str(art)
    cfg.artifacts.pdb_cache = str(art / "symbols")
    object.__setattr__(cfg, "spill_dir", lambda: art / "spill")
    object.__setattr__(cfg, "reports_dir", lambda: tmp_path / "reports")
    session = Session(cfg)
    ledger = FindingsLedger(art / "findings.db")
    bridge = IdaBridge(IdaConfigLite.from_config(cfg.ida), art)
    reg = ClientRegistry()
    ctx = Context(cfg=cfg, session=session, ledger=ledger, bridge=bridge,
                  clients=reg,
                  leases=LeaseManager(publish_event=lambda ev:
                                      asyncio.create_task(reg.publish(ev))),
                  ownership=OwnershipRegistry())
    return ctx, build_server(ctx)


async def _call(server, tool: str, **args: Any) -> dict:
    token = CLIENT_ID.set("peer-B")
    try:
        result = await server.call_tool(tool, args)
    finally:
        CLIENT_ID.reset(token)
    body = getattr(result, "structured_content", None)
    if body is None:
        body = _json.loads(result.content[0].text)
    return body


def _err(body: dict) -> dict:
    return body.get("error") or {}


def _image(tmp_path, name: str, mtime: float | None = None,
           sub: str = "dumps") -> Path:
    d = tmp_path / "artifacts" / sub
    d.mkdir(parents=True, exist_ok=True)
    p = d / name
    p.write_bytes(name.encode())
    if mtime is not None:
        os.utime(p, (1_000_000_000 + mtime,) * 2)   # exFAT starts in 1980
    return p


@pytest.fixture()
def fake_rvas(monkeypatch):
    """dbghelp stand-in: records the image and the bare names asked for."""
    seen: list[tuple[str, list[str]]] = []
    table = {"NtReadFile": 0x1000, "NtClose": 0x2000}

    def _resolve(img, names, *a, **k):
        seen.append((str(img), list(names)))
        out: dict[str, Any] = {n: table.get(n) for n in names}
        out["symbol_source"] = "pdb"
        return out

    monkeypatch.setattr(_sym, "resolve_rvas", _resolve)
    return seen


# --------------------------------------------------------------------------- #
# 9: module!name
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("kwargs,key", [
    ({"name": "ntdll.dll!NtReadFile"}, "ntdll.dll!NtReadFile"),
    ({"symbol": "ntdll.dll!NtReadFile"}, "ntdll.dll!NtReadFile"),
    ({"symbol": "ntdll!NtReadFile"}, "ntdll!NtReadFile"),
    ({"name": "ntdll.dll!NtReadFile", "module": "NTDLL.DLL"},
     "ntdll.dll!NtReadFile"),
    ({"symbol": "ntdll!NtReadFile", "module": "ntdll.dll"},
     "ntdll!NtReadFile"),
])
async def test_resolve_accepts_module_bang_name(
        tmp_path, monkeypatch, fake_rvas, kwargs, key) -> None:
    _ctx, server = await _server(tmp_path, monkeypatch)
    img = _image(tmp_path, "ntdll.dll")
    body = await _call(server, "symbols_manage", action="resolve", **kwargs)
    assert body["ok"] is True, body
    assert list(body["data"]["symbols"]) == [key]
    assert fake_rvas[-1] == (str(img), ["NtReadFile"])
    assert body["data"]["image_path"] == str(img)


async def test_resolve_names_from_one_module(
        tmp_path, monkeypatch, fake_rvas) -> None:
    _ctx, server = await _server(tmp_path, monkeypatch)
    _image(tmp_path, "ntdll.dll")
    body = await _call(server, "symbols_manage", action="resolve",
                       names=["ntdll.dll!NtReadFile", "NtClose",
                              "ntdll!Missing"])
    assert body["ok"] is True, body
    syms = body["data"]["symbols"]
    assert sorted(syms) == ["NtClose", "ntdll.dll!NtReadFile"]
    assert body["data"]["unresolved"] == ["ntdll!Missing"]


@pytest.mark.parametrize("kwargs", [
    {"names": ["ntdll.dll!NtReadFile", "kernel32.dll!ReadFile"]},
    {"name": "ntdll!NtReadFile", "symbol": "kernel32!ReadFile"},
    {"name": "ntdll.dll!"},
    {"symbol": "!NtReadFile"},
])
async def test_resolve_bad_module_bang_name(
        tmp_path, monkeypatch, fake_rvas, kwargs) -> None:
    _ctx, server = await _server(tmp_path, monkeypatch)
    _image(tmp_path, "ntdll.dll")
    body = await _call(server, "symbols_manage", action="resolve", **kwargs)
    assert _err(body)["kind"] == "bad_arg", body
    assert fake_rvas == []


async def test_resolve_disagreeing_module_is_reported(
        tmp_path, monkeypatch, fake_rvas) -> None:
    _ctx, server = await _server(tmp_path, monkeypatch)
    _image(tmp_path, "ntdll.dll")
    body = await _call(server, "symbols_manage", action="resolve",
                       module="ntdll.dll", name="kernel32.dll!ReadFile")
    assert body["ok"] is False
    msg = _err(body)["error"]
    assert "kernel32.dll" in msg and "ntdll.dll" in msg, body


async def test_resolve_without_local_image_keeps_the_dump_guidance(
        tmp_path, monkeypatch, fake_rvas) -> None:
    _ctx, server = await _server(tmp_path, monkeypatch)
    body = await _call(server, "symbols_manage", action="resolve",
                       name="nothere.dll!Foo")
    assert _err(body)["kind"] == "module_not_found", body
    assert "dump_module" in _err(body)["error"]
    assert "nothere.dll" in _err(body)["error"]


# --------------------------------------------------------------------------- #
# 4: a bare module name means the newest dump
# --------------------------------------------------------------------------- #

async def test_bare_module_name_picks_the_newest_dump(
        tmp_path, monkeypatch, fake_rvas) -> None:
    ctx, server = await _server(tmp_path, monkeypatch)
    plain = _image(tmp_path, "ntdll.dll", mtime=1_000_000)
    newer = _image(tmp_path, "ntdll_lab-2_pid4_0123abcd.dll",
                   mtime=3_000_000)
    _image(tmp_path, "ntdll_lab-2_kernel_89abcdef.dll", mtime=2_000_000)
    # look-alikes that are NOT dumps of ntdll.dll
    _image(tmp_path, "ntdll_old.dll", mtime=4_000_000)
    _image(tmp_path, "ntdll_x_lab_pid4_0123abcd.dll", mtime=4_000_000)

    assert _resolve_image(ctx, "NTDLL.dll", "") == (str(newer), "ntdll.dll")
    body = await _call(server, "symbols_manage", action="resolve",
                       module="ntdll.dll", name="NtClose")
    assert body["data"]["image_path"] == str(newer), body
    warning = " ".join(body["warnings"])
    assert str(newer) in warning and "path=" in warning

    os.utime(plain, (1_005_000_000,) * 2)     # re-dumped identical bytes
    assert _resolve_image(ctx, "ntdll.dll", "")[0] == str(plain)


async def test_newest_dump_when_the_plain_name_is_gone(
        tmp_path, monkeypatch) -> None:
    ctx, _server_ = await _server(tmp_path, monkeypatch)
    only = _image(tmp_path, "x_lab_kernel_0123abcd.sys")
    assert _resolve_image(ctx, "x.sys", "") == (str(only), "x.sys")
    # an exact variant name still resolves to itself
    assert _resolve_image(ctx, only.name, "") == (str(only), only.name)


async def test_dumps_still_beat_ingested(tmp_path, monkeypatch) -> None:
    ctx, _server_ = await _server(tmp_path, monkeypatch)
    dumped = _image(tmp_path, "x.sys", mtime=1_000_000)
    _image(tmp_path, "x.sys", mtime=2_000_000, sub="ingested")
    assert _resolve_image(ctx, "x.sys", "")[0] == str(dumped)


# --------------------------------------------------------------------------- #
# 10: knowledge update / add_evidence
# --------------------------------------------------------------------------- #

async def _record(server, **kw: Any) -> str:
    body = await _call(server, "knowledge_manage", action="record", **kw)
    assert body["ok"] is True, body
    return body["data"]["finding_id"]


async def test_update_changes_only_what_was_sent(tmp_path, monkeypatch) -> None:
    ctx, server = await _server(tmp_path, monkeypatch)
    fid = await _record(server, title="t", severity="critical",
                        description="d")
    body = await _call(server, "knowledge_manage", action="update",
                       finding_id=fid, status="confirmed")
    assert body["ok"] is True, body
    f = ctx.ledger.get_finding(fid)
    assert (f.severity, f.status, f.title, f.description) == \
        ("critical", "confirmed", "t", "d")
    # an explicit severity, even the default value, is applied
    await _call(server, "knowledge_manage", action="update",
                finding_id=fid, severity="info")
    assert ctx.ledger.get_finding(fid).severity == "info"


@pytest.mark.parametrize("action", ["update", "add_evidence"])
async def test_unknown_finding_id(tmp_path, monkeypatch, action) -> None:
    ctx, server = await _server(tmp_path, monkeypatch)
    body = await _call(server, "knowledge_manage", action=action,
                       finding_id="nope", status="confirmed", content="x")
    assert _err(body)["kind"] == "not_found", body
    assert ctx.ledger.evidence_for("nope") == []
    body = await _call(server, "knowledge_manage", action=action,
                       content="x")
    assert _err(body)["kind"] == "bad_arg", body


# --------------------------------------------------------------------------- #
# 11: mark_stale
# --------------------------------------------------------------------------- #

def _seed(ledger) -> dict[str, str]:
    s1 = ledger.start_session("lab2:1")
    s2 = ledger.start_session("lab3:1")
    return {"a": ledger.record(s1, "info", "a", "d", module="m.sys"),
            "b": ledger.record(s2, "info", "b", "d", module="m.sys"),
            "c": ledger.record(s1, "info", "c", "d", module="n.sys")}


def _stale(ledger, ids: dict[str, str]) -> list[str]:
    return sorted(k for k, fid in ids.items()
                  if ledger.get_finding(fid).stale)


async def test_mark_stale_ands_module_and_target(tmp_path, monkeypatch) -> None:
    ctx, server = await _server(tmp_path, monkeypatch)
    ids = _seed(ctx.ledger)
    body = await _call(server, "knowledge_manage", action="mark_stale",
                       module="m.sys", target="lab2:1", stale_reason="rebased")
    assert body["data"]["marked"] == 1, body
    assert body["data"]["filters"] == {"module": "m.sys", "target": "lab2:1"}
    assert _stale(ctx.ledger, ids) == ["a"]


async def test_mark_stale_finding_id_with_other_filters(
        tmp_path, monkeypatch) -> None:
    ctx, server = await _server(tmp_path, monkeypatch)
    ids = _seed(ctx.ledger)
    body = await _call(server, "knowledge_manage", action="mark_stale",
                       finding_id=ids["a"], target="lab3:1",
                       stale_reason="rebased")
    assert body["data"]["marked"] == 0, body
    assert _stale(ctx.ledger, ids) == []
    assert ctx.ledger.evidence_for(ids["a"]) == []
    body = await _call(server, "knowledge_manage", action="mark_stale",
                       finding_id=ids["a"], stale_reason="rebased")
    assert body["data"]["marked"] == 1
    assert body["data"]["filters"] == {"finding_id": ids["a"]}
    assert [e.kind for e in ctx.ledger.evidence_for(ids["a"])] == \
        ["stale_reason"]


async def test_mark_stale_unknown_finding_id(tmp_path, monkeypatch) -> None:
    ctx, server = await _server(tmp_path, monkeypatch)
    body = await _call(server, "knowledge_manage", action="mark_stale",
                       finding_id="nope", stale_reason="rebased")
    assert _err(body)["kind"] == "not_found", body
    assert ctx.ledger.evidence_for("nope") == []
