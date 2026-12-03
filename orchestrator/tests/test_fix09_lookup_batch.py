"""Fix plan §9 — ``lookup_batch`` must not demand ``module=``.

``lookup_batch`` maps every VA to its module itself (view mode) or
resolves against one local image (single-image mode), so the generic
image-bound ``_need_image`` guard must not run for it. Covered here:

* ``view`` + ``vas`` with NO module reaches ``_lookup_batch_core``
  (patched and asserted) — the guard no longer fires first;
* ``path``/``module`` + ``base`` + ``vas`` works in single-image mode
  (``rva = va - base`` via ``lookup_rva``, records carry
  ``mode: "single_image"``);
* missing both modes gives the single combined error from §9.3.
"""
from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path
from typing import Any

import pytest

if sys.platform == "win32":
    asyncio.set_event_loop_policy(asyncio.WindowsProactorEventLoopPolicy())

from pry import symbols as _sym
from pry.caller import CLIENT_ID
from pry.clients import ClientRegistry
from pry.config import PryConfig, TargetConfig
from pry.findings import FindingsLedger
from pry.ida_bridge import IdaBridge, IdaConfigLite
from pry.leases import LeaseManager
from pry.mcp.tools import Context, build_server
from pry.ownership import OwnershipRegistry
from pry.session import Session

import pry.mcp.tools.symbols as _ts

_COMBINED_ERROR = (
    "lookup_batch needs vas=[…] and either view=<view> (each VA mapped "
    "to its live module; pid= for user VAs) or path=/module= plus base= "
    "(single image)")


def _write_minipe(path: Path) -> None:
    """Minimal PE with an RSDS debug dir (same shape as
    tests/test_symbols.py's helper)."""
    guid = bytes.fromhex("0102030405060708090a0b0c0d0e0f10")
    buf = bytearray(0x400)
    buf[0:2] = b"MZ"
    buf[0x3C:0x40] = (0x40).to_bytes(4, "little")
    buf[0x40:0x44] = b"PE\0\0"
    buf[0x44:0x46] = (0x8664).to_bytes(2, "little")
    buf[0x46:0x48] = (1).to_bytes(2, "little")
    buf[0x54:0x56] = (0xF0).to_bytes(2, "little")
    opt = 0x58
    buf[opt:opt + 2] = (0x20B).to_bytes(2, "little")
    dd = opt + 112
    buf[dd + 48:dd + 52] = (0x1000).to_bytes(4, "little")
    buf[dd + 52:dd + 56] = (28).to_bytes(4, "little")
    sec = opt + 0xF0
    buf[sec + 12:sec + 16] = (0x1000).to_bytes(4, "little")
    buf[sec + 16:sec + 20] = (0x1000).to_bytes(4, "little")
    buf[sec + 20:sec + 24] = (0x200).to_bytes(4, "little")
    entry = bytearray(28)
    entry[12:16] = (2).to_bytes(4, "little")
    entry[16:20] = (0x40).to_bytes(4, "little")
    entry[24:28] = (0x240).to_bytes(4, "little")
    rsds = b"RSDS" + guid + (3).to_bytes(4, "little") + b"ci.pdb\0"
    buf[0x200:0x200 + 28] = entry
    buf[0x240:0x240 + len(rsds)] = rsds
    path.write_bytes(bytes(buf))


class _FakeAgentClient:
    def __init__(self, host: str, port: int, token: str,
                 timeout_ms: int, max_inflight: int = 16) -> None:
        self.host = host
        self.port = port

    async def connect(self) -> None:
        return None

    async def close(self) -> None:
        return None

    async def status(self) -> dict[str, Any]:
        return {"ok": True, "endpoint": f"{self.host}:{self.port}",
                "driver_state": "loaded", "driver_present": True}


async def _server(tmp_path, monkeypatch):
    monkeypatch.setattr("pry.session.AgentClient", _FakeAgentClient)
    monkeypatch.setattr("pry.mcp.tools.AgentClient", _FakeAgentClient)

    async def _noop_probe(host: str, port: int, timeout_s: float = 3.0) -> None:
        return None

    monkeypatch.setattr("pry.session._probe_tcp", _noop_probe)
    cfg = PryConfig()
    cfg.security.authorized_targets = ["127.0.0.0/8"]
    cfg.target = TargetConfig(host="127.0.0.1", port=1)
    cfg.artifacts.dir = str(tmp_path / "artifacts")
    cfg.artifacts.pdb_cache = str(tmp_path / "artifacts" / "symbols")
    (tmp_path / "artifacts").mkdir(parents=True, exist_ok=True)
    session = Session(cfg)
    ledger = FindingsLedger(tmp_path / "artifacts" / "findings.db")
    bridge = IdaBridge(IdaConfigLite.from_config(cfg.ida),
                       tmp_path / "artifacts")
    clients_reg = ClientRegistry()
    ctx = Context(cfg=cfg, session=session, ledger=ledger, bridge=bridge,
                  clients=clients_reg,
                  leases=LeaseManager(publish_event=lambda ev:
                                      asyncio.create_task(
                                          clients_reg.publish(ev))),
                  ownership=OwnershipRegistry())
    return ctx, build_server(ctx)


async def _call(server, tool: str, args: dict) -> dict:
    token = CLIENT_ID.set("peer-B")
    try:
        result = await server.call_tool(tool, args)
    finally:
        CLIENT_ID.reset(token)
    body = getattr(result, "structured_content", None)
    if body is None:
        text = result.content[0].text if result.content else ""
        body = json.loads(text) if text else {}
    if not isinstance(body, dict):
        return body
    merged: dict = {}
    if isinstance(body.get("data"), dict):
        merged.update(body["data"])
    if isinstance(body.get("error"), dict):
        merged.update(body["error"])
    merged.setdefault("ok", body.get("ok"))
    merged.setdefault("kind", body.get("kind"))
    err = body.get("error")
    if isinstance(err, dict) and "kind" in err:
        merged["kind"] = err["kind"]
    return merged


# --------------------------------------------------------------------------- #
# view mode: no module= required, reaches _lookup_batch_core
# --------------------------------------------------------------------------- #

async def test_view_mode_reaches_lookup_batch_core_without_module(
        tmp_path, monkeypatch) -> None:
    ctx, server = await _server(tmp_path, monkeypatch)
    calls: list[dict] = []

    async def _fake_core(ctx, *, view, pid, vas, max_disp=0x400):
        calls.append({"view": view, "pid": pid, "vas": list(vas)})
        return {vas[0]: {"module": "a.dll", "symbol": "FakeFunc",
                         "displacement": 4, "confidence": "high",
                         "rva": 0x1234, "symbol_rva": 0x1234}}

    monkeypatch.setattr(_ts, "_lookup_batch_core", _fake_core)
    body = await _call(server, "symbols_manage", {
        "action": "lookup_batch", "view": "lab2.kernel",
        "vas": ["0x7ff889ab1234"]})
    assert body["ok"] is True, body
    # The image-bound guard no longer eats view-mode calls: the core ran.
    assert calls == [{"view": "lab2.kernel", "pid": 0,
                      "vas": [0x7FF889AB1234]}]
    assert body["view"] == "lab2.kernel"
    rec = body["results"]["0x7ff889ab1234"]
    assert rec["module"] == "a.dll"
    assert rec["symbol"] == "FakeFunc"


# --------------------------------------------------------------------------- #
# single-image mode: path=/module= plus base=
# --------------------------------------------------------------------------- #

async def test_single_image_mode_resolves_via_lookup_rva(
        tmp_path, monkeypatch) -> None:
    ctx, server = await _server(tmp_path, monkeypatch)
    pe = tmp_path / "fake.sys"
    _write_minipe(pe)
    seen: list[tuple[str, int]] = []

    def _fake_lookup_rva(img, rva, *a, **k):
        seen.append((img, rva))
        return {"found": True, "name": "FakeFunc", "rva": 0x1200,
                "displacement": 0x34, "symbol_source": "pdb"}

    monkeypatch.setattr(_sym, "lookup_rva", _fake_lookup_rva)
    body = await _call(server, "symbols_manage", {
        "action": "lookup_batch", "path": str(pe), "base": "0x100000000",
        "vas": ["0x100001234", "0x100000010", "0x999"]})
    assert body["ok"] is True, body
    assert body["mode"] == "single_image"
    # each VA resolved as rva = va - base through lookup_rva (item 1:
    # the wrapper maps the PDB itself).
    assert sorted(seen) == [(str(pe), 0x10), (str(pe), 0x1234)]
    rec = body["results"]["0x100001234"]
    assert rec == {"module": "fake.sys", "symbol": "FakeFunc",
                   "displacement": 0x34, "confidence": "high",
                   "rva": "0x1234", "mode": "single_image"}
    # below-base VA is unresolved, not an error.
    assert body["unresolved"] == [0x999]


async def test_single_image_mode_accepts_module_under_artifacts(
        tmp_path, monkeypatch) -> None:
    ctx, server = await _server(tmp_path, monkeypatch)
    dumps = tmp_path / "artifacts" / "dumps"
    dumps.mkdir(parents=True)
    _write_minipe(dumps / "fake.sys")

    def _fake_lookup_rva(img, rva, *a, **k):
        return {"found": True, "name": "FakeFunc", "rva": rva,
                "displacement": 0, "symbol_source": "pdb"}

    monkeypatch.setattr(_sym, "lookup_rva", _fake_lookup_rva)
    body = await _call(server, "symbols_manage", {
        "action": "lookup_batch", "module": "fake.sys",
        "base": "0xfffff80000000000",
        "vas": ["0xfffff800000c1234"]})
    assert body["ok"] is True, body
    assert body["image"] == "fake.sys"
    rec = body["results"]["0xfffff800000c1234"]
    assert rec["mode"] == "single_image"
    assert rec["rva"] == "0xc1234"


# --------------------------------------------------------------------------- #
# combined error
# --------------------------------------------------------------------------- #

async def test_missing_both_modes_gives_combined_error(
        tmp_path, monkeypatch) -> None:
    ctx, server = await _server(tmp_path, monkeypatch)
    body = await _call(server, "symbols_manage", {
        "action": "lookup_batch", "vas": ["0x1000"]})
    assert body["ok"] is False
    assert body["kind"] == "invalid_parameter"
    assert body["error"] == _COMBINED_ERROR


async def test_base_without_image_also_gives_combined_error(
        tmp_path, monkeypatch) -> None:
    ctx, server = await _server(tmp_path, monkeypatch)
    body = await _call(server, "symbols_manage", {
        "action": "lookup_batch", "base": "0x100000000",
        "vas": ["0x1000000008"]})
    assert body["ok"] is False
    assert body["error"] == _COMBINED_ERROR
