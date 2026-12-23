"""`memory_manage read` hash= / compare_hash= (plan fix #6).

hash='sha256'|'sha1'|'md5' returns the digest of the bytes read instead
of the hex; compare_hash=<hex digest> (case-insensitive) implies the
algorithm from the digest length (64 -> sha256, 40 -> sha1, 32 -> md5)
and adds hash_match. Every read return path hashes exactly the bytes it
returns and reports hashed_bytes; decode values are kept.

Fakes only — no target, no network.
"""
from __future__ import annotations

import asyncio
import hashlib
import json as _json
import struct
from typing import Any

import pytest

from pry.caller import CLIENT_ID
from pry.clients import ClientRegistry
from pry.config import PryConfig, TargetConfig
from pry.findings import FindingsLedger
from pry.ida_bridge import IdaBridge, IdaConfigLite
from pry.leases import LeaseManager
from pry.mcp.tools import Context, build_server
from pry.ownership import OwnershipRegistry
from pry.session import Session

DATA = b"\x01\x02\x03\x04\x05\x06\x07\x08"
DATA2 = b"abcdefgh"


class _HashFake:
    """AgentClient stub — serves canned payloads per VA.

    A payload shorter than the requested size comes back short (the
    read is partial), and ``want_meta=True`` wraps the reply in
    ``(data, meta)`` like the real client. ``mem_va_translate``
    answers from ``.va_map`` for the from_va physical shortcut.
    """

    def __init__(self, host: str, port: int, token: str, timeout_ms: int,
                 max_inflight: int = 16) -> None:
        self.host = host
        self.port = port
        self.last_op_ts: float = 0.0
        self.payloads: dict[int, bytes] = {}
        self.va_map: dict[int, dict[str, Any]] = {}

    async def connect(self) -> None:
        return None

    async def close(self) -> None:
        return None

    async def status(self) -> dict[str, Any]:
        return {"ok": True, "endpoint": f"{self.host}:{self.port}",
                "driver_state": "loaded", "driver_present": True}

    def _bytes(self, addr: int, size: int) -> bytes:
        return self.payloads.get(addr, b"\x00" * size)[:size]

    async def mem_read(self, pid: int, addr: int, size: int, space: str,
                       **kw: Any):
        data = self._bytes(addr, size)
        if kw.get("want_meta"):
            return data, {"read_bytes": len(data),
                          "first_bad_offset": len(data)}
        return data

    async def mem_read_all(self, pid: int, addr: int, size: int, space: str,
                           **kw: Any) -> bytes:
        return self._bytes(addr, size)

    async def mem_va_translate(self, va: int, space: str = "kernel",
                               pid: int = 0) -> dict[str, Any]:
        entry = self.va_map[va]
        return {"pa": entry.get("pa", 0),
                "present": entry.get("present", True),
                "cr3": entry.get("cr3", 0),
                "page_size_shift": entry.get("page_size_shift", 12)}


async def _build_ctx_and_server(tmp_path, monkeypatch):
    monkeypatch.setattr("pry.session.AgentClient", _HashFake)
    monkeypatch.setattr("pry.mcp.tools.AgentClient", _HashFake)

    async def _noop_probe(host: str, port: int, timeout_s: float = 3.0) -> None:
        return None

    monkeypatch.setattr("pry.session._probe_tcp", _noop_probe)
    cfg = PryConfig()
    cfg.security.authorized_targets = ["127.0.0.0/8"]
    cfg.target = TargetConfig(host="127.0.0.1", port=1)
    cfg.artifacts.dir = str(tmp_path / "artifacts")
    (tmp_path / "artifacts").mkdir(parents=True, exist_ok=True)
    session = Session(cfg)
    ledger = FindingsLedger(tmp_path / "artifacts" / "findings.db")
    bridge = IdaBridge(IdaConfigLite.from_config(cfg.ida), tmp_path / "artifacts")
    clients_reg = ClientRegistry()
    ownership_reg = OwnershipRegistry()
    leases_mgr = LeaseManager(
        publish_event=lambda ev: asyncio.create_task(clients_reg.publish(ev)))
    ctx = Context(cfg=cfg, session=session, ledger=ledger, bridge=bridge,
                  clients=clients_reg, leases=leases_mgr, ownership=ownership_reg)
    server = build_server(ctx)
    return ctx, server


async def _call(server, tool: str, args: dict) -> dict:
    token = CLIENT_ID.set("peer-B")
    try:
        result = await server.call_tool(tool, args)
    finally:
        CLIENT_ID.reset(token)
    body = getattr(result, "structured_content", None)
    if body is None:
        text = result.content[0].text if result.content else ""
        body = _json.loads(text) if text else {}
    if not isinstance(body, dict):
        return body
    merged: dict = {}
    if isinstance(body.get("data"), dict):
        merged.update(body["data"])
    # the envelope lifts the producer's coverage block to the top level;
    # surface it so tests can assert completeness alongside the data.
    if isinstance(body.get("coverage"), dict):
        merged.setdefault("coverage", body["coverage"])
    if isinstance(body.get("error"), dict):
        for k, v in body["error"].items():
            merged.setdefault(k, v)
    merged.setdefault("ok", body.get("ok"))
    err = body.get("error")
    if isinstance(err, dict) and "kind" in err:
        merged["kind"] = err["kind"]
    else:
        merged.setdefault("kind", body.get("kind"))
    return merged


async def _connected(tmp_path, monkeypatch):
    ctx, server = await _build_ctx_and_server(tmp_path, monkeypatch)
    await _call(server, "target_manage", {"action": "connect"})
    return ctx, server


async def test_hash_sha256_returns_digest_no_hex(tmp_path, monkeypatch) -> None:
    """hash='sha256' returns the right digest and no hex/ascii bytes."""
    ctx, server = await _connected(tmp_path, monkeypatch)
    ctx.session.require_client().payloads[0x1000] = DATA
    body = await _call(server, "memory_manage", {
        "action": "read", "space": "kernel", "address": "0x1000",
        "size": len(DATA), "options": {"hash": "sha256"},
    })
    assert body["ok"] is not False
    assert body["sha256"] == hashlib.sha256(DATA).hexdigest()
    assert "hex" not in body
    assert "ascii" not in body
    assert body["hashed_bytes"] == len(DATA)


async def test_compare_hash_match_true(tmp_path, monkeypatch) -> None:
    """compare_hash=<digest> implies the algorithm (64 -> sha256) and
    gives hash_match: True — case-insensitively."""
    ctx, server = await _connected(tmp_path, monkeypatch)
    ctx.session.require_client().payloads[0x1000] = DATA
    digest = hashlib.sha256(DATA).hexdigest()
    body = await _call(server, "memory_manage", {
        "action": "read", "space": "kernel", "address": "0x1000",
        "size": len(DATA), "options": {"compare_hash": digest.upper()},
    })
    assert body["hash_match"] is True
    assert body["sha256"] == digest
    assert "hex" not in body


async def test_compare_hash_wrong_digest(tmp_path, monkeypatch) -> None:
    """A wrong digest gives hash_match: False and still reports the
    digest it computed."""
    ctx, server = await _connected(tmp_path, monkeypatch)
    ctx.session.require_client().payloads[0x1000] = DATA
    body = await _call(server, "memory_manage", {
        "action": "read", "space": "kernel", "address": "0x1000",
        "size": len(DATA), "options": {"compare_hash": "0" * 64},
    })
    assert body["hash_match"] is False
    assert body["sha256"] == hashlib.sha256(DATA).hexdigest()


async def test_batch_per_row_hash_overrides_top_level(
        tmp_path, monkeypatch) -> None:
    """Each batch row gets its own digest; a per-row hash= overrides
    the top-level one (and a per-row compare_hash= is honoured)."""
    ctx, server = await _connected(tmp_path, monkeypatch)
    fake = ctx.session.require_client()
    fake.payloads[0x1000] = DATA
    fake.payloads[0x2000] = DATA2
    body = await _call(server, "memory_manage", {
        "action": "read", "space": "kernel",
        "reads": [
            {"va": "0x1000", "size": len(DATA)},
            {"va": "0x2000", "size": len(DATA2), "hash": "md5",
             "compare_hash": hashlib.md5(DATA2).hexdigest()},
        ],
        "options": {"hash": "sha256"},
    })
    assert body["ok"] is not False
    rows = body["results"]
    assert rows[0]["sha256"] == hashlib.sha256(DATA).hexdigest()
    assert "md5" not in rows[0]
    assert rows[0]["hashed_bytes"] == len(DATA)
    assert rows[1]["md5"] == hashlib.md5(DATA2).hexdigest()
    assert "sha256" not in rows[1]
    assert rows[1]["hash_match"] is True
    assert "hex" not in rows[0] and "hex" not in rows[1]


async def test_decode_plus_hash_keeps_values(tmp_path, monkeypatch) -> None:
    """decode= + hash= keeps values (and layout decode info) while the
    hex bytes are dropped."""
    raw = struct.pack("<II", 0x11, 0x22)
    ctx, server = await _connected(tmp_path, monkeypatch)
    ctx.session.require_client().payloads[0x1000] = raw
    body = await _call(server, "memory_manage", {
        "action": "read", "space": "kernel", "address": "0x1000",
        "size": len(raw), "decode": ["u32", "u32"],
        "options": {"hash": "sha256"},
    })
    assert body["values"] == [0x11, 0x22]
    assert "layout" in body
    assert body["sha256"] == hashlib.sha256(raw).hexdigest()
    assert "hex" not in body


async def test_short_read_hashes_what_was_read(tmp_path, monkeypatch) -> None:
    """A read that comes back short still hashes the bytes it got,
    reports hashed_bytes, and keeps the existing partial coverage."""
    got = b"\xaa\xbb\xcc\xdd"
    ctx, server = await _connected(tmp_path, monkeypatch)
    ctx.session.require_client().payloads[0x1000] = got
    body = await _call(server, "memory_manage", {
        "action": "read", "space": "kernel", "address": "0x1000", "size": 8,
        "options": {"hash": "sha256"},
    })
    assert body["sha256"] == hashlib.sha256(got).hexdigest()
    assert body["hashed_bytes"] == len(got)
    assert body["size"] == len(got)
    assert body["coverage"]["status"] == "partial"


async def test_partial_read_hashes_prefix(tmp_path, monkeypatch) -> None:
    """partial=true return path hashes the valid prefix it returns."""
    got = b"\xaa\xbb\xcc\xdd"
    ctx, server = await _connected(tmp_path, monkeypatch)
    ctx.session.require_client().payloads[0x1000] = got
    body = await _call(server, "memory_manage", {
        "action": "read", "space": "kernel", "address": "0x1000", "size": 8,
        "options": {"partial": True, "hash": "sha256"},
    })
    assert body["partial"] is True
    assert body["sha256"] == hashlib.sha256(got).hexdigest()
    assert body["hashed_bytes"] == len(got)
    assert "hex" not in body


async def test_stream_read_hashes_bytes(tmp_path, monkeypatch) -> None:
    """The >4 MiB streaming return path hashes what it streamed."""
    ctx, server = await _connected(tmp_path, monkeypatch)
    ctx.session.require_client().payloads[0x1000] = DATA
    body = await _call(server, "memory_manage", {
        "action": "read", "space": "kernel", "address": "0x1000",
        "size": 5 * 1024 * 1024, "options": {"hash": "sha256"},
    })
    assert body["stream"] is True
    assert body["sha256"] == hashlib.sha256(DATA).hexdigest()
    assert body["hashed_bytes"] == len(DATA)
    assert "hex" not in body


async def test_from_va_physical_hashes_bytes(tmp_path, monkeypatch) -> None:
    """The from_va VA->PA physical shortcut hashes the physical bytes."""
    ctx, server = await _connected(tmp_path, monkeypatch)
    fake = ctx.session.require_client()
    fake.va_map[0x1000] = {"pa": 0x2000, "present": True, "cr3": 0x1AD000}
    fake.payloads[0x2000] = DATA
    body = await _call(server, "memory_manage", {
        "action": "read", "space": "physical", "size": len(DATA),
        "options": {"from_va": "0x1000", "hash": "sha256"},
    })
    assert body["ok"] is not False
    assert body["physical_address"] == "0x2000"
    assert body["sha256"] == hashlib.sha256(DATA).hexdigest()
    assert "hex" not in body


async def test_hash_rejects_unknown_algo(tmp_path, monkeypatch) -> None:
    """An unsupported hash algorithm is refused before any read."""
    ctx, server = await _connected(tmp_path, monkeypatch)
    body = await _call(server, "memory_manage", {
        "action": "read", "space": "kernel", "address": "0x1000", "size": 8,
        "options": {"hash": "crc32"},
    })
    assert body["ok"] is False
    assert body["kind"] == "invalid_parameter"
    assert "sha256" in body.get("error", "")
