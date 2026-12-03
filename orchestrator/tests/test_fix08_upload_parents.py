"""`file_manage upload` create_parents= + legacy parent-missing mapping
(plan fix #8).

Uploading to a remote path whose parent folder did not exist failed with an
opaque "cannot open temp file for write" — no path, no reason. Fix #8 adds
UploadHeader.create_parents (default true) so the agent creates the parents,
plus a real Win32 error on the temp open. Old agents ignore the field; for
them the tool maps the legacy error to kind="parent_missing" with a mkdir
hint after checking the parent with file_list_dir.

Fakes only — no target, no network.
"""
from __future__ import annotations

import asyncio
import hashlib
import json as _json
import types
from pathlib import Path
from typing import Any

from pry.agent_client.files import FilesMixin
from pry.caller import CLIENT_ID
from pry.clients import ClientRegistry
from pry.config import PryConfig, TargetConfig
from pry.findings import FindingsLedger
from pry.ida_bridge import IdaBridge, IdaConfigLite
from pry.leases import LeaseManager
from pry.mcp.tools import Context, build_server
from pry.ownership import OwnershipRegistry
from pry.session import Session

import pry.agent_client.files as _files_mod


# --------------------------------------------------------------------- #
# agent_client level — FilesMixin.file_upload drives the UploadHeader    #
# --------------------------------------------------------------------- #

class _UploadProbe(FilesMixin):
    """FilesMixin with a _call that records the request chunks and
    answers with a canned UploadResponse-shaped message."""

    def __init__(self) -> None:
        self.files = types.SimpleNamespace(Upload=object())
        self.chunks: list[Any] = []
        self.msg: Any = None

    async def _call(self, fn, request, *, timeout=None, **kw):  # noqa: ANN001
        self.chunks = [c async for c in request]
        return self.msg


def _probe_for(tmp_path: Path, payload: bytes = b"fix08") -> tuple[_UploadProbe, Path]:
    src = tmp_path / "src.bin"
    src.write_bytes(payload)
    probe = _UploadProbe()
    probe.msg = types.SimpleNamespace(
        status=types.SimpleNamespace(ok=True, error=""),
        sha256=hashlib.sha256(payload).hexdigest(),
        bytes_written=len(payload))
    return probe, src


async def test_upload_sends_create_parents_true_by_default(tmp_path) -> None:
    probe, src = _probe_for(tmp_path)
    out = await probe.file_upload(str(src), r"C:\pry\t8\a\b\c.txt")
    assert out["ok"] is True
    header = probe.chunks[0].header
    assert header.create_parents is True


async def test_upload_sends_create_parents_false_when_passed(tmp_path) -> None:
    probe, src = _probe_for(tmp_path)
    out = await probe.file_upload(str(src), r"C:\pry\t8\a\b\c.txt",
                                  create_parents=False)
    assert out["ok"] is True
    assert probe.chunks[0].header.create_parents is False


async def test_upload_survives_stub_without_create_parents(
        tmp_path, monkeypatch) -> None:
    """The hasattr guard: a stale generated stub without the field must
    not crash file_upload (the field is then simply not sent)."""

    class _StubHeader:
        def __init__(self, path: str = "", size: int = 0) -> None:
            self.path = path
            self.size = size
            # deliberately NO create_parents attribute

    class _StubChunk:
        def __init__(self, header=None, data=None) -> None:
            self.header = header
            self.data = data

    stub_pb = types.SimpleNamespace(UploadHeader=_StubHeader,
                                    UploadChunk=_StubChunk)
    monkeypatch.setattr(_files_mod, "pb", stub_pb)

    payload = b"stale stub"
    src = tmp_path / "stale.bin"
    src.write_bytes(payload)
    probe = _UploadProbe()
    probe.msg = types.SimpleNamespace(
        status=types.SimpleNamespace(ok=True, error=""),
        sha256=hashlib.sha256(payload).hexdigest(),
        bytes_written=len(payload))

    out = await probe.file_upload(str(src), r"C:\pry\x.bin")
    assert out["ok"] is True
    header = probe.chunks[0].header
    assert isinstance(header, _StubHeader)
    assert not hasattr(header, "create_parents")
    assert header.path == r"C:\pry\x.bin"


# --------------------------------------------------------------------- #
# tool level — file_manage(action='upload')                             #
# --------------------------------------------------------------------- #

class _UploadFake:
    """AgentClient stub recording file_upload / file_list_dir traffic."""

    def __init__(self, host: str, port: int, token: str, timeout_ms: int,
                 max_inflight: int = 16) -> None:
        self.host = host
        self.port = port
        self.last_op_ts: float = 0.0
        self.uploads: list[tuple[str, str, bool]] = []
        self.list_dir_calls: list[str] = []
        self.list_dir_raises: Exception | None = None
        self.upload_result: dict[str, Any] = {
            "ok": True, "sha256": "aa", "bytes_written": 3,
            "local_sha256": "aa"}

    async def connect(self) -> None:
        return None

    async def close(self) -> None:
        return None

    async def status(self) -> dict[str, Any]:
        return {"ok": True, "endpoint": f"{self.host}:{self.port}"}

    async def file_upload(self, local_path: str, remote_path: str, *,
                          timeout_s: float | None = None,
                          create_parents: bool = True) -> dict[str, Any]:
        self.uploads.append((local_path, remote_path, create_parents))
        return dict(self.upload_result)

    async def file_list_dir(self, path: str, recursive: bool = False,
                            max_entries: int = 2000) -> list[dict[str, Any]]:
        self.list_dir_calls.append(path)
        if self.list_dir_raises is not None:
            raise self.list_dir_raises
        return []


async def _build_ctx_and_server(tmp_path, monkeypatch):
    monkeypatch.setattr("pry.session.AgentClient", _UploadFake)
    monkeypatch.setattr("pry.mcp.tools.AgentClient", _UploadFake)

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
    token = CLIENT_ID.set("peer-fix08")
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


async def test_tool_sends_create_parents_default_true(tmp_path, monkeypatch) -> None:
    ctx, server = await _connected(tmp_path, monkeypatch)
    body = await _call(server, "file_manage", {
        "action": "upload", "local_path": "x.bin",
        "remote_path": r"C:\pry\t8\a\b\c.txt",
    })
    assert body["ok"] is not False
    fake = ctx.session.require_client()
    assert fake.uploads[-1][2] is True


async def test_tool_sends_create_parents_false_when_passed(tmp_path, monkeypatch) -> None:
    ctx, server = await _connected(tmp_path, monkeypatch)
    body = await _call(server, "file_manage", {
        "action": "upload", "local_path": "x.bin",
        "remote_path": r"C:\pry\t8\a\b\c.txt",
        "create_parents": False,
    })
    assert body["ok"] is not False
    fake = ctx.session.require_client()
    assert fake.uploads[-1][2] is False


async def test_legacy_error_maps_to_parent_missing(tmp_path, monkeypatch) -> None:
    """An old agent's opaque "cannot open temp file for write" + an
    unlistable parent -> kind=parent_missing with a mkdir hint naming the
    parent folder."""
    ctx, server = await _connected(tmp_path, monkeypatch)
    fake = ctx.session.require_client()
    fake.upload_result = {"ok": False,
                          "error": "cannot open temp file for write",
                          "bytes_written": 0, "sha256": ""}
    fake.list_dir_raises = RuntimeError(
        "list dir (3) The system cannot find the path specified.")
    body = await _call(server, "file_manage", {
        "action": "upload", "local_path": "x.bin",
        "remote_path": r"C:\pry\t8\a\b\c.txt",
    })
    assert body["ok"] is False
    assert body["kind"] == "parent_missing"
    assert "cannot open temp file" in body["error"]
    assert body["hint"] == ("create it first, e.g. exec_manage(run_cmd, "
                            "command='mkdir C:\\pry\\t8\\a\\b')")
    assert fake.list_dir_calls == [r"C:\pry\t8\a\b"]


async def test_legacy_error_with_existing_parent_keeps_original(
        tmp_path, monkeypatch) -> None:
    """When the parent folder IS listable the opaque error is left alone
    (no parent_missing diagnosis)."""
    ctx, server = await _connected(tmp_path, monkeypatch)
    fake = ctx.session.require_client()
    fake.upload_result = {"ok": False,
                          "error": "cannot open temp file for write",
                          "bytes_written": 0, "sha256": ""}
    body = await _call(server, "file_manage", {
        "action": "upload", "local_path": "x.bin",
        "remote_path": r"C:\pry\t8\a\b\c.txt",
    })
    assert body["ok"] is False
    assert body.get("kind") != "parent_missing"
    assert "cannot open temp file" in body["error"]
    assert "hint" not in body or "mkdir" not in body.get("hint", "")
    assert fake.list_dir_calls == [r"C:\pry\t8\a\b"]


async def test_new_agent_error_is_not_mapped(tmp_path, monkeypatch) -> None:
    """A fix-#8 agent's open failure names the path and the Win32 error —
    it must pass through untouched (no legacy re-diagnosis)."""
    ctx, server = await _connected(tmp_path, monkeypatch)
    fake = ctx.session.require_client()
    fake.upload_result = {
        "ok": False,
        "error": "cannot open temp file 'C:\\pry\\t8\\a\\b\\c.txt.pry_tmp' "
                 "for write: CreateFile (5) Access is denied.",
        "bytes_written": 0, "sha256": ""}
    body = await _call(server, "file_manage", {
        "action": "upload", "local_path": "x.bin",
        "remote_path": r"C:\pry\t8\a\b\c.txt",
    })
    assert body["ok"] is False
    assert body.get("kind") != "parent_missing"
    assert "CreateFile (5)" in body["error"]


# --------------------------------------------------------------------- #
# end-to-end: real MCP-visible file_manage entry -> real FilesMixin      #
# -> real pb UploadHeader on the captured stream ("wire" boundary)       #
# --------------------------------------------------------------------- #

class _WireFake(FilesMixin, _UploadFake):
    """Real FilesMixin.file_upload in the loop (FilesMixin must win the
    MRO — _UploadFake.file_upload would shadow it). ``_call`` drains the
    Upload request stream exactly like the gRPC stub would and answers
    with a matching UploadResponse so the integrity check passes."""

    def __init__(self, host: str, port: int, token: str, timeout_ms: int,
                 max_inflight: int = 16) -> None:
        _UploadFake.__init__(self, host, port, token, timeout_ms, max_inflight)
        self.files = types.SimpleNamespace(Upload=object())
        self.wire_chunks: list[Any] = []
        self.wire_error: str = ""

    async def _call(self, fn, request, *, timeout=None, **kw):  # noqa: ANN001
        self.wire_chunks = [c async for c in request]
        payload = b"".join(
            bytes(c.data) for c in self.wire_chunks
            if c.WhichOneof("payload") == "data")
        if self.wire_error:
            return types.SimpleNamespace(
                status=types.SimpleNamespace(ok=False, error=self.wire_error),
                sha256="", bytes_written=0)
        return types.SimpleNamespace(
            status=types.SimpleNamespace(ok=True, error=""),
            sha256=hashlib.sha256(payload).hexdigest(),
            bytes_written=len(payload))


async def _connected_wire(tmp_path, monkeypatch):
    monkeypatch.setattr("pry.session.AgentClient", _WireFake)
    monkeypatch.setattr("pry.mcp.tools.AgentClient", _WireFake)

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
    await _call(server, "target_manage", {"action": "connect"})
    return ctx, server


async def test_e2e_wire_header_false_reaches_client(tmp_path, monkeypatch) -> None:
    """Regression for the lab defect: the REAL MCP-visible file_manage
    entry with create_parents=False must put False on the UploadHeader —
    the whole dispatch path (FastMCP -> handler -> real file_upload ->
    real pb) in one call."""
    ctx, server = await _connected_wire(tmp_path, monkeypatch)
    src = tmp_path / "payload.bin"
    src.write_bytes(b"e2e-false")
    body = await _call(server, "file_manage", {
        "action": "upload", "local_path": str(src),
        "remote_path": r"C:\pry\t8_missing\x\y.txt",
        "create_parents": False,
    })
    assert body["ok"] is not False, body
    fake = ctx.session.require_client()
    assert fake.wire_chunks, "no Upload chunks were sent"
    header = fake.wire_chunks[0].header
    assert header.path == r"C:\pry\t8_missing\x\y.txt"
    assert header.create_parents is False, (
        "create_parents=False was swallowed before the wire header")


async def test_e2e_wire_header_true_by_default(tmp_path, monkeypatch) -> None:
    ctx, server = await _connected_wire(tmp_path, monkeypatch)
    src = tmp_path / "payload.bin"
    src.write_bytes(b"e2e-true")
    body = await _call(server, "file_manage", {
        "action": "upload", "local_path": str(src),
        "remote_path": r"C:\pry\t8\a\b\c.txt",
    })
    assert body["ok"] is not False, body
    fake = ctx.session.require_client()
    assert fake.wire_chunks[0].header.create_parents is True


async def test_e2e_mcp_client_session_carries_false(tmp_path, monkeypatch) -> None:
    """Same as above but through a real MCP client session (tools/list ->
    tools/call over the in-memory transport). This is the layer the lab's
    MCP client binds against: if the published inputSchema lacked
    create_parents, the argument would be dropped right here."""
    from fastmcp import Client

    ctx, server = await _connected_wire(tmp_path, monkeypatch)
    src = tmp_path / "payload.bin"
    src.write_bytes(b"e2e-client")
    async with Client(server) as client:
        tools = await client.list_tools()
        schema = next(t for t in tools if t.name == "file_manage")
        props = (getattr(schema, "input_schema", None)
                 or schema.inputSchema).get("properties", {})
        assert "create_parents" in props, (
            "published inputSchema lacks create_parents — MCP clients "
            "would strip the argument exactly like the lab defect")
        await client.call_tool("file_manage", {
            "action": "upload", "local_path": str(src),
            "remote_path": r"C:\pry\t8_missing\x\y.txt",
            "create_parents": False,
        })
    fake = ctx.session.require_client()
    assert fake.wire_chunks, "no Upload chunks were sent"
    assert fake.wire_chunks[0].header.create_parents is False, (
        "create_parents=False was swallowed in the MCP dispatch path")


async def test_e2e_new_agent_failure_maps_parent_missing(
        tmp_path, monkeypatch) -> None:
    """create_parents=False on a missing parent against a fix-#8 agent:
    the new "cannot open temp file '<path>' for write: CreateFile (3) ..."
    error maps to kind=parent_missing + mkdir hint, and the mapping keeps
    the original error text (path + Win32 error) intact."""
    ctx, server = await _connected_wire(tmp_path, monkeypatch)
    fake = ctx.session.require_client()
    fake.wire_error = (
        "cannot open temp file "
        "'C:\\pry\\t8_missing\\x\\y.txt.pry_tmp' for write: "
        "CreateFile (3) The system cannot find the path specified.")
    fake.list_dir_raises = RuntimeError(
        "list dir (3) The system cannot find the path specified.")
    src = tmp_path / "payload.bin"
    src.write_bytes(b"e2e-parent-missing")
    body = await _call(server, "file_manage", {
        "action": "upload", "local_path": str(src),
        "remote_path": r"C:\pry\t8_missing\x\y.txt",
        "create_parents": False,
    })
    assert body["ok"] is False
    assert body["kind"] == "parent_missing"
    # the mapping must not lose the agent's path + Win32 error detail
    assert "C:\\pry\\t8_missing\\x\\y.txt.pry_tmp" in body["error"]
    assert "CreateFile (3)" in body["error"]
    assert body["hint"] == ("create it first, e.g. exec_manage(run_cmd, "
                            "command='mkdir C:\\pry\\t8_missing\\x')")
    # the wire still carried create_parents=False — the agent was asked
    # NOT to create the parents and refused for exactly that reason.
    assert fake.wire_chunks[0].header.create_parents is False
