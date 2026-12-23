"""Item 9 — ``file_manage(action='download')`` silently overwrote.

With no ``local_path`` EVERY download landed on one shared
``artifacts/download.bin``: the old default read the basename off
``path=`` only, so the documented ``remote_path=`` form always fell
through to the literal. Pulling ``steamservice.exe`` and then
``SteamService.dll`` in one session left one file, and only a sha256
comparison showed the loss.

Covered here:

* the default name is the remote file's own basename (and it is taken
  from ``remote_path=``, the form every caller uses);
* a same-name/different-content clash disambiguates instead of
  overwriting — the first file still has its own bytes afterwards;
* a same-name/same-content repeat is idempotent, not a second copy;
* a target-supplied name cannot escape the artifacts dir;
* an absolute ``local_path=`` is taken as it is, overwrite included, and a
  relative one means ``artifacts/`` — where every other verb looks.
"""
from __future__ import annotations

import asyncio
import hashlib
import json as _json
from pathlib import Path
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

pytestmark = pytest.mark.asyncio


class _DlFake:
    """Fake AgentClient serving a per-remote-path blob."""

    files: dict[str, bytes] = {}

    def __init__(self, host: str, port: int, token: str, timeout_ms: int,
                 max_inflight: int = 16) -> None:
        self.host, self.port, self.token = host, port, token
        self.last_op_ts: float = 0.0

    async def connect(self) -> None:
        return None

    async def close(self) -> None:
        return None

    async def status(self) -> dict[str, Any]:
        return {"ok": True, "endpoint": f"{self.host}:{self.port}",
                "driver_state": "DRIVER_SERVICE", "boot_epoch_ms": 1}

    async def file_download(self, remote_path: str, local_path: str,
                            offset: int = 0, length: int = 0) -> dict:
        data = type(self).files[remote_path]
        Path(local_path).parent.mkdir(parents=True, exist_ok=True)
        Path(local_path).write_bytes(data)
        return {"path": local_path, "bytes": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
                "verified": True}


async def _server(tmp_path, monkeypatch):
    monkeypatch.setattr("pry.session.AgentClient", _DlFake)
    monkeypatch.setattr("pry.mcp.tools.AgentClient", _DlFake)

    async def _noop_probe(host: str, port: int, timeout_s: float = 3.0):
        return None

    monkeypatch.setattr("pry.session._probe_tcp", _noop_probe)
    cfg = PryConfig()
    cfg.security.authorized_targets = ["127.0.0.0/8"]
    cfg.target = TargetConfig(host="127.0.0.1", port=1)
    art = tmp_path / "artifacts"
    (art / "spill").mkdir(parents=True, exist_ok=True)
    cfg.artifacts.dir = str(art)
    session = Session(cfg)
    ledger = FindingsLedger(art / "findings.db")
    bridge = IdaBridge(IdaConfigLite.from_config(cfg.ida), art)
    clients_reg = ClientRegistry()
    leases_mgr = LeaseManager(
        publish_event=lambda ev: asyncio.create_task(clients_reg.publish(ev)))
    ctx = Context(cfg=cfg, session=session, ledger=ledger, bridge=bridge,
                  clients=clients_reg, leases=leases_mgr,
                  ownership=OwnershipRegistry())
    server = build_server(ctx)
    await _call(server, "target_manage", {"action": "connect"})
    return ctx, server, art


async def _call(server, tool: str, args: dict) -> dict:
    token = CLIENT_ID.set("peer-dl")
    try:
        result = await server.call_tool(tool, args)
    finally:
        CLIENT_ID.reset(token)
    body = getattr(result, "structured_content", None)
    if body is None:
        text = result.content[0].text if result.content else ""
        body = _json.loads(text) if text else {}
    merged: dict = {}
    if isinstance(body.get("data"), dict):
        merged.update(body["data"])
    if isinstance(body.get("error"), dict):
        merged.update(body["error"])
    merged.setdefault("ok", body.get("ok"))
    return merged


async def _download(server, remote: str, **kw) -> dict:
    return await _call(server, "file_manage",
                       {"action": "download", "remote_path": remote, **kw})


# ------------------------------------------------- default landing name ----


async def test_default_name_is_the_remote_basename(tmp_path, monkeypatch):
    """The regression: remote_path= must drive the local name."""
    _DlFake.files = {r"C:\Program Files\Steam\bin\steamservice.exe": b"EXE"}
    _ctx, server, art = await _server(tmp_path, monkeypatch)
    body = await _download(server,
                           r"C:\Program Files\Steam\bin\steamservice.exe")
    assert body["ok"] is True, body
    assert Path(body["path"]).name == "steamservice.exe"
    assert Path(body["abs_path"]).read_bytes() == b"EXE"
    assert not (art / "download.bin").exists()


async def test_two_downloads_keep_both_files(tmp_path, monkeypatch):
    """The exact session failure: two pulls, two files, no clobber."""
    _DlFake.files = {r"C:\S\steamservice.exe": b"EXE-payload",
                     r"C:\S\SteamService.dll": b"DLL-payload"}
    _ctx, server, art = await _server(tmp_path, monkeypatch)
    a = await _download(server, r"C:\S\steamservice.exe")
    b = await _download(server, r"C:\S\SteamService.dll")
    assert Path(a["path"]) != Path(b["path"])
    assert (art / "steamservice.exe").read_bytes() == b"EXE-payload"
    assert (art / "SteamService.dll").read_bytes() == b"DLL-payload"


# ----------------------------------------------------- collision rules ----


async def test_same_name_different_bytes_disambiguates(tmp_path, monkeypatch):
    """Two different files with one name: the first must survive intact."""
    _DlFake.files = {r"C:\a\conf.bin": b"FIRST-content",
                     r"C:\b\conf.bin": b"SECOND-content"}
    _ctx, server, art = await _server(tmp_path, monkeypatch)
    first = await _download(server, r"C:\a\conf.bin")
    second = await _download(server, r"C:\b\conf.bin")
    assert second["ok"] is True, second
    assert second["name_collision"] is True
    assert not second.get("reused")
    assert Path(second["path"]) != Path(first["path"])
    # The returned path is what was written, and the original is intact.
    assert Path(second["path"]).read_bytes() == b"SECOND-content"
    assert Path(first["path"]).read_bytes() == b"FIRST-content"
    sha8 = hashlib.sha256(b"SECOND-content").hexdigest()[:8]
    assert Path(second["path"]).name == f"conf_{sha8}.bin"
    # No temp files left behind.
    assert not list(art.glob("*.part"))
    assert not list(art.glob(".*.part"))


async def test_same_name_same_bytes_is_idempotent(tmp_path, monkeypatch):
    """Re-pulling the same file must not grow the store."""
    _DlFake.files = {r"C:\a\conf.bin": b"same-bytes"}
    _ctx, server, art = await _server(tmp_path, monkeypatch)
    first = await _download(server, r"C:\a\conf.bin")
    again = await _download(server, r"C:\a\conf.bin")
    assert again["ok"] is True, again
    assert again["reused"] is True
    assert Path(again["path"]) == Path(first["path"])
    assert [p.name for p in art.iterdir()
            if p.suffix == ".bin"] == ["conf.bin"]


async def test_remote_name_cannot_escape_artifacts(tmp_path, monkeypatch):
    """A target-supplied name is one safe path component, never a path."""
    _DlFake.files = {r"C:\x\..\..\..\Windows\System32\evil.dll": b"NOPE"}
    _ctx, server, art = await _server(tmp_path, monkeypatch)
    body = await _download(server, r"C:\x\..\..\..\Windows\System32\evil.dll")
    assert body["ok"] is True, body
    landed = Path(body["abs_path"])
    assert landed.name == "evil.dll"
    assert landed.parent.resolve() == art.resolve()


# ----------------------------------------------- explicit local_path ----


async def test_local_path_is_unchanged(tmp_path, monkeypatch):
    """Caller-chosen path keeps its exact pre-fix semantics, overwrite
    included — the fix only governs the DEFAULT."""
    _DlFake.files = {r"C:\a\one.bin": b"one", r"C:\a\two.bin": b"two"}
    _ctx, server, art = await _server(tmp_path, monkeypatch)
    dest = art / "pinned.bin"
    a = await _download(server, r"C:\a\one.bin", local_path=str(dest))
    assert Path(a["path"]) == dest
    b = await _download(server, r"C:\a\two.bin", local_path=str(dest))
    assert Path(b["path"]) == dest
    assert dest.read_bytes() == b"two"
    assert "name_collision" not in b


@pytest.mark.parametrize("local,lands_on", [
    ("mine.bin", "mine.bin"),
    ("sub/mine.bin", "sub/mine.bin"),
    (r"artifacts\sub\mine.bin", "sub/mine.bin"),
    ("artifacts", "one.bin"),           # a folder: the file keeps its name
    ("new/", "new/one.bin"),
])
async def test_a_relative_local_path_lands_in_artifacts(
        tmp_path, monkeypatch, local, lands_on):
    """It landed in the orchestrator's working directory, and the ``path`` it
    answered with was one that bin_manage looked for in artifacts/."""
    monkeypatch.chdir(tmp_path)
    _DlFake.files = {r"C:\a\one.bin": b"MZ one"}
    _ctx, server, art = await _server(tmp_path, monkeypatch)
    body = await _download(server, r"C:\a\one.bin", local_path=local)
    assert body["ok"] is True, body
    assert Path(body["path"]) == art / lands_on
    assert (art / lands_on).read_bytes() == b"MZ one"
    assert {p.name for p in tmp_path.iterdir()} == {"artifacts"}
    seen = await _call(server, "bin_manage",
                       {"action": "hashes", "path": body["path"]})
    assert seen["sha256"] == body["sha256"], seen


@pytest.mark.parametrize("local", ["../x.bin", r"..\..\x.bin", "/d/x.bin"])
async def test_a_relative_local_path_cannot_leave_artifacts(
        tmp_path, monkeypatch, local):
    _DlFake.files = {r"C:\a\one.bin": b"one"}
    _ctx, server, art = await _server(tmp_path, monkeypatch)
    body = await _download(server, r"C:\a\one.bin", local_path=local)
    assert body["ok"] is False and body["kind"] == "bad_arg", body
    assert "absolute" in body["hint"]
    assert not (tmp_path / "x.bin").exists()
