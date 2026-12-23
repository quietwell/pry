"""exec_manage background=true + timeout_s deadline.

Cases exercised:

- run_powershell background=true routes through run_detached as
  -EncodedCommand and returns handle_id + the
  detached_status/detached_tail hint
- run_cmd / run_exe background=true take the same path
- timeout_s wraps run_shell/run_detached in an orchestrator-side
  deadline — a slow call lands kind=deadline_exceeded with the
  "spawn may have succeeded" hint on the detached verb
"""
from __future__ import annotations

import asyncio
import base64
import json as _json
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


class _ExecFake:
    """Fake AgentClient — records detached spawns, can stall run_shell.

    Extended for the run_script background-cleanup (fix04) and merged
    detached-tail (fix07) work: uploads/deletes are recorded, every
    spawn registers a mutable status row in ``jobs``, and detached_tail
    honours ``stderr_too`` like the real client."""

    def __init__(self, host: str, port: int, token: str, timeout_ms: int,
                 max_inflight: int = 16) -> None:
        self.host = host
        self.port = port
        self.token = token
        self.last_op_ts: float = 0.0
        self.detached_calls: list[tuple] = []
        self.next_handle = "h-0001"
        self.shell_sleep_s = 0.0
        self.uploads: list[str] = []
        self.deletes: list[tuple[str, bool]] = []
        # handle_id -> detached_status dict; tests flip "running" etc.
        self.jobs: dict[str, dict[str, Any]] = {}
        self.tail_calls: list[tuple] = []
        self.tail_text = {"stdout": "", "stderr": ""}
        self.tail_totals = {"stdout": 0, "stderr": 0}

    async def connect(self) -> None:
        return None

    async def close(self) -> None:
        return None

    async def status(self) -> dict[str, Any]:
        return {"ok": True, "endpoint": f"{self.host}:{self.port}",
                "driver_state": "DRIVER_SERVICE", "boot_epoch_ms": 1}

    async def file_upload(self, local: str, remote: str) -> dict[str, Any]:
        self.uploads.append(remote)
        return {"ok": True}

    async def file_delete(self, path: str,
                          no_trash: bool = False) -> dict[str, Any]:
        self.deletes.append((path, no_trash))
        return {"ok": True}

    async def run_detached(self, cmdline: str, workdir: str = "",
                           stdout_path: str = "", stderr_path: str = "",
                           **kw: Any) -> dict[str, Any]:
        self.detached_calls.append(
            (cmdline, workdir, stdout_path, stderr_path))
        hid = self.next_handle
        self.next_handle = "h-%04d" % (int(hid.split("-")[1]) + 1)
        so = stdout_path or r"C:\Temp\o.log"
        se = stderr_path or r"C:\Temp\e.log"
        self.jobs[hid] = {"ok": True, "running": True, "exit_code": 0,
                          "pid": 4321, "stdout_path": so,
                          "stderr_path": se, "exited_ts": 0,
                          "stdout_size": 0, "stderr_size": 0}
        return {"ok": True, "handle_id": hid, "pid": 4321,
                "stdout_path": so, "stderr_path": se,
                "started_ts": 1}

    async def detached_status(self, handle_id: str) -> dict[str, Any]:
        return dict(self.jobs.get(handle_id, {
            "ok": True, "running": False, "exit_code": 0, "pid": 0,
            "stdout_path": "", "stderr_path": "", "exited_ts": 0,
            "stdout_size": 0, "stderr_size": 0}))

    async def detached_tail(self, handle_id: str, bytes_wanted: int = 65536,
                            stderr_too: bool = True) -> dict[str, Any]:
        self.tail_calls.append((handle_id, bytes_wanted, stderr_too))
        return {"ok": True,
                "stdout_tail": self.tail_text["stdout"],
                "stderr_tail": self.tail_text["stderr"] if stderr_too else "",
                "stdout_total": self.tail_totals["stdout"],
                "stderr_total": (self.tail_totals["stderr"]
                                 if stderr_too else 0)}

    async def detached_kill(self, handle_id: str) -> dict[str, Any]:
        st = self.jobs.setdefault(handle_id, {})
        st["running"] = False
        return {"ok": True, "running": False, "exit_code": 1}

    async def run_shell(self, command: str, shell: str = "cmd",
                        workdir: str = "",
                        timeout_ms: int = 30000) -> dict[str, Any]:
        if self.shell_sleep_s:
            await asyncio.sleep(self.shell_sleep_s)
        return {"exit_code": 0, "output": "done"}

    async def run_exe(self, exe: str, args: list[str] | None = None,
                      workdir: str = "",
                      timeout_ms: int = 30000) -> dict[str, Any]:
        return {"exit_code": 0, "stdout": "ok", "stderr": "",
                "timed_out": False}


async def _build_ctx_and_server(tmp_path, monkeypatch, fake_cls=_ExecFake):
    monkeypatch.setattr("pry.session.AgentClient", fake_cls)
    monkeypatch.setattr("pry.mcp.tools.AgentClient", fake_cls)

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
                  clients=clients_reg, leases=leases_mgr,
                  ownership=ownership_reg)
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


async def test_run_powershell_background_detaches(
        tmp_path, monkeypatch) -> None:
    ctx, server = await _build_ctx_and_server(tmp_path, monkeypatch)
    await _call(server, "target_manage", {"action": "connect"})
    fake = ctx.session.require_client()

    body = await _call(server, "exec_manage", {
        "action": "run_powershell", "command": "Get-Date",
        "background": True})
    assert body["ok"] is True, body
    assert body["handle_id"] == "h-0001"
    assert body["background"] is True
    assert "detached_status" in body["hint"]

    # -EncodedCommand, not -Command: the quoted -Command form lost embedded
    # quotes and runs of spaces.
    cmdline = fake.detached_calls[-1][0]
    assert cmdline.startswith('"powershell.exe"')
    encoded = cmdline.split("-EncodedCommand ", 1)[1]
    assert base64.b64decode(encoded).decode("utf-16-le").endswith("Get-Date")


async def test_run_cmd_and_exe_background(tmp_path,
                                                   monkeypatch) -> None:
    ctx, server = await _build_ctx_and_server(tmp_path, monkeypatch)
    await _call(server, "target_manage", {"action": "connect"})
    fake = ctx.session.require_client()

    body = await _call(server, "exec_manage", {
        "action": "run_cmd", "command": "dir C:\\", "background": True})
    assert body["ok"] is True, body
    cmdline = fake.detached_calls[-1][0]
    assert cmdline.startswith('"cmd.exe"')
    assert "/c" in cmdline

    body = await _call(server, "exec_manage", {
        "action": "run_exe", "exe": "long_task.exe",
        "args_list": ["--flag", "two words"], "background": True})
    assert body["ok"] is True, body
    assert body["handle_id"] == "h-0002"
    cmdline = fake.detached_calls[-1][0]
    assert cmdline.startswith('"long_task.exe"')
    assert '"two words"' in cmdline  # spaces re-quoted


async def test_timeout_s_deadline(tmp_path, monkeypatch) -> None:
    """timeout_s bounds the call; run_detached gets the spawn-may-have-
    succeeded hint."""
    ctx, server = await _build_ctx_and_server(tmp_path, monkeypatch)
    await _call(server, "target_manage", {"action": "connect"})
    fake = ctx.session.require_client()
    fake.shell_sleep_s = 5.0

    body = await _call(server, "exec_manage", {
        "action": "run_powershell", "command": "Start-Sleep 60",
        "timeout_s": 0.2})
    assert body["ok"] is False
    assert body["kind"] == "deadline_exceeded"
    assert "run_detached" in body["hint"]


async def test_run_detached_deadline_hint(tmp_path,
                                                  monkeypatch) -> None:
    ctx, server = await _build_ctx_and_server(tmp_path, monkeypatch)
    await _call(server, "target_manage", {"action": "connect"})
    fake = ctx.session.require_client()

    async def _stall(*a, **kw):
        await asyncio.sleep(5.0)
        return {"ok": True, "handle_id": "h-late"}

    fake.run_detached = _stall  # spawn reply never arrives in time
    body = await _call(server, "exec_manage", {
        "action": "run_detached", "command": "wedged.exe",
        "timeout_s": 0.2})
    assert body["ok"] is False
    assert body["kind"] == "deadline_exceeded"
    assert "spawn may have succeeded" in body["hint"]
