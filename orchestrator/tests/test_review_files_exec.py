"""Review fixes: file_manage, exec_manage, net_manage / tls_manage.

* list_dir honours remote_path, pages, and reports the agent's entry cap
* downloads never share a ``.partial`` file or clobber each other
* module dumps never overwrite a different image
* PowerShell / batch scripts keep non-ASCII text
* background runs forward the log paths and keep quoting intact
* net_manage / tls_manage default to the machine's .user view
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import json as _json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from pry.agent_client.files import FilesMixin, TransferIntegrityError
from pry.caller import CLIENT_ID
from pry.clients import ClientRegistry
from pry.config import PryConfig, TargetConfig
from pry.findings import FindingsLedger
from pry.generated import pry_pb2 as pb
from pry.ida_bridge import IdaBridge, IdaConfigLite
from pry.leases import LeaseManager
from pry.mcp.tools import Context, build_server
from pry.ownership import OwnershipRegistry
from pry.session import Session

windows_only = pytest.mark.skipif(sys.platform != "win32",
                                  reason="needs powershell.exe / cmd.exe")
_NO_WINDOW = 0x08000000 if sys.platform == "win32" else 0


class _Fake:
    """Fake AgentClient covering the verbs these tests drive."""

    def __init__(self, host: str, port: int, token: str, timeout_ms: int,
                 max_inflight: int = 16) -> None:
        self.host, self.port = host, port
        self.endpoint = f"{host}:{port}"
        self.last_op_ts = 0.0
        self.entries: list[dict[str, Any]] | None = None
        self.list_calls: list[tuple[str, bool, int]] = []
        self.uploads: list[tuple[str, bytes]] = []
        self.detached: list[dict[str, Any]] = []
        self.run_exe_calls: list[tuple[str, list[str]]] = []
        self.net_calls: list[str] = []
        self.blobs: dict[str, bytes] = {}
        self.module_bytes: bytes | None = None

    async def connect(self) -> None:
        return None

    async def close(self) -> None:
        return None

    async def status(self) -> dict[str, Any]:
        return {"ok": True, "endpoint": self.endpoint,
                "driver_state": "DRIVER_SERVICE", "driver_present": True,
                "boot_epoch_ms": 1}

    # -- files
    async def file_list_dir(self, path: str, recursive: bool = False,
                            max_entries: int = 2000) -> list[dict[str, Any]]:
        self.list_calls.append((path, recursive, max_entries))
        rows = self.entries or []
        return list(rows[:max_entries])

    async def file_upload(self, local: str, remote: str,
                          **kw: Any) -> dict[str, Any]:
        self.uploads.append((remote, Path(local).read_bytes()))
        return {"ok": True}

    async def file_delete(self, path: str,
                          no_trash: bool = False) -> dict[str, Any]:
        return {"ok": True}

    async def file_download(self, remote_path: str, local_path: str,
                            offset: int = 0, length: int = 0) -> dict[str, Any]:
        data = self.blobs.get(remote_path, b"x")
        await asyncio.sleep(0.01)      # let a racing download interleave
        Path(local_path).parent.mkdir(parents=True, exist_ok=True)
        Path(local_path).write_bytes(data)
        return {"path": local_path, "bytes": len(data),
                "sha256": hashlib.sha256(data).hexdigest(), "verified": True}

    async def file_dump_module(self, pid: int, module: str, local_path: str,
                               **kw: Any) -> dict[str, Any]:
        data = self.module_bytes
        if data is None:
            data = f"image {self.port} pid {pid}".encode()
        await asyncio.sleep(0.01)
        Path(local_path).parent.mkdir(parents=True, exist_ok=True)
        Path(local_path).write_bytes(data)
        return {"path": local_path, "bytes": len(data),
                "sha256": hashlib.sha256(data).hexdigest(), "sections": []}

    # -- exec
    async def run_detached(self, cmdline: str, workdir: str = "",
                           stdout_path: str = "", stderr_path: str = "",
                           hidden_window: bool = True, log_path: str = "",
                           env: dict[str, str] | None = None) -> dict[str, Any]:
        self.detached.append({"cmdline": cmdline, "stdout_path": stdout_path,
                              "stderr_path": stderr_path,
                              "log_path": log_path})
        return {"ok": True, "handle_id": f"h{len(self.detached)}", "pid": 7}

    async def run_exe(self, exe: str, args: list[str] | None = None,
                      workdir: str = "",
                      timeout_ms: int = 30000) -> dict[str, Any]:
        self.run_exe_calls.append((exe, list(args or [])))
        return {"exit_code": 0, "stdout": "ok", "stderr": "",
                "timed_out": False}

    async def run_shell(self, command: str, shell: str = "cmd",
                        workdir: str = "",
                        timeout_ms: int = 30000) -> dict[str, Any]:
        return {"exit_code": 0, "output": "done"}

    # -- net / tls
    async def net_list(self, **kw: Any) -> dict[str, Any]:
        self.net_calls.append("net_list")
        return {"ok": True, "items": []}

    async def net_interfaces(self, **kw: Any) -> dict[str, Any]:
        self.net_calls.append("net_interfaces")
        return {"ok": True, "items": []}

    async def tls_list(self, **kw: Any) -> dict[str, Any]:
        self.net_calls.append("tls_list")
        return {"ok": True, "hooks": []}


async def _server(tmp_path, monkeypatch, views=("lab.kernel",),
                  cls=_Fake):
    monkeypatch.setattr("pry.session.AgentClient", cls)
    monkeypatch.setattr("pry.mcp.tools.AgentClient", cls)

    async def _noop_probe(host: str, port: int, timeout_s: float = 3.0) -> None:
        return None

    monkeypatch.setattr("pry.session._probe_tcp", _noop_probe)
    cfg = PryConfig()
    cfg.security.authorized_targets = ["127.0.0.0/8"]
    cfg.target = TargetConfig(host="127.0.0.1", port=1)
    art = tmp_path / "artifacts"
    art.mkdir(parents=True, exist_ok=True)
    cfg.artifacts.dir = str(art)
    cfg.scratchpad.dir = str(tmp_path / "scratchpad")
    monkeypatch.delenv("PRY_SCRATCHPAD_DIR", raising=False)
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
    server = build_server(ctx)
    for i, view in enumerate(views):
        # one host per machine label, so two machines stay two boxes
        machine = view.rsplit(".", 1)[0]
        host = "127.0.0.%d" % (1 + sorted({v.rsplit(".", 1)[0]
                                           for v in views}).index(machine))
        token = CLIENT_ID.set("peer-A")
        try:
            await session.connect(host=host, port=50000 + i, name=view)
        finally:
            CLIENT_ID.reset(token)
    return ctx, server


async def _call(server, tool: str, **args: Any) -> dict:
    """The raw envelope."""
    token = CLIENT_ID.set("peer-A")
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


def _client(ctx, view: str = "lab.kernel") -> _Fake:
    return ctx.session.require_client(view)


# --------------------------------------------------------------------------- #
# 1 + 2: list_dir
# --------------------------------------------------------------------------- #

def _rows(n: int) -> list[dict[str, Any]]:
    return [{"name": f"C:\\d\\f{i:05d}", "dir": False, "size": i}
            for i in range(n)]


async def test_list_dir_takes_remote_path(tmp_path, monkeypatch) -> None:
    ctx, server = await _server(tmp_path, monkeypatch)
    _client(ctx).entries = _rows(3)
    body = await _call(server, "file_manage", action="list_dir",
                       remote_path=r"C:\Windows\System32\drivers")
    assert body["ok"] is True, body
    assert _client(ctx).list_calls[-1][0] == r"C:\Windows\System32\drivers"
    assert len(body["data"]["items"]) == 3
    assert body["coverage"]["status"] == "complete"

    body = await _call(server, "file_manage", action="list_dir",
                       path=r"C:\x")
    assert _client(ctx).list_calls[-1][0] == r"C:\x"
    # the same value under both names is not a conflict
    body = await _call(server, "file_manage", action="list_dir",
                       path=r"C:\y", remote_path=r"C:\y")
    assert body["ok"] is True, body


@pytest.mark.parametrize("args", [
    {},
    {"path": r"C:\a", "remote_path": r"C:\b"},
])
async def test_list_dir_bad_arg(tmp_path, monkeypatch, args) -> None:
    ctx, server = await _server(tmp_path, monkeypatch)
    body = await _call(server, "file_manage", action="list_dir", **args)
    assert body["ok"] is False
    assert _err(body)["kind"] == "bad_arg", body
    assert _client(ctx).list_calls == []


async def test_list_dir_pages_like_other_lists(tmp_path, monkeypatch) -> None:
    ctx, server = await _server(tmp_path, monkeypatch)
    _client(ctx).entries = _rows(10)
    body = await _call(server, "file_manage", action="list_dir",
                       remote_path=r"C:\d", limit=4, offset=2,
                       fields=["size"])
    assert [r["size"] for r in body["data"]["items"]] == [2, 3, 4, 5]
    assert all(list(r) == ["size"] for r in body["data"]["items"])
    assert body["summary"]["item_total"] == 10
    assert body["summary"]["next_cursor"] == "offset:6"
    body = await _call(server, "file_manage", action="list_dir",
                       remote_path=r"C:\d", limit=4, cursor="offset:8")
    assert [r["size"] for r in body["data"]["items"]] == [8, 9]
    body = await _call(server, "file_manage", action="list_dir",
                       remote_path=r"C:\d", summary=True)
    assert body["data"]["items"] == []
    assert body["summary"]["item_total"] == 10
    body = await _call(server, "file_manage", action="list_dir",
                       remote_path=r"C:\d", filter="f00007")
    assert [r["size"] for r in body["data"]["items"]] == [7]


async def test_list_dir_reports_the_entry_cap(tmp_path, monkeypatch) -> None:
    ctx, server = await _server(tmp_path, monkeypatch)
    _client(ctx).entries = _rows(2500)
    body = await _call(server, "file_manage", action="list_dir",
                       remote_path=r"C:\d", limit=50)
    assert body["coverage"]["status"] == "partial", body
    assert body["data"]["truncated_agent"] is True
    assert body["summary"]["truncated"] is True
    assert any("2000" in w and "offset=" in w for w in body["warnings"])

    # paging past the cap asks the agent for more
    body = await _call(server, "file_manage", action="list_dir",
                       remote_path=r"C:\d", limit=200, offset=2400)
    assert [r["size"] for r in body["data"]["items"]] == list(range(2400, 2500))
    assert body["coverage"]["status"] == "complete", body


async def test_upload_accepts_path_alias(tmp_path, monkeypatch) -> None:
    ctx, server = await _server(tmp_path, monkeypatch)
    src = tmp_path / "x.bin"
    src.write_bytes(b"abc")
    body = await _call(server, "file_manage", action="upload",
                       local_path=str(src), path=r"C:\Temp\x.bin")
    assert body["ok"] is True, body
    assert _client(ctx).uploads[-1] == (r"C:\Temp\x.bin", b"abc")
    body = await _call(server, "file_manage", action="upload",
                       local_path=str(src))
    assert _err(body)["kind"] == "bad_arg", body
    body = await _call(server, "file_manage", action="upload",
                       local_path=str(src), path=r"C:\a",
                       remote_path=r"C:\b")
    assert _err(body)["kind"] == "bad_arg", body
    assert len(_client(ctx).uploads) == 1


async def test_recursive_download_of_capped_listing(
        tmp_path, monkeypatch) -> None:
    ctx, server = await _server(tmp_path, monkeypatch)
    _client(ctx).entries = (
        [{"name": f"C:\\d\\sub{i}", "dir": True, "size": 0}
         for i in range(1997)]
        + [{"name": f"C:\\d\\f{i}", "dir": False, "size": 1}
           for i in range(3)]
        + [{"name": "C:\\d\\unlisted", "dir": False, "size": 1}])
    body = await _call(server, "file_manage", action="download",
                       remote_path=r"C:\d", recursive=True)
    data = body["data"]
    assert data["counts"]["downloaded"] == 3
    assert data["capped"] is True, body
    assert data["listing_truncated"] is True
    assert body["coverage"]["status"] == "partial"
    assert any("2000" in w for w in body["warnings"])


async def test_recursive_download_of_full_listing_is_complete(
        tmp_path, monkeypatch) -> None:
    ctx, server = await _server(tmp_path, monkeypatch)
    _client(ctx).entries = [{"name": "C:\\d\\a", "dir": False, "size": 1}]
    body = await _call(server, "file_manage", action="download",
                       remote_path=r"C:\d", recursive=True)
    assert "capped" not in body["data"]
    assert not body.get("warnings")


# --------------------------------------------------------------------------- #
# 3: concurrent downloads
# --------------------------------------------------------------------------- #

class _Chunk:
    def __init__(self, which: str, header: Any = None,
                 data: bytes = b"") -> None:
        self._which, self.header, self.data = which, header, data

    def WhichOneof(self, _name: str) -> str:
        return self._which


class _Streamer(FilesMixin):
    class files:  # noqa: N801 — mirrors the stub attribute
        Download = None

    def __init__(self, data: bytes, delay: float, *,
                 short: bool = False) -> None:
        self.data, self.delay, self.short = data, delay, short

    async def _stream(self, fn, req, **kw):
        header = pb.DownloadHeader(size=len(self.data),
                                   sha256=hashlib.sha256(self.data).hexdigest())
        yield _Chunk("header", header)
        end = len(self.data) // 2 if self.short else len(self.data)
        for off in range(0, end, 1000):
            await asyncio.sleep(self.delay)
            yield _Chunk("data", data=self.data[off:min(off + 1000, end)])


async def test_concurrent_downloads_do_not_share_a_partial(tmp_path) -> None:
    dest = tmp_path / "pry_kernel.log"
    a, b = _Streamer(b"A" * 8000, 0.005), _Streamer(b"B" * 3000, 0.02)
    ra, rb = await asyncio.gather(a.file_download("x", str(dest)),
                                  b.file_download("x", str(dest)))
    assert ra["sha256"] == hashlib.sha256(a.data).hexdigest()
    assert rb["sha256"] == hashlib.sha256(b.data).hexdigest()
    # whichever landed last, the file is one transfer, never a mix
    assert dest.read_bytes() in (a.data, b.data)
    assert [p.name for p in tmp_path.iterdir()] == ["pry_kernel.log"]


async def test_download_cancel_and_truncation_leave_no_partial(
        tmp_path) -> None:
    dest = tmp_path / "f.bin"
    task = asyncio.create_task(
        _Streamer(b"A" * 8000, 0.05).file_download("x", str(dest)))
    await asyncio.sleep(0.12)
    assert any(p.name.endswith(".partial") for p in tmp_path.iterdir())
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert list(tmp_path.iterdir()) == []
    with pytest.raises(TransferIntegrityError):
        await _Streamer(b"A" * 8000, 0, short=True).file_download("x", str(dest))
    assert list(tmp_path.iterdir()) == []


async def test_racing_default_downloads_keep_both_files(
        tmp_path, monkeypatch) -> None:
    """Both calls see a free name before either has written it."""
    ctx, server = await _server(tmp_path, monkeypatch)
    _client(ctx).blobs = {r"C:\a\log.txt": b"FIRST",
                          r"C:\b\log.txt": b"SECOND"}
    ra, rb = await asyncio.gather(
        _call(server, "file_manage", action="download",
              remote_path=r"C:\a\log.txt"),
        _call(server, "file_manage", action="download",
              remote_path=r"C:\b\log.txt"))
    for body, want in ((ra, b"FIRST"), (rb, b"SECOND")):
        data = body["data"]
        assert Path(data["abs_path"]).read_bytes() == want, body
        assert data["sha256"] == hashlib.sha256(want).hexdigest()
    assert ra["data"]["path"] != rb["data"]["path"]
    names = sorted(p.name for p in (tmp_path / "artifacts").iterdir()
                   if p.name.startswith(("log", ".log")))
    assert len(names) == 2 and "log.txt" in names, names


# --------------------------------------------------------------------------- #
# 4: module dumps
# --------------------------------------------------------------------------- #

def _dumps(tmp_path) -> Path:
    return tmp_path / "artifacts" / "dumps"


async def _dump(server, **kw: Any) -> dict:
    body = await _call(server, "file_manage", action="dump_module", **kw)
    assert body["ok"] is True, body
    return body


async def test_dump_never_overwrites_different_bytes(
        tmp_path, monkeypatch) -> None:
    ctx, server = await _server(tmp_path, monkeypatch)
    first = await _dump(server, pid=4, module="ntdll.dll")
    assert Path(first["data"]["path"]) == _dumps(tmp_path) / "ntdll.dll"
    assert not first.get("warnings")

    second = await _dump(server, pid=8, module="ntdll.dll")
    other = Path(second["data"]["path"])
    sha8 = second["data"]["sha256"][:8]
    assert other.name == f"ntdll_lab_pid8_{sha8}.dll", second
    assert other.read_bytes().endswith(b"pid 8")
    assert (_dumps(tmp_path) / "ntdll.dll").read_bytes().endswith(b"pid 4")
    warning = " ".join(second["warnings"])
    assert str(other) in warning and "different image" in warning
    assert str(other) in second["data"]["ida_hint"]
    assert [p.name for p in _dumps(tmp_path).iterdir()
            if p.name.startswith(".")] == []


async def test_dump_of_identical_bytes_reuses_and_refreshes(
        tmp_path, monkeypatch) -> None:
    ctx, server = await _server(tmp_path, monkeypatch)
    _client(ctx).module_bytes = b"SAME"
    await _dump(server, pid=4, module="ntdll.dll")
    plain = _dumps(tmp_path) / "ntdll.dll"
    os.utime(plain, (1_000_000_000, 1_000_000_000))
    again = await _dump(server, pid=8, module="ntdll.dll")
    assert Path(again["data"]["path"]) == plain
    assert plain.stat().st_mtime > 1_500_000_000
    assert not again.get("warnings")
    assert [p.name for p in _dumps(tmp_path).iterdir()] == ["ntdll.dll"]


async def test_concurrent_dumps_keep_both_images(
        tmp_path, monkeypatch) -> None:
    ctx, server = await _server(tmp_path, monkeypatch,
                                views=("lab.kernel", "box_2.kernel"))
    a, b = await asyncio.gather(
        _dump(server, module="x.sys", kernel=True, name="lab.kernel"),
        _dump(server, module="x.sys", kernel=True, name="box_2.kernel"))
    pa, pb_ = Path(a["data"]["path"]), Path(b["data"]["path"])
    assert pa != pb_
    assert pa.read_bytes() != pb_.read_bytes()
    variant = pb_ if pa.name == "x.sys" else pa
    assert variant.name.startswith(("x_lab_kernel_", "x_box-2_kernel_"))


async def test_dump_explicit_local_path_still_overwrites(
        tmp_path, monkeypatch) -> None:
    ctx, server = await _server(tmp_path, monkeypatch)
    dest = tmp_path / "mine.dll"
    dest.write_bytes(b"old")
    body = await _dump(server, pid=4, module="ntdll.dll", local_path=str(dest))
    assert Path(body["data"]["path"]) == dest
    assert dest.read_bytes().endswith(b"pid 4")
    assert not body.get("warnings")


async def test_dump_to_a_relative_local_path_lands_in_artifacts(
        tmp_path, monkeypatch) -> None:
    ctx, server = await _server(tmp_path, monkeypatch)
    body = await _dump(server, pid=4, module="ntdll.dll", local_path="n4.dll")
    want = Path(ctx.cfg.artifacts_dir()) / "n4.dll"
    assert Path(body["data"]["path"]) == want
    assert want.read_bytes().endswith(b"pid 4")
    assert str(want) in body["data"]["ida_hint"]


async def test_failed_dump_leaves_nothing_behind(
        tmp_path, monkeypatch) -> None:
    ctx, server = await _server(tmp_path, monkeypatch)

    async def _boom(pid, module, local_path, **kw):
        Path(local_path).parent.mkdir(parents=True, exist_ok=True)
        Path(local_path).write_bytes(b"half")
        raise RuntimeError("stream broke")

    _client(ctx).file_dump_module = _boom
    body = await _call(server, "file_manage", action="dump_module",
                       pid=4, module="ntdll.dll")
    assert body["ok"] is False
    assert list(_dumps(tmp_path).iterdir()) == []


# --------------------------------------------------------------------------- #
# 5: non-ASCII scripts
# --------------------------------------------------------------------------- #

_PS_NONASCII = "Write-Output ([int[]][char[]]'h\u00e9\u4e2d' -join ',')\n" \
               "Write-Output 'h\u00e9\u4e2d'\n"
_BOM = b"\xef\xbb\xbf"


async def _run_script(tmp_path, monkeypatch, **kw: Any) -> tuple[dict, bytes]:
    ctx, server = await _server(tmp_path, monkeypatch)
    body = await _call(server, "exec_manage", action="run_script", **kw)
    assert body["ok"] is True, body
    return body, _client(ctx).uploads[-1][1]


@pytest.mark.parametrize("lead", ["", "\ufeff"])
async def test_inline_ps1_gets_exactly_one_bom(
        tmp_path, monkeypatch, lead) -> None:
    _body, sent = await _run_script(
        tmp_path, monkeypatch, script=lead + _PS_NONASCII, shell="powershell")
    assert sent.startswith(_BOM)
    assert sent.count(_BOM) == 1
    assert "h\u00e9\u4e2d" in sent.decode("utf-8-sig")


@windows_only
async def test_inline_ps1_runs_with_non_ascii_intact(
        tmp_path, monkeypatch) -> None:
    _body, sent = await _run_script(
        tmp_path, monkeypatch, script=_PS_NONASCII, shell="powershell")
    script = tmp_path / "sent.ps1"
    script.write_bytes(sent)
    out = subprocess.run(
        ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass",
         "-File", str(script)], capture_output=True, cwd=tmp_path,
        creationflags=_NO_WINDOW, timeout=60).stdout.decode("utf-8", "replace")
    assert out.split() == ["104,233,20013", "h\u00e9\u4e2d"], out


@pytest.mark.parametrize("name,content,expect_bom", [
    ("utf8.ps1", "'h\u00e9'".encode("utf-8"), True),
    ("ascii.ps1", b"'plain'", False),
    ("bom.ps1", _BOM + "'h\u00e9'".encode("utf-8"), False),
    ("ansi.ps1", "'h\u00e9'".encode("cp1252"), False),
    ("utf16.ps1", "'h\u00e9'".encode("utf-16"), False),
])
async def test_local_ps1(tmp_path, monkeypatch, name, content,
                         expect_bom) -> None:
    src = tmp_path / name
    src.write_bytes(content)
    body, sent = await _run_script(tmp_path, monkeypatch,
                                   local_path=str(src))
    assert src.read_bytes() == content        # the caller's file is untouched
    if expect_bom:
        assert sent == _BOM + content
        assert any("BOM" in w for w in body["warnings"]), body
    else:
        assert sent == content
        assert not body.get("warnings")


async def test_inline_script_is_kept_and_can_be_run_again(
        tmp_path, monkeypatch) -> None:
    ctx, server = await _server(tmp_path, monkeypatch)
    temp = tmp_path / "temp"
    temp.mkdir()
    monkeypatch.setattr("tempfile.tempdir", str(temp))
    first = await _call(server, "exec_manage", action="run_script",
                        script="echo h\u00e9", shell="cmd")
    kept, = (tmp_path / "scratchpad").iterdir()
    assert first["data"]["script_file"] == kept.name
    again = await _call(server, "exec_manage", action="run_script",
                        local_path=kept.name)
    assert again["ok"] is True and "script_file" not in again["data"], again
    assert [sent for _name, sent in _client(ctx).uploads[-2:]] \
        == [kept.read_bytes()] * 2
    assert list(temp.iterdir()) == []       # nothing piles up there


async def test_non_ascii_cmd_switches_code_page(tmp_path, monkeypatch) -> None:
    body, sent = await _run_script(
        tmp_path, monkeypatch, script="@echo off\necho h\u00e9\n", shell="cmd")
    assert sent.splitlines()[0] == b"@chcp 65001>nul"
    assert any("65001" in w for w in body["warnings"])


async def test_a_relative_source_is_found_in_artifacts(
        tmp_path, monkeypatch) -> None:
    """What a download just put there; a file in the working directory only
    counts when artifacts/ has none of that name."""
    ctx, server = await _server(tmp_path, monkeypatch)
    monkeypatch.chdir(tmp_path)
    art = Path(ctx.cfg.artifacts_dir())
    for folder, text in ((tmp_path, b"@rem old"), (art, b"@rem new")):
        (folder / "s.cmd").write_bytes(text)
    (tmp_path / "only_here.cmd").write_bytes(b"@rem here")
    for name, want in (("s.cmd", b"@rem new"), ("only_here.cmd", b"@rem here")):
        body = await _call(server, "file_manage", action="upload",
                           local_path=name, remote_path=r"C:\Temp\s.cmd")
        assert body["ok"] is True, body
        assert _client(ctx).uploads[-1][1] == want
        body = await _call(server, "exec_manage", action="run_script",
                           local_path=name)
        assert body["ok"] is True, body
        assert _client(ctx).uploads[-1][1] == want


@pytest.mark.parametrize("script", [
    "@echo off\necho hi\n",
    "@chcp 1252>nul\necho h\u00e9\n",
])
async def test_cmd_left_alone(tmp_path, monkeypatch, script) -> None:
    body, sent = await _run_script(tmp_path, monkeypatch, script=script,
                                   shell="cmd")
    assert sent.decode("utf-8").splitlines() == script.splitlines()
    assert not body.get("warnings")


@windows_only
async def test_cmd_non_ascii_file_name(tmp_path, monkeypatch) -> None:
    out = tmp_path / "out"
    out.mkdir()
    local = tmp_path / "make.cmd"
    local.write_bytes(f'@echo off\ncd /d "{out}"\n'
                      'echo x> "h\u00e9\u4e2d.txt"\n'.encode("utf-8"))
    _body, sent = await _run_script(tmp_path, monkeypatch,
                                    local_path=str(local))
    script = tmp_path / "sent.cmd"
    script.write_bytes(sent)
    # cwd: a mis-parsed batch file must not drop files into the repo
    subprocess.run(["cmd.exe", "/c", str(script)], capture_output=True,
                   cwd=tmp_path, creationflags=_NO_WINDOW, timeout=60,
                   check=True)
    assert os.listdir(out) == ["h\u00e9\u4e2d.txt"]


# --------------------------------------------------------------------------- #
# 6 + 7: background runs
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("call", [
    {"action": "run_cmd", "command": "python w.py"},
    {"action": "run_exe", "exe": "w.exe"},
    {"action": "run_powershell", "command": "Get-Date"},
    {"action": "run_powershell", "command": "Get-Date\n" * 4000},
    {"action": "run_script", "script": "echo hi", "shell": "cmd"},
])
async def test_background_forwards_log_paths(
        tmp_path, monkeypatch, call) -> None:
    ctx, server = await _server(tmp_path, monkeypatch)
    body = await _call(server, "exec_manage", background=True,
                       log_path=r"C:\t\w.log", **call)
    assert body["ok"] is True, body
    sent = _client(ctx).detached[-1]
    assert sent["log_path"] == r"C:\t\w.log"
    assert sent["stdout_path"] == sent["stderr_path"] == r"C:\t\w.log"

    body = await _call(server, "exec_manage", background=True,
                       stdout_path=r"C:\t\o.log", stderr_path=r"C:\t\e.log",
                       **call)
    sent = _client(ctx).detached[-1]
    assert (sent["stdout_path"], sent["stderr_path"], sent["log_path"]) == \
        (r"C:\t\o.log", r"C:\t\e.log", "")


def _decode_encoded(cmdline: str) -> str:
    return base64.b64decode(
        cmdline.split("-EncodedCommand ", 1)[1].split()[0]).decode("utf-16-le")


async def test_background_powershell_is_encoded(tmp_path, monkeypatch) -> None:
    ctx, server = await _server(tmp_path, monkeypatch)
    command = 'Write-Output "a  b"'
    await _call(server, "exec_manage", action="run_powershell",
                command=command, background=True)
    cmdline = _client(ctx).detached[-1]["cmdline"]
    assert cmdline.startswith('"powershell.exe" ')
    assert _decode_encoded(cmdline).endswith(command)


async def test_long_background_powershell_uses_the_upload_path(
        tmp_path, monkeypatch) -> None:
    ctx, server = await _server(tmp_path, monkeypatch)
    command = "Write-Output 'x'\n" * 1500      # > 32767 chars once encoded
    body = await _call(server, "exec_manage", action="run_powershell",
                       command=command, background=True)
    assert body["ok"] is True, body
    fake = _client(ctx)
    assert command in fake.uploads[-1][1].decode("utf-8-sig").replace("\r", "")
    assert "-File" in fake.detached[-1]["cmdline"]
    assert len(fake.detached[-1]["cmdline"]) < 1000


@windows_only
async def test_background_powershell_keeps_quotes(
        tmp_path, monkeypatch) -> None:
    ctx, server = await _server(tmp_path, monkeypatch)
    await _call(server, "exec_manage", action="run_powershell",
                command='Write-Output "a  b"; Write-Output "h\u00e9"',
                background=True)
    cmdline = _client(ctx).detached[-1]["cmdline"]
    out = subprocess.run(cmdline, capture_output=True, cwd=tmp_path,
                         creationflags=_NO_WINDOW,
                         timeout=60).stdout.decode("utf-8", "replace")
    assert out.splitlines() == ["a  b", "h\u00e9"], out


_TRICKY = ['two words', 'say "hi"', 'C:\\dir with space\\', '', 'a\tb', 'plain']
_ARGV_DUMP = "import sys,json;print(json.dumps(sys.argv[1:]))"


@windows_only
@pytest.mark.parametrize("action", ["run_exe", "run_detached"])
async def test_background_args_round_trip(
        tmp_path, monkeypatch, action) -> None:
    ctx, server = await _server(tmp_path, monkeypatch)
    args = {"action": action, "exe": sys.executable,
            "args_list": ["-c", _ARGV_DUMP, *_TRICKY]}
    if action == "run_exe":
        args["background"] = True
    await _call(server, "exec_manage", **args)
    cmdline = _client(ctx).detached[-1]["cmdline"]
    out = subprocess.run(cmdline, capture_output=True, cwd=tmp_path,
                         creationflags=_NO_WINDOW, timeout=60)
    assert _json.loads(out.stdout) == _TRICKY, (cmdline, out.stderr)


async def test_background_cmd_matches_the_foreground_form(
        tmp_path, monkeypatch) -> None:
    """The agent runs cmd /d /s /c "<command>" with no escaping."""
    ctx, server = await _server(tmp_path, monkeypatch)
    command = 'echo "a  b" & echo c'
    await _call(server, "exec_manage", action="run_cmd", command=command,
                background=True)
    assert _client(ctx).detached[-1]["cmdline"] == \
        f'"cmd.exe" /d /s /c "{command}"'


# --------------------------------------------------------------------------- #
# 8: net_manage / tls_manage view defaulting
# --------------------------------------------------------------------------- #

_UMAGENT_CALLS = [("net_manage", "list", "net_list"),
                  ("tls_manage", "list", "tls_list")]


@pytest.mark.parametrize("tool,action,rpc", _UMAGENT_CALLS)
@pytest.mark.parametrize("name", ["", "lab", "LAB", "user", "lab.user"])
async def test_defaults_to_the_user_view(
        tmp_path, monkeypatch, tool, action, rpc, name) -> None:
    ctx, server = await _server(tmp_path, monkeypatch,
                                views=("lab.kernel", "lab.user"))
    body = await _call(server, tool, action=action, name=name)
    assert body["ok"] is True, body
    assert _client(ctx, "lab.user").net_calls == [rpc]
    assert _client(ctx, "lab.kernel").net_calls == []
    assert body.get("target") == "lab.user"


@pytest.mark.parametrize("tool,action,rpc", _UMAGENT_CALLS)
async def test_explicit_kernel_name_is_still_refused(
        tmp_path, monkeypatch, tool, action, rpc) -> None:
    ctx, server = await _server(tmp_path, monkeypatch,
                                views=("lab.kernel", "lab.user"))
    ctx.cfg.routing.auto_fallback = False
    for name in ("lab.kernel", "kernel"):
        body = await _call(server, tool, action=action, name=name)
        assert body["ok"] is False
        assert "umagent-only" in _err(body)["error"], body
    assert _client(ctx, "lab.user").net_calls == []


@pytest.mark.parametrize("tool,action,rpc", _UMAGENT_CALLS)
@pytest.mark.parametrize("name", ["", "lab"])
async def test_no_user_view_is_refused_clearly(
        tmp_path, monkeypatch, tool, action, rpc, name) -> None:
    ctx, server = await _server(tmp_path, monkeypatch,
                                views=("lab.kernel",))
    body = await _call(server, tool, action=action, name=name)
    assert _err(body)["kind"] == "no_target", body
    assert "lab.user" in _err(body)["hint"]


@pytest.mark.parametrize("tool,action,rpc", _UMAGENT_CALLS)
async def test_two_machines_without_focus_stay_ambiguous(
        tmp_path, monkeypatch, tool, action, rpc) -> None:
    ctx, server = await _server(
        tmp_path, monkeypatch,
        views=("lab.kernel", "lab.user", "other.user"))
    ctx.session.clear_focus("peer-A")
    body = await _call(server, tool, action=action)
    assert _err(body)["kind"] == "ambiguous_target", body
    # naming one of them resolves to its .user view
    body = await _call(server, tool, action=action, name="lab")
    assert body["ok"] is True, body
    assert _client(ctx, "lab.user").net_calls == [rpc]


async def test_foreground_powershell_asks_for_utf8_output():
    """The -EncodedCommand body the REAL client builds sets UTF-8 output
    (non-ASCII stdout came back in the OEM code page), and
    preserve_clixml=True still sends the caller's text untouched."""
    import base64

    from pry.agent_client.exec import ExecMixin
    from pry.generated import pry_pb2 as pb

    sent = []

    class _Client(ExecMixin):
        class exec_:  # noqa: N801 - mirrors the stub attribute
            RunShell = object()

        async def _call(self, _fn, request, timeout=None):
            sent.append(base64.b64decode(
                request.encoded_command).decode("utf-16-le"))
            resp = pb.RunShellResponse()
            resp.status.ok = True
            return resp

    c = _Client.__new__(_Client)
    await c.run_shell("Write-Output 'x'", shell="powershell")
    await c.run_shell("Write-Output 'x'", shell="powershell",
                      preserve_clixml=True)
    assert "[Console]::OutputEncoding=[Text.Encoding]::UTF8; " in sent[0]
    assert sent[0].endswith("Write-Output 'x'")
    assert sent[1] == "Write-Output 'x'"
