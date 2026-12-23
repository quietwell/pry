"""Unit coverage for the smaller recon-workflow fixes.

* desktop windows pid post-filter + flat rows
* user read retry on a 0-byte partial copy + region diagnostic
* machine-tag driver auto-load + read-only retry
* file_manage write encoding
* detached_wait / process_manage wait
* kill-tree warnings on the run verbs
* process_manage get exact pid
"""
from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from pry.mcp.tools import exec_ as _exec
from pry.mcp.tools import files as _files
from pry.mcp.tools import process as _process
from pry.mcp.tools import screen as _screen
from pry.mcp.tools._runtime import driver_gate as _dg
from pry.mcp.tools.mem import processes as _procs
from pry.mcp.tools.mem import read as _read

# --------------------------------------------------------------------

_PROCS = [
    {"pid": 9040, "process_name": "winver.exe",
     "windows": [{"hwnd": "0x1", "pid": 9040, "title": "About"}]},
    {"pid": 6400, "process_name": "explorer.exe",
     "windows": [{"hwnd": "0x2", "pid": 6400, "title": "Program Manager"}]},
]


def test_windows_pid_post_filter():
    assert [g["pid"] for g in _screen._filter_procs_by_pid(_PROCS, 6400)] \
        == [6400]
    assert _screen._filter_procs_by_pid(_PROCS, 1) == []
    assert _screen._filter_procs_by_pid(_PROCS, 0) == _PROCS


def test_flat_window_rows_carry_process_identity():
    rows = _screen._flat_window_rows(_PROCS)
    assert [(r["hwnd"], r["process_name"]) for r in rows] == [
        ("0x1", "winver.exe"), ("0x2", "explorer.exe")]


# --------------------------------------------------------------------

class _FlakyRead:
    def __init__(self, fails: int):
        self.fails = fails
        self.calls = 0

    async def mem_read(self, pid, addr, size, space="user", **kw):
        self.calls += 1
        if self.calls <= self.fails:
            raise RuntimeError("driver: DeviceIoControl gle=299")
        return (b"\x90" * size, {"read_bytes": size, "read_path": "driver"})

    async def vad_list(self, pid):
        return [{"start": 0x1000, "end": 0x3000, "protect": 0x104}]


async def test_user_read_retries_once():
    c = _FlakyRead(fails=1)
    data, meta = await _read._user_read_retry(c, 1, 0x1000, 4,
                                              allow_fault=False, timeout_s=0)
    assert data == b"\x90" * 4 and meta["retried"] == 1 and c.calls == 2


async def test_user_read_second_failure_raises():
    c = _FlakyRead(fails=2)
    with pytest.raises(RuntimeError):
        await _read._user_read_retry(c, 1, 0x1000, 4,
                                     allow_fault=False, timeout_s=0)


async def test_partial_copy_error_names_the_region():
    ctx = SimpleNamespace(session=SimpleNamespace(
        resolve_view_name=lambda n="": "lab.kernel",
        machine_of=lambda v: "lab", clients={},
        view_kind_of=lambda v: "kernel"))
    env = await _read._user_partial_copy_err(
        ctx, _FlakyRead(0), pid=1, addr=0x2000, size=8,
        exc=RuntimeError("gle=299"))
    assert env["kind"] == "partial_read"
    assert env["region"]["protect"] == 0x104
    assert "kernel page" not in env["hint"]


# --------------------------------------------------------------------

def _ctx_with_tags(tags):
    reg = SimpleNamespace(describe=lambda m, cfg=None: {"tags": tags})
    sess = SimpleNamespace(resolve_view_name=lambda n="": "lab.kernel",
                           machine_of=lambda v: "lab")
    return SimpleNamespace(session=sess, registry=reg,
                           cfg=SimpleNamespace(routing=SimpleNamespace(
                               auto_driver_load=False)))


def test_machine_tag_opt_in():
    assert _dg.machine_opted_in(_ctx_with_tags(["lab", "auto_driver_load"]))
    assert not _dg.machine_opted_in(_ctx_with_tags(["lab"]))


def test_driver_gone_markers():
    assert _dg.looks_driver_gone(r"CreateFile(\\.\PryDrv) gle=2")
    assert not _dg.looks_driver_gone("STATUS_ACCESS_DENIED")


async def test_read_only_verb_is_loaded_and_retried(monkeypatch):
    ctx = _ctx_with_tags(["auto_driver_load"])
    loads = []

    async def _fake_load(ctx, tool, action, *, name="", explicit=False):
        loads.append((tool, action))
        return {"attempted": True, "ok": True}

    monkeypatch.setattr(_dg, "try_autoload_driver", _fake_load)
    runs = {"n": 0}

    async def fn():
        runs["n"] += 1
        if runs["n"] == 1:
            return {"ok": False, "error": r"CreateFile(\\.\PryDrv) gle=2"}
        return {"ok": True, "data": {}}

    out = await _dg.call_with_driver_recovery(
        ctx, "memory_manage", "read", {"name": ""}, fn)
    assert out["ok"] is True and runs["n"] == 2 and loads
    assert out["driver_autoload"]["retried"] is True


async def test_mutating_verb_is_never_retried(monkeypatch):
    ctx = _ctx_with_tags(["auto_driver_load"])

    async def _boom(*a, **k):
        raise AssertionError("must not load for a mutating verb")

    monkeypatch.setattr(_dg, "try_autoload_driver", _boom)

    async def fn():
        return {"ok": False, "error": "PryDrv gle=2"}

    out = await _dg.call_with_driver_recovery(
        ctx, "process_manage", "kill", {"name": ""}, fn)
    assert out["ok"] is False


def test_driver_state_transitions_are_logged():
    ctx = SimpleNamespace(session=SimpleNamespace())
    _dg.note_driver_state(ctx, "lab.kernel", "DRIVER_SERVICE")
    _dg.note_driver_state(ctx, "lab.kernel", "DRIVER_ABSENT")
    (tr,) = ctx.session.driver_state_log
    assert (tr["from"], tr["to"]) == ("loaded", "absent")


# --------------------------------------------------------------------

def test_write_encodings():
    enc = _files._encode_write_content
    assert enc("hi", "utf-8") == b"hi"
    assert enc("hi", "utf-16le") == b"h\x00i\x00"
    assert enc("4142 43", "hex") == b"ABC"
    assert enc("QUJD", "base64") == b"ABC"
    with pytest.raises(ValueError):
        enc("x", "rot13")


async def test_write_streams_bytes_and_caps():
    sent = {}

    class _C:
        async def file_upload_bytes(self, data, remote_path, *,
                                    create_parents=True):
            sent.update(data=data, path=remote_path)
            return {"ok": True, "bytes_written": len(data), "error": ""}

    res = await _files._do_write(_C(), r"C:\t\cmd.txt", "inject 1234",
                                 "utf-8", create_parents=True)
    assert res["ok"] and sent["data"] == b"inject 1234"
    big = await _files._do_write(_C(), r"C:\t\x", "A" * (2 << 20),
                                 "utf-8", create_parents=True)
    assert big["ok"] is False and big["kind"] == "bad_arg"


# --------------------------------------------------------------------

class _Detached:
    def __init__(self, running_polls: int, log: str = ""):
        self.left = running_polls
        self.log = log

    async def detached_status(self, hid):
        self.left -= 1
        return {"ok": True, "running": self.left > 0, "exit_code": 0,
                "pid": 7}

    async def detached_tail(self, hid, n, stderr_too=True):
        return {"stdout_tail": self.log, "stderr_tail": ""}


async def test_detached_wait_until_exit(monkeypatch):
    monkeypatch.setattr(_exec, "_DETACHED_WAIT_POLL_S", 0.0)
    ctx = SimpleNamespace(_script_cleanup={})
    out = await _exec._detached_wait(ctx, _Detached(3), "v", "h1",
                                     timeout_s=5, pattern="", tail_bytes=0)
    assert out["met"] is True and out["condition"] == "exit"
    assert out["polls"] == 3


async def test_detached_wait_until_pattern(monkeypatch):
    monkeypatch.setattr(_exec, "_DETACHED_WAIT_POLL_S", 0.0)
    ctx = SimpleNamespace(_script_cleanup={})
    out = await _exec._detached_wait(ctx, _Detached(100, "boot\nREADY 1\n"),
                                     "v", "h1", timeout_s=5,
                                     pattern=r"READY \d", tail_bytes=0)
    assert out["met"] is True and out["match"] == "READY 1"
    assert "line" not in out            # it would only repeat the match


async def test_detached_wait_gives_the_whole_line(monkeypatch):
    monkeypatch.setattr(_exec, "_DETACHED_WAIT_POLL_S", 0.0)
    ctx = SimpleNamespace(_script_cleanup={})
    log = "boot\r\nADDR=1F0 PID=42\r\nmore\r\n"
    out = await _exec._detached_wait(ctx, _Detached(100, log), "v", "h1",
                                     timeout_s=5, pattern="ADDR=",
                                     tail_bytes=0)
    assert (out["match"], out["line"]) == ("ADDR=", "ADDR=1F0 PID=42")


async def test_process_wait_for_spawn(monkeypatch):
    monkeypatch.setattr(_process, "_PROCESS_WAIT_POLL_S", 0.0)
    snaps = [[{"pid": 1, "image_name": "notepad.exe"}],
             [{"pid": 1, "image_name": "notepad.exe"}],
             [{"pid": 1, "image_name": "notepad.exe"},
              {"pid": 2, "image_name": "notepad.exe"}]]

    class _C:
        async def mem_processes(self, **kw):
            return {"processes": snaps.pop(0) if len(snaps) > 1 else snaps[0]}

    out = await _process._process_wait(_C(), pid=0, image="notepad",
                                       timeout_s=5)
    assert out["met"] is True
    assert [p["pid"] for p in out["new_processes"]] == [2]
    assert out["already_running"] == [1]


# --------------------------------------------------------------------

def test_deadline_err_says_the_child_was_killed():
    env = json.loads(_exec._deadline_err("run_cmd", 30, "h"))
    assert env["child_killed"] == "likely" and "side_effects" in env


def test_timed_out_result_flags_side_effects():
    out = _exec._sync_run_result("run_cmd", {"timed_out": True,
                                             "output": "half"}, 1000, 1.0)
    body = out if isinstance(out, dict) else json.loads(out)
    assert "side_effects" in json.dumps(body)


# --------------------------------------------------------------------

async def test_process_get_is_an_exact_pid_match():
    class _C:
        async def mem_processes(self, **kw):
            return {"processes": [{"pid": 1234, "image_name": "a.exe"},
                                  {"pid": 12, "image_name": "b.exe"}]}

    ctx = SimpleNamespace(cfg=SimpleNamespace(mcp_max_items=lambda: 0))
    env = await _procs.handle_process_list(
        ctx, _C(), with_cmdline=False, filter="", fields=None,
        summary=False, limit=0, offset=0, max_results=1, exact_pid=12)
    assert [r["pid"] for r in env["data"]["items"]] == [12]
    miss = await _procs.handle_process_list(
        ctx, _C(), with_cmdline=False, filter="", fields=None,
        summary=False, limit=0, offset=0, max_results=1, exact_pid=99)
    assert miss["kind"] == "not_found"


async def test_delete_honours_remote_path(tmp_path):
    from test_bin_manage import _ctx

    seen = {}

    class _C:
        async def file_delete(self, path, no_trash=False):
            seen["path"] = path
            return {"ok": True, "error": ""}

    ctx, server = await _ctx(tmp_path)
    ctx.session.require_client = lambda _n="", _c=_C(): _c  # type: ignore[assignment]
    from pry.caller import CLIENT_ID
    tok = CLIENT_ID.set("peer-del")
    try:
        await server.call_tool("file_manage", {
            "action": "delete", "remote_path": r"C:\Temp\x.txt"})
        res = await server.call_tool("file_manage", {"action": "delete"})
    finally:
        CLIENT_ID.reset(tok)
    assert seen["path"] == r"C:\Temp\x.txt"
    body = res.structured_content or json.loads(res.content[0].text)
    assert body["ok"] is False
