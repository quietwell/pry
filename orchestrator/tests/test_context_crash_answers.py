"""What a crash costs the reader: `dump_manage` answers carry every value
once, and a parked boot notice reaches each chat once, with the parsed
dump reduced to a pointer."""
from __future__ import annotations

import json as _json
import time

import pytest
from test_bootwatch import _build_ctx, _SeqClient, _status
from test_minidump import _kernel_triage_dump

from pry import caller
from pry.caller import CLIENT_ID, install_caller_middleware
from pry.mcp.evidence import store as ev_store
from pry.mcp.tools.target import _runtime, health
from pry.session.boot_monitor import park_boot_notice

_KB = 0xFFFFF80000000000
_DRV = 0xFFFFF80002000000
_POOL = 0xFFFFA80000001000
_NAME = "CRITICAL_STRUCTURE_CORRUPTION"


@pytest.fixture(autouse=True)
def _fresh_first_calls(monkeypatch):
    monkeypatch.setattr(caller, "_FIRST_CALL", {})


async def _as(server, chat: str, tool: str, args: dict) -> dict:
    """The whole envelope of one call made by ``chat``."""
    token = CLIENT_ID.set(chat)
    try:
        result = await server.call_tool(tool, args)
    finally:
        CLIENT_ID.reset(token)
    body = getattr(result, "structured_content", None)
    if body is None:
        body = _json.loads(result.content[0].text)
    return body


async def _ctx(tmp_path, monkeypatch, client=None):
    ctx, server = await _build_ctx(tmp_path, monkeypatch)
    install_caller_middleware(server)
    ctx.session.clients["kernel"] = client or _SeqClient([_status(2222)])
    # the monitor already recorded this identity: nothing is left to detect
    ctx.session._boot_ids["kernel"] = {"boot_epoch_ms": 2222,
                                       "agent_instance_id": "inst-1"}
    return ctx, server


def _parsed_dump() -> dict:
    return {"ok": True, "bugcheck": {"code": 0x109, "name": _NAME},
            "context": {"rip": _KB + 0x10},
            "source": {"remote_path": r"C:\Windows\Minidump\a.dmp"}}


def _park(ctx, *, dump: bool = True, boot: int = 2222, **extra) -> dict:
    notice = {"kind": "new_boot", "view": "kernel",
              "prev_boot_epoch_ms": 1111, "boot_epoch_ms": boot,
              "agent_instance_id": "inst-1", "source": "boot_monitor",
              **extra}
    if dump:
        notice["minidump"] = _parsed_dump()
    park_boot_notice(ctx.session.pending_boot_notices, "kernel", notice)
    return notice


def _backdate(notice: dict, *already_here: str) -> None:
    """Age the notice an hour; ``already_here`` chats predate it."""
    notice["parked"] = time.monotonic() - 3600
    for chat in already_here:
        caller._FIRST_CALL[chat] = time.monotonic() - 7200


def _keys(obj):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield k
            yield from _keys(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from _keys(v)


async def _status_of(server, chat: str, **args) -> dict:
    body = await _as(server, chat, "target_manage",
                     {"action": "status", **args})
    assert body["ok"] is True, body
    return body


# ----------------------------------------------------------------------- #
# status / alerts
# ----------------------------------------------------------------------- #

async def test_status_carries_the_dump_once_and_compact(
        tmp_path, monkeypatch):
    ctx, server = await _ctx(tmp_path, monkeypatch)
    _park(ctx)
    body = await _status_of(server, "chat-a")
    data = body["data"]
    assert data["minidump"] == {
        "bugcheck": "0x109", "bugcheck_name": _NAME,
        "path": r"C:\Windows\Minidump\a.dmp",
        "details": "dump_manage(action='latest')"}
    assert data["boot_change"]["kind"] == "new_boot"
    assert data["boot_change"]["at"]
    assert not {"minidump", "told", "parked", "dump_parked"} & set(
        data["boot_change"])
    assert data["warnings"]
    assert "alerts" not in body
    assert _json.dumps(body).count(_NAME) == 1


async def test_verbose_status_carries_the_full_dump_once(
        tmp_path, monkeypatch):
    ctx, server = await _ctx(tmp_path, monkeypatch)
    _park(ctx)
    body = await _status_of(server, "chat-a", verbose=True)
    assert body["data"]["minidump"]["context"]["rip"] == "0xfffff80000000010"
    assert "minidump" not in body["data"]["boot_change"]
    assert _json.dumps(body).count(_NAME) == 1


async def test_each_chat_is_told_once(tmp_path, monkeypatch):
    ctx, server = await _ctx(tmp_path, monkeypatch)
    _park(ctx)
    for chat in ("chat-a", "chat-b"):
        first = await _status_of(server, chat)
        assert first["data"]["boot_change"]["kind"] == "new_boot", chat
        assert "alerts" not in first
        again = await _status_of(server, chat)
        assert not {"boot_change", "minidump", "warnings"} & set(
            again["data"]), again
        assert "alerts" not in again
        other = await _as(server, chat, "target_manage", {"action": "targets"})
        assert "alerts" not in other


async def test_status_after_the_compact_alert_still_shows_the_block(
        tmp_path, monkeypatch):
    ctx, server = await _ctx(tmp_path, monkeypatch)
    _park(ctx)
    alerted = await _as(server, "chat-a", "target_manage",
                        {"action": "targets"})
    assert alerted["alerts"][0]["kind"] == "new_boot"
    body = await _status_of(server, "chat-a")
    assert body["data"]["boot_change"]["kind"] == "new_boot"
    assert body["data"]["minidump"]["bugcheck"] == "0x109"
    assert "alerts" not in body


async def test_an_old_notice_only_reaches_chats_that_were_here(
        tmp_path, monkeypatch):
    ctx, server = await _ctx(tmp_path, monkeypatch)
    _backdate(_park(ctx), "chat-old")
    new = await _as(server, "chat-new", "target_manage", {"action": "targets"})
    assert "alerts" not in new
    body = await _status_of(server, "chat-new")
    assert not {"boot_change", "minidump", "warnings"} & set(body["data"])
    old = await _status_of(server, "chat-old")
    assert old["data"]["boot_change"]["kind"] == "new_boot"


async def test_a_recent_notice_reaches_a_new_chat(tmp_path, monkeypatch):
    ctx, server = await _ctx(tmp_path, monkeypatch)
    _park(ctx)["parked"] = time.monotonic() - 300
    body = await _as(server, "chat-new", "target_manage",
                     {"action": "targets"})
    assert body["alerts"][0]["kind"] == "new_boot"


async def test_a_newer_notice_replaces_the_old_one(tmp_path, monkeypatch):
    ctx, server = await _ctx(tmp_path, monkeypatch)
    _park(ctx, boot=2000)
    await _status_of(server, "chat-a")
    _park(ctx, boot=2222)
    body = await _status_of(server, "chat-a")
    assert body["data"]["boot_change"]["boot_epoch_ms"] == 2222


async def test_a_late_dump_is_news_but_the_reboot_is_not(
        tmp_path, monkeypatch):
    ctx, server = await _ctx(tmp_path, monkeypatch)
    _park(ctx, dump=False)
    await _status_of(server, "chat-a")
    _runtime._park_minidump_notice(ctx, "kernel", _parsed_dump(),
                                   source="boot_monitor")
    # the chat goes on to wait for the NEXT reboot: a dump of the last one
    # must not end that wait
    waited = await _wait(server, "chat-a")
    assert waited["ok"] is False, waited
    body = await _status_of(server, "chat-a")
    assert "boot_change" not in body["data"]
    assert body["data"]["minidump"]["bugcheck"] == "0x109"
    assert "minidump" not in (await _status_of(server, "chat-a"))["data"]
    # a chat that heard of neither gets both
    body = await _status_of(server, "chat-b")
    assert body["data"]["boot_change"]["kind"] == "new_boot"
    assert body["data"]["minidump"]["bugcheck"] == "0x109"


@pytest.mark.parametrize("action", ["status", "wait_boot_change"])
async def test_a_reboot_one_chat_notices_reaches_the_others(
        tmp_path, monkeypatch, action):
    ctx, server = await _ctx(tmp_path, monkeypatch)
    for chat in ("chat-a", "chat-b"):
        await _status_of(server, chat)
    ctx.session._boot_ids["kernel"] = {"boot_epoch_ms": 1,
                                       "agent_instance_id": "before"}
    first = await _as(server, "chat-a", "target_manage",
                      {"action": action, "timeout_s": 1})
    assert first["data"]["boot_change"]["kind"] == "new_boot"
    assert "alerts" not in first
    assert not {"told", "parked"} & set(_keys(first))
    second = await _status_of(server, "chat-b")
    assert second["data"]["boot_change"]["kind"] == "new_boot"
    for chat in ("chat-a", "chat-b"):
        body = await _status_of(server, chat)
        assert "boot_change" not in body["data"] and "alerts" not in body


async def test_health_watch_replaces_an_older_notice(tmp_path, monkeypatch):
    client = _SeqClient([_status(99999)])
    ctx, _server = await _ctx(tmp_path, monkeypatch, client)
    _park(ctx, boot=2000)["told"] = {"boot": {"chat-a"}}
    state = health._new_watch(ctx, "kernel", interval_s=30,
                              check_event_log=False, check_dumps=False)
    assert await health._check_boot(ctx, state, client)
    parked = ctx.session.pending_boot_notices["kernel"]
    assert parked["boot_epoch_ms"] == 99999
    assert parked["at"] and parked["parked"]
    assert not parked.get("read_by")


# ----------------------------------------------------------------------- #
# wait_boot_change / timeline
# ----------------------------------------------------------------------- #

async def _wait(server, chat: str) -> dict:
    return await _as(server, chat, "target_manage",
                     {"action": "wait_boot_change", "timeout_s": 0.6})


async def test_wait_boot_change_answers_compact_and_once(
        tmp_path, monkeypatch):
    ctx, server = await _ctx(tmp_path, monkeypatch)
    _park(ctx, swept={"view": "kernel"})
    body = await _wait(server, "chat-a")
    assert body["ok"] is True, body
    assert body["data"]["boot_change"]["kind"] == "new_boot"
    assert not {"minidump", "swept", "told", "parked", "dump_parked"} & set(
        body["data"]["boot_change"])
    assert body["data"]["swept"] == {"view": "kernel"}
    assert body["data"]["minidump"]["details"] == "dump_manage(action='latest')"
    assert "alerts" not in body
    assert _json.dumps(body).count(_NAME) == 1
    # told: the same chat now waits for the next change
    again = await _wait(server, "chat-a")
    assert again["ok"] is False, again
    assert again["error"]["kind"] == "wait_timeout"
    status = await _status_of(server, "chat-a")
    assert "boot_change" not in status["data"]


async def test_wait_boot_change_skips_what_status_already_told(
        tmp_path, monkeypatch):
    ctx, server = await _ctx(tmp_path, monkeypatch)
    _park(ctx)
    await _status_of(server, "chat-a")
    body = await _wait(server, "chat-a")
    assert body["ok"] is False, body
    assert body["error"]["kind"] == "wait_timeout"


async def test_wait_boot_change_ignores_an_old_notice_in_a_new_chat(
        tmp_path, monkeypatch):
    ctx, server = await _ctx(tmp_path, monkeypatch)
    _backdate(_park(ctx))
    body = await _wait(server, "chat-new")
    assert body["ok"] is False, body


async def test_only_the_first_reader_of_a_notice_sweeps(
        tmp_path, monkeypatch):
    ctx, server = await _ctx(tmp_path, monkeypatch)
    swept: list[str] = []

    async def sweep(view):
        swept.append(view)
        return {"view": view}

    monkeypatch.setattr(ctx, "sweep_view_state", sweep)
    _park(ctx)
    await _status_of(server, "chat-a")
    body = await _wait(server, "chat-b")
    assert body["ok"] is True, body
    assert swept == []
    _park(ctx)
    await _wait(server, "chat-b")
    assert swept == ["kernel"]


async def test_timeline_shows_the_notice_compact_and_without_an_alert(
        tmp_path, monkeypatch):
    ctx, server = await _ctx(tmp_path, monkeypatch)
    _park(ctx)
    await _as(server, "chat-other", "target_manage", {"action": "targets"})
    body = await _as(server, "chat-a", "target_manage", {"action": "timeline"})
    assert body["ok"] is True, body
    [event] = [e for e in body["data"]["events"] if e["kind"] == "boot_notice"]
    assert event["notice"]["minidump"]["bugcheck"] == "0x109"
    assert "context" not in event["notice"]["minidump"]
    assert not {"seen_by", "read_by", "parked"} & set(_keys(body))
    assert "chat-other" not in _json.dumps(event)
    assert "alerts" not in body
    # history is not the status block: status still tells it
    status = await _status_of(server, "chat-a")
    assert status["data"]["boot_change"]["kind"] == "new_boot"


# ----------------------------------------------------------------------- #
# first tool call per chat
# ----------------------------------------------------------------------- #

async def test_first_tool_call_is_recorded_dropped_and_bounded(
        tmp_path, monkeypatch):
    _ctx_, server = await _ctx(tmp_path, monkeypatch)

    async def call(chat):
        await _as(server, chat, "target_manage", {"action": "targets"})

    await call("chat-a")
    first = caller.first_call_at("chat-a")
    assert first is not None
    await call("chat-a")
    assert caller.first_call_at("chat-a") == first

    monkeypatch.setattr(caller, "_FIRST_CALL_MAX", 2)
    await call("chat-b")
    await call("chat-a")        # still in use, so not the one to drop
    await call("chat-c")
    assert caller.first_call_at("chat-a") == first
    assert caller.first_call_at("chat-b") is None

    monkeypatch.setattr(caller, "_CHATS", {"chat-a"})
    monkeypatch.setattr(caller, "chat_ended", lambda cid: cid == "chat-a")
    assert caller.ended_chats() == ["chat-a"]
    assert caller.first_call_at("chat-a") is None


# ----------------------------------------------------------------------- #
# dump_manage answers
# ----------------------------------------------------------------------- #

_STACK = (_DRV + 0x123, _KB + 0x45000, _KB + 0x3000000, _POOL, 0x33, 0)
_DRIVERS = ((r"\SystemRoot\system32\ntoskrnl.exe", _KB, 0x1000000),
            (r"\SystemRoot\System32\drivers\mydrv.sys", _DRV, 0x50000))


def _triage_file(tmp_path, stack=_STACK):
    dmp = tmp_path / "stack.dmp"
    dmp.write_bytes(_kernel_triage_dump(
        code=0x109, params=(0, _KB + 0x10, 7, 0), rsp=0xFFFFF80011119000,
        stack=stack, drivers=_DRIVERS, kernbase=_KB))
    return dmp


class _MapClient(_SeqClient):
    """Live module map: nt as the dump had it, another image where the
    dump had mydrv.sys, and a module over the pool address."""

    async def mem_modules(self, pid, kernel):
        return [{"name": "ntoskrnl.exe", "base": _KB, "size": 0x1000000},
                {"name": "newdrv.sys", "base": _DRV, "size": 0x50000},
                {"name": "late.sys", "base": _POOL - 0x1000, "size": 0x10000}]


async def _dump_call(server, action: str, dmp, **args) -> dict:
    body = await _as(server, "chat-a", "dump_manage",
                     {"action": action, "path": str(dmp), **args})
    assert body["ok"] is True, body
    return body


async def test_stack_answer_carries_every_value_once(tmp_path, monkeypatch):
    ctx, server = await _build_ctx(tmp_path, monkeypatch)
    body = await _dump_call(server, "stack", _triage_file(tmp_path))
    data = body["data"]
    assert "drivers" not in data
    assert data["driver_count"] == 2
    assert data["drivers_hint"] == "drivers=true lists them"
    assert not [k for k in _keys(body) if k.endswith("_hex")]
    assert data["kernbase"] == "0xfffff80000000000"
    assert data["frames"] == [
        {"va": "0xfffff80011119000", "value": "0xfffff80002000123",
         "text": "mydrv.sys+0x123"},
        {"va": "0xfffff80011119008", "value": "0xfffff80000045000",
         "text": "ntoskrnl.exe+0x45000"},
        {"va": "0xfffff80011119010", "value": "0xfffff80003000000",
         "text": "nt+0x3000000"},
        {"va": "0xfffff80011119018", "value": "0xffffa80000001000"},
        {"va": "0xfffff80011119020", "value": "0x33"},
        {"va": "0xfffff80011119028", "value": "0x0"},
    ]
    assert data["attribution"] == {"driver_list": 2, "kernbase_range": 1,
                                   "unresolved": 1, "data": 2}


async def test_stack_drivers_flag_lists_them(tmp_path, monkeypatch):
    _ctx_, server = await _build_ctx(tmp_path, monkeypatch)
    body = await _dump_call(server, "stack", _triage_file(tmp_path),
                            drivers=True)
    data = body["data"]
    assert [d["base"] for d in data["drivers"]] == [
        "0xfffff80000000000", "0xfffff80002000000"]
    assert "drivers_hint" not in data


async def test_stack_evidence_record_keeps_everything(tmp_path, monkeypatch):
    ctx, server = await _build_ctx(tmp_path, monkeypatch)
    body = await _dump_call(server, "stack", _triage_file(tmp_path),
                            detail="summary")
    assert body["data"]["counts"]["drivers"] == 2
    assert "drivers_hint" not in body["data"]
    record = ev_store.load(body["evidence"]["evidence_id"],
                           artifacts_root=ctx.cfg.artifacts_dir())
    assert len(record["data"]["drivers"]) == 2
    first = record["data"]["frames"][0]
    assert first["module"] == "mydrv.sys" and first["offset"] == 0x123
    assert first["attribution"] == "driver_list"


async def test_stack_live_names_and_symbols_ride_on_the_row(
        tmp_path, monkeypatch):
    ctx, server = await _build_ctx(tmp_path, monkeypatch)
    ctx.session.clients["kernel"] = _MapClient([_status(0)])
    monkeypatch.setattr("pry.mcp.tools.symbols._resolve_image",
                        lambda ctx, name, path: (
                            (name, name) if name == "ntoskrnl.exe"
                            else ("", "")))
    monkeypatch.setattr(
        "pry.symbols.lookup_rva",
        lambda *a: {"found": True, "name": "KiSym", "displacement": 0})
    body = await _dump_call(server, "stack", _triage_file(tmp_path))
    data = body["data"]
    assert "lines" not in data
    assert data["resolution"].endswith("+live_symbols")
    drv, nt, kb, pool = data["frames"][:4]
    # the dump and the live map disagree: both stay
    assert drv["text"] == "mydrv.sys+0x123"
    assert drv["live"] == "newdrv.sys+0x123"
    assert nt == {"va": nt["va"], "value": "0xfffff80000045000",
                  "text": "ntoskrnl.exe+0x45000", "symbol": "KiSym+0x0"}
    assert set(kb) == {"va", "value", "text"}       # outside the live image
    assert pool["text"] == "late.sys+0x1000"
    assert data["attribution"]["live_map"] == 1
    assert "unresolved" not in data["attribution"]


async def test_parse_answer_is_hex_in_place(tmp_path, monkeypatch):
    ctx, server = await _build_ctx(tmp_path, monkeypatch)
    ctx.session.clients["kernel"] = _MapClient([_status(0)])
    body = await _dump_call(server, "parse", _triage_file(tmp_path))
    data = body["data"]
    assert not [k for k in _keys(body) if k.endswith("_hex")]
    assert data["params"] == ["0x0", "0xfffff80000000010", "0x7", "0x0"]
    assert data["context"]["rip"] == "0xfffff80077771234"
    assert data["context"]["rax"] == "0xaaaa"
    assert data["context"]["r15"] == "0x0"
    assert data["context"]["arch"] == "x64"
    assert data["dtb"] == "0x1aa000"
    assert data["kd_data_block"] == "0xfffff8000abc0000"
    assert data["bugcheck"]["code"] == 0x109
    rows = data["stack_qwords"]
    assert rows[1] == {"va": "0xfffff80011119008",
                       "value": "0xfffff80000045000",
                       "text": "ntoskrnl.exe+0x45000"}
    assert rows[4] == {"va": "0xfffff80011119020", "value": "0x33"}
    assert "attribution" not in data


# ----------------------------------------------------------------------- #
# which dump belongs to a reboot
# ----------------------------------------------------------------------- #

@pytest.mark.parametrize("boot_s, attached", [(199, True), (201, False)])
async def test_only_a_dump_written_after_the_reboot_explains_it(
        tmp_path, monkeypatch, boot_s, attached):
    ctx, _server = await _ctx(tmp_path, monkeypatch)
    # the fake target's newest dump was written at t=200 s
    got = await _runtime._monitor_pull_minidump(
        ctx, "kernel", boot_epoch_ms=boot_s * 1000)
    assert (got is not None) is attached


@pytest.mark.parametrize("state, said", [
    ("DRIVER_ABSENT", True), ("DRIVER_SERVICE", False)])
async def test_the_notice_asks_for_the_driver_only_when_it_is_absent(
        tmp_path, monkeypatch, state, said):
    ctx, server = await _ctx(tmp_path, monkeypatch)
    status = ctx.session.clients["kernel"].status

    async def with_driver():
        return {**await status(), "driver_state": state}

    monkeypatch.setattr(ctx.session.clients["kernel"], "status", with_driver)
    _park(ctx, dump=False)
    body = await _status_of(server, "chat-a")
    warning, = (w for w in body["data"]["warnings"] if "new boot" in w)
    assert ("Reload the driver" in warning) is said
