"""``target_manage`` acts on the machine the caller means.

``machine=`` used to be dropped by every verb except use / connect /
rediscover / wait_agent, and reboot / boot_recover fell back to the FIRST
connected machine instead of the caller's focus.
"""
from __future__ import annotations

import pytest
from test_reboot_rpc import _build_ctx, _call, _RebootClient, _status


async def _two_machines(tmp_path, monkeypatch, focus: str = ""):
    ctx, server = await _build_ctx(tmp_path, monkeypatch)
    fakes = {}
    for i, m in enumerate(("lab1", "lab2")):
        fakes[m] = _RebootClient([_status(1000 + i)])
        ctx.session.clients[f"{m}.kernel"] = fakes[m]
    ctx.session.primary = "lab1.kernel"
    if focus:
        ctx.session.set_focus("peer-reboot", focus)
    return ctx, server, fakes


def _rebooted(fakes) -> list[str]:
    return [m for m, f in fakes.items() if f.reboot_calls]


@pytest.mark.parametrize("focus,args,expect", [
    ("lab2", {}, ["lab2"]),
    ("lab1", {}, ["lab1"]),
    ("lab1", {"machine": "lab2"}, ["lab2"]),
    ("lab1", {"machine": "LAB2"}, ["lab2"]),
    ("", {"machine": "lab2"}, ["lab2"]),
    ("lab1", {"machine": "lab2", "name": "kernel"}, ["lab2"]),
    ("lab1", {"machine": "lab2", "name": "lab2.kernel"}, ["lab2"]),
    ("lab1", {"name": "lab2"}, ["lab2"]),
])
async def test_reboot_hits_the_named_or_focused_machine(
        tmp_path, monkeypatch, focus, args, expect):
    _ctx, server, fakes = await _two_machines(tmp_path, monkeypatch, focus)
    body = await _call(server, "target_manage",
                       {"action": "reboot", "wait": False, **args})
    assert body["ok"] is True, body
    assert _rebooted(fakes) == expect


@pytest.mark.parametrize("focus,args,kind", [
    ("", {}, "ambiguous_target"),
    ("lab1", {"machine": "lab2", "name": "lab1.kernel"}, "bad_arg"),
    ("lab1", {"machine": "nope"}, "not_connected"),
])
async def test_reboot_refuses_rather_than_guessing(
        tmp_path, monkeypatch, focus, args, kind):
    _ctx, server, fakes = await _two_machines(tmp_path, monkeypatch, focus)
    body = await _call(server, "target_manage",
                       {"action": "reboot", "wait": False, **args})
    assert body["ok"] is False and body["kind"] == kind, body
    assert _rebooted(fakes) == []


async def test_boot_recover_uses_the_focus_and_machine(tmp_path, monkeypatch):
    _ctx, server, _fakes = await _two_machines(tmp_path, monkeypatch, "lab2")
    args = {"action": "boot_recover", "load_driver": False,
            "include_dump": False}
    assert (await _call(server, "target_manage", args))["view"] == \
        "lab2.kernel"
    assert (await _call(server, "target_manage",
                        {**args, "machine": "lab1"}))["view"] == "lab1.kernel"


async def test_status_machine_selects_the_view(tmp_path, monkeypatch):
    _ctx, server, fakes = await _two_machines(tmp_path, monkeypatch, "lab1")
    body = await _call(server, "target_manage",
                       {"action": "status", "machine": "lab2"})
    assert body["boot_epoch_ms"] == 1001, body
    assert fakes["lab1"].status_calls == 0


async def test_single_machine_needs_no_selector(tmp_path, monkeypatch):
    ctx, server = await _build_ctx(tmp_path, monkeypatch)
    fake = _RebootClient([_status(1)])
    ctx.session.clients["lab1.kernel"] = fake
    ctx.session.primary = "lab1.kernel"
    body = await _call(server, "target_manage",
                       {"action": "reboot", "wait": False})
    assert body["ok"] is True and len(fake.reboot_calls) == 1, body


async def test_reboot_wait_back_sweeps_the_old_boot(tmp_path, monkeypatch):
    """The wait-back consumes the boot change, so it has to sweep: an old
    auto-kicker otherwise kept going and auto_arm skipped re-arming."""
    ctx, server = await _build_ctx(tmp_path, monkeypatch)
    ctx.session.clients["lab1.kernel"] = _RebootClient(
        [_status(1111), _status(99_999, inst="inst-2")])
    ctx.session.primary = "lab1.kernel"
    ctx._auto_kicks["lab1.kernel:1"] = {"id": 1, "task": None,
                                        "boot_epoch_ms": 1111}
    body = await _call(server, "target_manage", {
        "action": "reboot", "wait": True, "recover": False,
        "wait_timeout_s": 10})
    assert body["kind"] == "boot_recovered", body
    assert body["swept"]["auto_kicks"] == ["lab1.kernel:1"]
    assert ctx._auto_kicks == {}


async def test_release_peer_drops_its_debug_state(tmp_path, monkeypatch):
    ctx, server = await _build_ctx(tmp_path, monkeypatch)
    handle = await ctx.leases.acquire("debug:lab1.kernel:pid=7", "peer-x",
                                      wait_s=0)
    ctx._attach_leases[("lab1.kernel", 7)] = handle
    body = await _call(server, "target_manage", {
        "action": "release_peer", "peer_id": "peer-x", "force": True})
    assert body["ok"] is True and body["attach_leases"] == ["lab1.kernel:7"]
    assert ctx._attach_leases == {}
    assert ctx.leases.who_holds("debug:lab1.kernel:pid=7") is None


async def test_reboot_refused_for_a_logged_on_user_names_force(
        tmp_path, monkeypatch):
    ctx, server = await _build_ctx(tmp_path, monkeypatch)
    ctx.session.clients["lab1.kernel"] = _RebootClient(
        [_status(1)], reboot_result={"ok": False, "win32_error": 1191,
                                     "message": "other users logged on"})
    ctx.session.primary = "lab1.kernel"
    body = await _call(server, "target_manage", {"action": "reboot"})
    assert body["kind"] == "reboot_refused" and "force=true" in body["hint"]
