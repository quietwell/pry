"""fix04 — ``exec_manage run_script background=true`` deleted its script
before it ran.

``run_detached`` returns as soon as the child is SPAWNED; the old code
then deleted the uploaded script immediately, so cmd/powershell lost the
race and found no file (``'pry_<hex>.cmd' is not recognized``). The fix
keeps the script until the detached job is observed finished and records
the pending delete in ``ctx._script_cleanup``:

- background run_script must NOT call file_delete;
- a later detached_status with running=False deletes it exactly once,
  with the uploaded path;
- detached_kill deletes it too;
- foreground run_script still deletes immediately (no regression);
- the session-end / per-view sweeps delete whatever is still parked.
"""
from __future__ import annotations

from test_exec_background import _build_ctx_and_server, _call


async def _run_background_script(server, fake) -> tuple[dict, str]:
    body = await _call(server, "exec_manage", {
        "action": "run_script", "shell": "cmd",
        "script": "echo hi", "background": True})
    assert body["ok"] is True, body
    uploaded = fake.uploads[-1]
    return body, uploaded


async def test_background_run_script_does_not_delete_script(
        tmp_path, monkeypatch) -> None:
    ctx, server = await _build_ctx_and_server(tmp_path, monkeypatch)
    await _call(server, "target_manage", {"action": "connect"})
    fake = ctx.session.require_client()

    body, uploaded = await _run_background_script(server, fake)
    assert body["script_kept_until_exit"] is True
    assert body["handle_id"] == "h-0001"
    assert uploaded.endswith(".cmd")
    # the whole bug: deleting here raced cmd /c <script>
    assert fake.deletes == []
    assert ctx._script_cleanup  # parked for later cleanup


async def test_detached_status_cleans_script_once_when_finished(
        tmp_path, monkeypatch) -> None:
    ctx, server = await _build_ctx_and_server(tmp_path, monkeypatch)
    await _call(server, "target_manage", {"action": "connect"})
    fake = ctx.session.require_client()
    body, uploaded = await _run_background_script(server, fake)
    hid = body["handle_id"]

    # still running -> the script must stay
    body = await _call(server, "exec_manage", {
        "action": "detached_status", "handle_id": hid})
    assert body["running"] is True
    assert fake.deletes == []

    # finished -> exactly one delete, with the uploaded path
    fake.jobs[hid]["running"] = False
    fake.jobs[hid]["exit_code"] = 0
    body = await _call(server, "exec_manage", {
        "action": "detached_status", "handle_id": hid})
    assert body["running"] is False
    assert fake.deletes == [(uploaded, True)]
    assert not ctx._script_cleanup

    # the entry is popped — a later poll must not delete again
    await _call(server, "exec_manage", {
        "action": "detached_status", "handle_id": hid})
    assert fake.deletes == [(uploaded, True)]


async def test_detached_kill_cleans_script(tmp_path, monkeypatch) -> None:
    ctx, server = await _build_ctx_and_server(tmp_path, monkeypatch)
    await _call(server, "target_manage", {"action": "connect"})
    fake = ctx.session.require_client()
    body, uploaded = await _run_background_script(server, fake)
    hid = body["handle_id"]

    out = await _call(server, "exec_manage", {
        "action": "detached_kill", "handle_id": hid})
    assert out["ok"] is True, out
    assert fake.deletes == [(uploaded, True)]
    assert not ctx._script_cleanup


async def test_foreground_run_script_cleans_up_immediately(
        tmp_path, monkeypatch) -> None:
    ctx, server = await _build_ctx_and_server(tmp_path, monkeypatch)
    await _call(server, "target_manage", {"action": "connect"})
    fake = ctx.session.require_client()

    body = await _call(server, "exec_manage", {
        "action": "run_script", "shell": "cmd", "script": "echo hi"})
    assert body["ok"] is True, body
    assert "script_kept_until_exit" not in body
    assert fake.deletes == [(fake.uploads[-1], True)]
    assert not ctx._script_cleanup


async def test_session_end_sweep_deletes_remaining_scripts(
        tmp_path, monkeypatch) -> None:
    """orchestrator shutdown sweeps whatever never got a finishing poll."""
    ctx, server = await _build_ctx_and_server(tmp_path, monkeypatch)
    await _call(server, "target_manage", {"action": "connect"})
    fake = ctx.session.require_client()
    _, uploaded = await _run_background_script(server, fake)
    assert fake.deletes == []

    removed = await ctx.sweep_script_cleanup()
    assert removed == [uploaded]
    assert fake.deletes == [(uploaded, True)]
    assert not ctx._script_cleanup


async def test_sweep_view_state_cleans_scripts_for_that_view(
        tmp_path, monkeypatch) -> None:
    """A reboot/agent-restart sweep kills the detached jobs — their
    parked script deletes go through with it (only for the swept view)."""
    ctx, server = await _build_ctx_and_server(tmp_path, monkeypatch)
    await _call(server, "target_manage", {"action": "connect"})
    fake = ctx.session.require_client()
    _, uploaded = await _run_background_script(server, fake)
    view = ctx.session.resolve_view_name("")

    swept = await ctx.sweep_view_state(view)
    assert swept["script_cleanup"] == [uploaded]
    assert fake.deletes == [(uploaded, True)]
    assert not ctx._script_cleanup
