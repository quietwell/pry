"""fix07 — ``exec_manage detached_tail`` returned the log twice when
``log_path`` merged the streams.

``run_detached(log_path=...)`` sets stdout_path = stderr_path = log_path,
and detached_tail always asked stderr_too=True, so the tool returned both
tails — identical bytes, doubled tokens, on every poll. The fix calls
detached_status first and, when the stream paths are equal, asks for the
stdout tail only and reports ``merged_streams: true``. Either way the
response now carries running/exit_code/pid so one poll suffices, and it
drives the fix04 deferred run_script cleanup.
"""
from __future__ import annotations

from test_exec_background import _build_ctx_and_server, _call


def _seed_job(fake, hid: str, *, stdout_path: str, stderr_path: str,
              running: bool = False, exit_code: int = 0) -> None:
    fake.jobs[hid] = {"ok": True, "running": running,
                      "exit_code": exit_code, "pid": 4242,
                      "stdout_path": stdout_path, "stderr_path": stderr_path,
                      "exited_ts": 1, "stdout_size": 12, "stderr_size": 12}


async def test_merged_streams_give_one_tail(tmp_path, monkeypatch) -> None:
    ctx, server = await _build_ctx_and_server(tmp_path, monkeypatch)
    await _call(server, "target_manage", {"action": "connect"})
    fake = ctx.session.require_client()
    log = r"C:\pry\spike\soak.log"
    # equal modulo case — the comparison lower()s both sides
    _seed_job(fake, "h-0001", stdout_path=log, stderr_path=log.upper(),
              exit_code=0)
    fake.tail_text["stdout"] = "hi\n"
    fake.tail_totals["stdout"] = 3
    fake.tail_text["stderr"] = "MUST NOT APPEAR"
    fake.tail_totals["stderr"] = 99

    body = await _call(server, "exec_manage", {
        "action": "detached_tail", "handle_id": "h-0001"})
    assert body["ok"] is True, body
    assert body["merged_streams"] is True
    assert body["tail"] == "hi\n"
    assert body["total"] == 3
    assert body["log_path"].lower() == log.lower()
    assert "stderr_tail" not in body
    # one poll must suffice
    assert body["running"] is False
    assert body["exit_code"] == 0
    assert body["pid"] == 4242
    # the agent must not be asked for the same bytes twice
    assert fake.tail_calls == [("h-0001", 65536, False)]


async def test_distinct_streams_give_both_tails(tmp_path, monkeypatch) -> None:
    ctx, server = await _build_ctx_and_server(tmp_path, monkeypatch)
    await _call(server, "target_manage", {"action": "connect"})
    fake = ctx.session.require_client()
    _seed_job(fake, "h-0001", stdout_path=r"C:\pry\o.log",
              stderr_path=r"C:\pry\e.log", running=True)
    fake.tail_text["stdout"] = "out\n"
    fake.tail_totals["stdout"] = 4
    fake.tail_text["stderr"] = "err\n"
    fake.tail_totals["stderr"] = 4

    body = await _call(server, "exec_manage", {
        "action": "detached_tail", "handle_id": "h-0001"})
    assert body["ok"] is True, body
    assert "merged_streams" not in body
    assert body["stdout_tail"] == "out\n"
    assert body["stderr_tail"] == "err\n"
    assert body["stdout_total"] == 4
    assert body["stderr_total"] == 4
    # one poll must suffice here too
    assert body["running"] is True
    assert body["exit_code"] == 0
    assert body["pid"] == 4242
    assert fake.tail_calls == [("h-0001", 65536, True)]


async def test_tail_cleans_up_script_on_merged_path(
        tmp_path, monkeypatch) -> None:
    """fix04 hook: a finished job's tail poll deletes the parked script."""
    ctx, server = await _build_ctx_and_server(tmp_path, monkeypatch)
    await _call(server, "target_manage", {"action": "connect"})
    fake = ctx.session.require_client()
    body = await _call(server, "exec_manage", {
        "action": "run_script", "shell": "cmd",
        "script": "echo hi", "background": True})
    assert body["ok"] is True, body
    uploaded = fake.uploads[-1]
    hid = body["handle_id"]
    # as if the job had been spawned with log_path= (merged streams)
    fake.jobs[hid]["stdout_path"] = r"C:\pry\t7.log"
    fake.jobs[hid]["stderr_path"] = r"C:\pry\t7.log"
    fake.jobs[hid]["running"] = False

    body = await _call(server, "exec_manage", {
        "action": "detached_tail", "handle_id": hid})
    assert body["merged_streams"] is True
    assert fake.deletes == [(uploaded, True)]
    assert not ctx._script_cleanup


async def test_tail_cleans_up_script_on_split_path(
        tmp_path, monkeypatch) -> None:
    ctx, server = await _build_ctx_and_server(tmp_path, monkeypatch)
    await _call(server, "target_manage", {"action": "connect"})
    fake = ctx.session.require_client()
    body = await _call(server, "exec_manage", {
        "action": "run_script", "shell": "cmd",
        "script": "echo hi", "background": True})
    assert body["ok"] is True, body
    uploaded = fake.uploads[-1]
    hid = body["handle_id"]
    fake.jobs[hid]["running"] = False  # spawned jobs start running=True

    body = await _call(server, "exec_manage", {
        "action": "detached_tail", "handle_id": hid})
    assert "merged_streams" not in body
    assert fake.deletes == [(uploaded, True)]
    assert not ctx._script_cleanup
