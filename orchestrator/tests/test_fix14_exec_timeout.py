"""fix14 — sync exec timeouts are ambiguous for run_cmd/run_powershell.

A run_cmd that hit the agent's timeout used to answer
``{"exit_code": 1, "output": "<earlier lines>"}`` — indistinguishable from
a normal failing command — and nothing reported processes that outlived
the job-object kill (TerminateJobObject is a request, not a receipt).

The fix (plan §14):

- ``RunShellResponse`` gains ``timed_out``/``killed`` (proto3 ``optional``)
  and ``survivor_pids`` gated on ``survivors_known``; ``RunExeResponse``
  gains the same survivor fields. Pre-fix agents omit them, which maps to
  None ("unknown"), never False.
- The tool layer turns ``timed_out`` into ``ok: false, kind: "timed_out"``
  with the partial output kept as ``partial_output``; non-empty survivors
  add ``survivors`` plus a process_manage/thread_manage hint.
- Old agents only earn the elapsed-time heuristic warning.
- The outer orchestrator deadline always outlives the agent-side
  ``timeout_ms`` so the partial-output reply wins the kill race.
"""
from __future__ import annotations

import asyncio
import json as _json

from test_exec_background import _ExecFake, _build_ctx_and_server, _call

from pry.caller import CLIENT_ID
from pry.mcp.tools.exec_ import _run_outer_deadline


class _Fix14Fake(_ExecFake):
    """_ExecFake with canned run_shell / run_exe results (fix14)."""

    def __init__(self, *a, **kw) -> None:
        super().__init__(*a, **kw)
        self.shell_result: dict | None = None
        self.exe_result: dict | None = None

    async def run_shell(self, command: str, shell: str = "cmd",
                        workdir: str = "",
                        timeout_ms: int = 30000) -> dict:
        if self.shell_sleep_s:
            await asyncio.sleep(self.shell_sleep_s)
        return dict(self.shell_result or {"exit_code": 0, "output": "done"})

    async def run_exe(self, exe: str, args: list[str] | None = None,
                      workdir: str = "",
                      timeout_ms: int = 30000) -> dict:
        return dict(self.exe_result or {"exit_code": 0, "stdout": "ok",
                                        "stderr": "", "timed_out": False})


async def _call14(server, tool: str, args: dict) -> dict:
    """The shared ``_call`` flat merge, plus the envelope-level
    ``warnings`` list (which the shared helper drops)."""
    token = CLIENT_ID.set("peer-fix14")
    try:
        result = await server.call_tool(tool, args)
    finally:
        CLIENT_ID.reset(token)
    body = getattr(result, "structured_content", None)
    if body is None:
        text = result.content[0].text if result.content else ""
        body = _json.loads(text) if text else {}
    assert isinstance(body, dict), body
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
    if body.get("warnings"):
        merged["warnings"] = list(body["warnings"])
    return merged


async def _connected(tmp_path, monkeypatch):
    ctx, server = await _build_ctx_and_server(tmp_path, monkeypatch,
                                              fake_cls=_Fix14Fake)
    await _call(server, "target_manage", {"action": "connect"})
    return ctx, server, ctx.session.require_client()


# --------------------------------------------------------------------- #
# timed_out shaping
# --------------------------------------------------------------------- #

async def test_run_cmd_timeout_is_error_with_survivors(tmp_path,
                                                       monkeypatch) -> None:
    """A fake run_shell returning timed_out=True, survivor_pids=[42] gives
    ok: false, kind: "timed_out", partial_output, and survivors == [42]
    with the hint."""
    ctx, server, fake = await _connected(tmp_path, monkeypatch)
    fake.shell_result = {"exit_code": 1, "output": "Pinging 127.0.0.1...\n",
                         "timed_out": True, "killed": True,
                         "survivor_pids": [42]}

    body = await _call14(server, "exec_manage", {
        "action": "run_cmd", "command": "ping -n 30 127.0.0.1",
        "timeout_ms": 2000})
    assert body["ok"] is False, body
    assert body["kind"] == "timed_out"
    assert body["partial_output"] == "Pinging 127.0.0.1...\n"
    assert "output" not in body
    assert body["survivors"] == [42]
    assert "process_manage" in body.get("hint", "")
    assert "thread_manage" in body["hint"]
    assert "timeout_ms=2000" in body["error"]
    assert "output is partial" in body["error"]
    assert body["error"].startswith("run_cmd: ")


async def test_run_cmd_timeout_without_survivors(tmp_path,
                                                 monkeypatch) -> None:
    """survivors=[] (kill was complete) stays silent: no survivors key and
    no process-inspection hint."""
    ctx, server, fake = await _connected(tmp_path, monkeypatch)
    fake.shell_result = {"exit_code": 1, "output": "partial\n",
                         "timed_out": True, "killed": True,
                         "survivor_pids": []}

    body = await _call14(server, "exec_manage", {
        "action": "run_cmd", "command": "ping -n 30 127.0.0.1",
        "timeout_ms": 2000})
    assert body["ok"] is False, body
    assert body["kind"] == "timed_out"
    assert body["partial_output"] == "partial\n"
    assert "survivors" not in body
    assert "process_manage" not in body.get("hint", "")


async def test_run_powershell_timeout_shapes_like_run_cmd(tmp_path,
                                                          monkeypatch) -> None:
    ctx, server, fake = await _connected(tmp_path, monkeypatch)
    fake.shell_result = {"exit_code": 1, "output": "line 1\n",
                         "timed_out": True, "killed": True,
                         "survivor_pids": [7]}

    body = await _call14(server, "exec_manage", {
        "action": "run_powershell", "command": "Start-Sleep 60",
        "timeout_ms": 30000})
    assert body["ok"] is False, body
    assert body["kind"] == "timed_out"
    assert body["partial_output"] == "line 1\n"
    assert body["survivors"] == [7]
    assert body["error"].startswith("run_powershell: ")


async def test_run_exe_and_run_script_timeout_keeps_stream_split(
        tmp_path, monkeypatch) -> None:
    """run_exe / run_script run through RunExe: stdout/stderr stay split as
    partial_output / partial_stderr, and a foreground run_script still
    cleans up its uploaded script."""
    ctx, server, fake = await _connected(tmp_path, monkeypatch)
    fake.exe_result = {"exit_code": 1, "stdout": "out...\n",
                       "stderr": "err...\n", "timed_out": True,
                       "killed": True, "survivor_pids": []}

    body = await _call14(server, "exec_manage", {
        "action": "run_exe", "exe": "task.exe", "timeout_ms": 5000})
    assert body["ok"] is False, body
    assert body["kind"] == "timed_out"
    assert body["partial_output"] == "out...\n"
    assert body["partial_stderr"] == "err...\n"
    assert "stdout" not in body and "stderr" not in body
    assert body["error"].startswith("run_exe: ")
    assert "timeout_ms=5000" in body["error"]

    body = await _call14(server, "exec_manage", {
        "action": "run_script", "script": "echo hi", "shell": "cmd",
        "timeout_ms": 5000})
    assert body["ok"] is False, body
    assert body["kind"] == "timed_out"
    assert body["partial_output"] == "out...\n"
    assert body["error"].startswith("run_script: ")
    # foreground cleanup still happens (fix04 contract, no regression)
    assert fake.deletes


# --------------------------------------------------------------------- #
# old-agent heuristic
# --------------------------------------------------------------------- #

async def test_old_agent_exit1_near_timeout_warns(tmp_path,
                                                  monkeypatch) -> None:
    """A pre-fix agent (no timed_out field — the client maps it to None)
    that answers exit_code 1 after burning the timeout only gets the
    heuristic warning."""
    ctx, server, fake = await _connected(tmp_path, monkeypatch)
    fake.shell_result = {"exit_code": 1, "output": "partial\n",
                         "timed_out": None, "killed": None,
                         "survivor_pids": None}
    fake.shell_sleep_s = 0.35

    body = await _call14(server, "exec_manage", {
        "action": "run_cmd", "command": "hang", "timeout_ms": 1200})
    assert body["ok"] is True, body
    assert ("may have timed out (agent predates timed_out on run_cmd)"
            in body.get("warnings", []))
    assert body["exit_code"] == 1


async def test_old_agent_exit1_early_is_silent(tmp_path, monkeypatch) -> None:
    """Same exit_code 1 but well inside the budget: no warning."""
    ctx, server, fake = await _connected(tmp_path, monkeypatch)
    fake.shell_result = {"exit_code": 1, "output": "failed fast\n",
                         "timed_out": None, "killed": None,
                         "survivor_pids": None}

    body = await _call14(server, "exec_manage", {
        "action": "run_cmd", "command": "exit 1", "timeout_ms": 60000})
    assert body["ok"] is True, body
    assert "warnings" not in body


async def test_old_agent_heuristic_needs_exit_code_1(tmp_path,
                                                     monkeypatch) -> None:
    """Keys fully absent (an even older client dict) and exit_code 0 near
    the budget: still silent."""
    ctx, server, fake = await _connected(tmp_path, monkeypatch)
    fake.shell_result = {"exit_code": 0, "output": "ok\n"}
    fake.shell_sleep_s = 0.35

    body = await _call14(server, "exec_manage", {
        "action": "run_cmd", "command": "slow but fine", "timeout_ms": 1200})
    assert body["ok"] is True, body
    assert "warnings" not in body


# --------------------------------------------------------------------- #
# deadline math
# --------------------------------------------------------------------- #

def test_run_outer_deadline_exceeds_agent_timeout() -> None:
    """The outer deadline must always outlive timeout_ms (plus reply
    slack) whenever the two budgets meet — the agent's partial-output
    reply has to win the race with its own kill."""
    # equal budgets (the original bug): stretched past the kill + 5 s
    assert _run_outer_deadline(60.0, 60000) == 65.0
    assert _run_outer_deadline(120.0, 120000) == 125.0
    # _effective_timeout_ms derived ceiling: 115 s kill inside a 115 s
    # outer deadline
    assert _run_outer_deadline(115.0, 115000) > 115.0
    # always longer than timeout_ms in every meeting case
    for timeout_s, eff_ms in ((60.0, 60000), (90.0, 90000),
                              (115.0, 115000), (120.0, 115000)):
        assert _run_outer_deadline(timeout_s, eff_ms) * 1000 > eff_ms


def test_run_outer_deadline_keeps_short_caps_and_disables() -> None:
    """A deliberately shorter timeout_s still bounds the call (the
    test_exec_background deadline contract), and timeout_s=0 stays
    disabled."""
    assert _run_outer_deadline(0.2, 60000) == 0.2
    assert _run_outer_deadline(30.0, 60000) == 30.0
    assert _run_outer_deadline(0.0, 60000) == 0.0
