"""Exec tool registration for the pry MCP server.

Wraps the exact code that used to live inline inside ``build_server``.
Every symbol the closure closes over is re-exported by ``.common`` —
``from .common import *`` brings in the pydantic types, the
``AgentClient`` / ``FindingsLedger`` / ``IdaBridge`` handles, the
``READONLY_*`` annotations, the ``PRIMARY_TARGET`` default, and every
``_helper`` function.
"""

from __future__ import annotations

import time as _time

from .common import *  # noqa: F401,F403 — closures rely on module-scope helpers
from .context import Context
from .follow import (  # noqa: F401 — file_manage closure calls these directly
    _auto_key,
    _auto_kick_start,
    _auto_kick_status,
    _auto_kick_stop,
    _follow_key,
    _follow_list,
    _follow_poll,
    _follow_start,
    _follow_stop,
)


def _call_status(r: dict[str, Any]) -> str:
    """exec_manage(action='call') status field — timeout | exception |
    completed | incomplete."""
    if r.get("timed_out"):
        return "timeout"
    if r.get("exception"):
        return "exception"
    if r.get("ok"):
        return "completed"
    return "incomplete"


async def _resolve_call_target(address: Any, space: str, client, pid: int) -> int:
    """Resolve the exec_manage call target: plain int/'0x…' → _addr;
    'module+offset' → module-list lookup; 'module!export' → export walk."""
    if isinstance(address, str):
        s = address.strip()
        if "!" in s and not s.lower().startswith("0x"):
            mod, _, exp = s.partition("!")
            mod = mod.strip()
            exp = exp.strip()
            if not mod or not exp:
                raise ValueError(f"call: {address!r} not valid module!export notation")
            exports = await client.mem_exports(pid, mod, kernel=(space == "kernel"))
            want = exp.lower()
            for e in exports:
                nm = str(e.get("name", "")).lower()
                if nm == want:
                    return int(_addr(e.get("address"), name="address"))
            listed = ", ".join(str(e.get("name", "?")) for e in exports[:5])
            raise ValueError(
                f"call: export {exp!r} not found in {mod!r} "
                f"(sample: {listed or 'none'})")
        if "+" in s:
            return await _addr_resolve(address, client,
                                       kernel=(space == "kernel"), pid=pid)
    return _addr(address, "address")


def _sniff_script_shell(script: str, local_path: str) -> str:
    """Best-effort shell detection for ``run_script`` when the caller left
    ``shell`` unset. A ``local_path`` extension wins; inline text is scored
    on language markers. Returns "" when nothing is recognizable (caller
    falls back to 'cmd', the historical default).
    """
    import re as _re

    if local_path:
        ext = local_path.rsplit(".", 1)[-1].lower() if "." in local_path else ""
        if ext == "ps1":
            return "powershell"
        if ext in ("py", "pyw"):
            return "python"
        if ext in ("bat", "cmd"):
            return "cmd"
    head = (script or "")[:8192]
    if not head.strip():
        return ""
    # Python first — its markers don't overlap the shell ones.
    if _re.search(r"(?m)^\s*(import\s+\w|from\s+\w+\s+import|"
                  r"def\s+\w+\(|#!\S*python)", head):
        return "python"
    # Unambiguous batch markers short-circuit to cmd.
    if _re.search(r"(?im)^\s*(@?echo\s+off|setlocal\b|goto\s+:?\w+|"
                  r"if\s+exist\s)", head) or _re.search(r"%~?[%\w]", head):
        return "cmd"
    score = 0
    if _re.search(r"(?im)^\s*(param|function)\s*[\(\{]", head):
        score += 2
    if _re.search(r"(?im)^\s*#requires|<#", head):
        score += 2
    if _re.search(
            r"\b(Get|Set|New|Write|Invoke|Select|Where|ForEach|Start|Stop|"
            r"Test|Resolve|Convert|Out|Read|Remove|Copy|Move|Add|Clear|"
            r"Enter|Exit|Find|Format|Measure|Mount|Save|Send|Split|Join|"
            r"Group|Sort|Compare|Expand|Export|Import|Enable|Disable|"
            r"Register|Rename|Restart|Restore|Uninstall|Unregister|Update|"
            r"Wait|Watch)-[A-Za-z]+", head):
        score += 2
    if _re.search(r"\$\w+\s*=", head):
        score += 1
    if _re.search(r"(?i)\s-(eq|ne|gt|lt|ge|le|match|like|contains|"
                  r"replace|split|join)\b", head):
        score += 1
    return "powershell" if score >= 2 else ""


async def _exec_deadline(coro, timeout_s: float):
    """orchestrator-side per-call deadline. ``asyncio.wait_for``
    cancels the coroutine, which cancels the in-flight gRPC call — the
    same effect as the wire ``timeout=`` kwarg that not every
    agent_client method exposes. ``0`` disables."""
    if not timeout_s or timeout_s <= 0:
        return await coro
    return await asyncio.wait_for(coro, timeout=timeout_s)


_KILL_TREE_NOTE = (". WARNING: timeout_ms expiry OR an aborted / "
                   "deadline-exceeded call kills the WHOLE process tree "
                   "mid-action — no rollback, side effects already done "
                   "stay done, and processes started outside the job "
                   "(COM/AppX activation, services) survive unlisted. "
                   "Anything with side effects (install, inject, restart "
                   "an app/service) belongs on run_detached")

_SIDE_EFFECTS_NOTE = ("unknown — the child was killed mid-action; inspect "
                      "the target (process_manage list, files it writes) "
                      "before retrying. Processes it started outside its "
                      "job (COM/AppX activation, services) are not killed "
                      "and not listed in survivors")

#: detached_wait budget cap — below the MCP host deadline, same rule as
#: target_manage(action='wait_connectable').
_DETACHED_WAIT_MAX_S = 50.0
_DETACHED_WAIT_POLL_S = 0.5


def _deadline_err(action: str, timeout_s: float, hint: str) -> str:
    out: dict[str, Any] = {
        "ok": False, "kind": "deadline_exceeded",
        "error": (f"{action}: no response within "
                  f"timeout_s={timeout_s}"),
        "hint": hint}
    if action in ("run_exe", "run_powershell", "run_cmd", "run_script"):
        # the orchestrator's deadline cancels the gRPC call, and the
        # agent's drain loop kills the child's job on cancel.
        out["child_killed"] = "likely"
        out["side_effects"] = _SIDE_EFFECTS_NOTE
    return _j(out)


async def _detached_wait(ctx, c, view: str, handle_id: str, *,
                         timeout_s: float, pattern: str,
                         tail_bytes: int) -> dict[str, Any]:
    """``exec_manage(action='detached_wait')`` — server-side wait on a
    detached job: until it exits, or (``pattern``) until its log matches.
    Polls ``detached_status`` (+ ``detached_tail`` for a pattern) every
    0.5 s within a budget capped below the MCP deadline. ``met: false``
    with ``timed_out: true`` means the budget ran out first."""
    import asyncio as _asyncio
    import re as _re
    rx = None
    if pattern:
        try:
            rx = _re.compile(pattern)
        except _re.error as exc:
            return {"ok": False, "kind": "bad_arg",
                    "error": f"detached_wait: grep is not a valid regex: "
                             f"{exc}"}
    budget = min(float(timeout_s or 30.0), _DETACHED_WAIT_MAX_S)
    t0 = _time.monotonic()
    polls = 0
    match = None
    st: dict[str, Any] = {}
    while True:
        st = await c.detached_status(handle_id)
        polls += 1
        if rx is not None:
            t = await c.detached_tail(handle_id, int(tail_bytes or 65536),
                                      stderr_too=True)
            text = f"{t.get('stdout_tail') or ''}\n{t.get('stderr_tail') or ''}"
            m = rx.search(text)
            if m:
                match = m.group(0)
        if match is not None or not st.get("running"):
            break
        if _time.monotonic() - t0 + _DETACHED_WAIT_POLL_S > budget:
            break
        await _asyncio.sleep(_DETACHED_WAIT_POLL_S)
    met = match is not None if rx is not None else not st.get("running")
    await _maybe_cleanup_script(ctx, c, view, handle_id,
                                finished=not st.get("running"))
    out: dict[str, Any] = {
        "ok": True, "handle_id": handle_id,
        "condition": "pattern" if rx is not None else "exit",
        "met": bool(met), "timed_out": not met and bool(st.get("running")),
        "running": st.get("running"), "exit_code": st.get("exit_code"),
        "pid": st.get("pid"),
        "waited_s": round(_time.monotonic() - t0, 2), "polls": polls,
    }
    if match is not None:
        out["match"] = match
    if rx is not None and not met and not st.get("running"):
        out["note"] = "the job exited before the pattern appeared"
    return out


_DETACHED_DEADLINE_HINT = ("spawn may have succeeded — check detached "
                           "handles / detached_status / detached_tail "
                           "before retrying")
_RUN_DEADLINE_HINT = ("sync run_* enforces timeout_ms on the agent (child "
                      "process gets killed on expiry) AND an outer "
                      "timeout_s on the orchestrator — raising timeout_s "
                      "alone no longer stretches the child window: pass "
                      "timeout_ms = min(timeout_s*1000, mcp_budget) too, "
                      "or switch to exec_manage(action='run_detached') "
                      "for anything that can hang (poll detached_status "
                      "/ detached_tail)")


# when the caller raised timeout_s above the default 60s
# but left timeout_ms at its default 60000, derive a matching timeout_ms
# so the agent-side process deadline keeps up with the orchestrator-side
# await deadline. Capped at the MCP response-budget ceiling to leave room
# for round-trip encode/transfer.
# T2.6 (PR#1): default bumped 30s -> 60s. WMI-heavy calls (host_info,
# some reg reads) regularly brush the old 30s ceiling. Still under the
# MCP response-budget ceiling.
_EXEC_TIMEOUT_MS_DEFAULT = 60000
_EXEC_TIMEOUT_MS_CEILING_MS = 115_000  # MCP host hard deadline is ~120s


def _effective_timeout_ms(timeout_ms: int, timeout_s: float) -> int:
    """Phase 1.3: reconcile the agent-side child deadline with the outer
    orchestrator await deadline. When ``timeout_ms`` is still the default
    30000 but ``timeout_s`` was raised, grow ``timeout_ms`` to match
    (capped at the host budget). Explicit non-default ``timeout_ms``
    always wins."""
    if timeout_ms != _EXEC_TIMEOUT_MS_DEFAULT:
        return int(timeout_ms)
    if timeout_s <= 0 or timeout_s * 1000 <= _EXEC_TIMEOUT_MS_DEFAULT:
        return int(timeout_ms)
    return int(min(timeout_s * 1000, _EXEC_TIMEOUT_MS_CEILING_MS))


def _run_outer_deadline(timeout_s: float, eff_ms: int) -> float:
    """Outer orchestrator deadline for a sync run_* call (fix14).

    The outer deadline must never fire in the same breath as the agent's
    own ``timeout_ms`` kill: the agent's partial-output reply has to WIN
    that race or the run reports ``deadline_exceeded`` and the captured
    output is lost. When both budgets are given and the outer one reaches
    the agent-side kill (today they can even be equal — e.g.
    ``timeout_ms=120000`` with ``timeout_s=120``, or a derived
    ``_effective_timeout_ms`` landing exactly on ``timeout_s``), the outer
    deadline stretches to ``timeout_ms / 1000 + 5`` s. A deliberately
    SHORTER ``timeout_s`` (a caller bounding the call well below the child
    window) still bounds the call as-is."""
    if not timeout_s or timeout_s <= 0:
        return 0.0  # no outer deadline (the wire timeout still applies)
    if eff_ms and timeout_s * 1000.0 >= eff_ms:
        return max(float(timeout_s), eff_ms / 1000.0 + 5.0)
    return float(timeout_s)


#: Result fields that carry a command's captured text output. Filtering
#: applies to each independently so a `grep` that matches only in stderr
#: does not silently empty stdout.
_OUTPUT_FIELDS = ("output", "stdout", "stderr",
                  "partial_output", "partial_stderr",
                  # read_console (shell_read -> {"data": ...})
                  "data", "text",
                  # detached_tail: merged "tail", or the split pair
                  "tail", "stdout_tail", "stderr_tail")

#: Hard cap on filtered lines kept inline, so a pattern matching
#: everything cannot defeat the point of filtering.
_FILTER_LINE_CAP = 2000


def _filter_text(text: str, *, grep: str, grep_context: int,
                 tail_lines: int) -> tuple[str, int, int, int]:
    """Apply grep / tail to one output field.

    Returns ``(text, lines_in, lines_out, matches)``. `grep` runs first,
    keeping matching lines plus `grep_context` lines either side (merged,
    never duplicated); `tail_lines` then keeps the last N of whatever
    survived. A grep that matches nothing yields the empty string — the
    caller is told so explicitly rather than being handed something that
    looks like empty command output.
    """
    import re as _re
    lines = text.splitlines()
    lines_in = len(lines)
    matches = 0
    if grep:
        rx = _re.compile(grep)
        keep: set[int] = set()
        for i, ln in enumerate(lines):
            if rx.search(ln):
                matches += 1
                lo = max(0, i - grep_context)
                hi = min(len(lines), i + grep_context + 1)
                keep.update(range(lo, hi))
        lines = [lines[i] for i in sorted(keep)]
    if tail_lines > 0:
        lines = lines[-tail_lines:]
    if len(lines) > _FILTER_LINE_CAP:
        lines = lines[:_FILTER_LINE_CAP]
    return "\n".join(lines), lines_in, len(lines), matches


#: Don't bother storing a full copy of output this small — the filtered
#: text is within a few lines of it anyway.
_FILTER_STORE_MIN = 2048


def apply_output_filter(r: Any, *, grep: str = "", grep_context: int = 0,
                        tail_lines: int = 0, spill_dir: Any = None) -> Any:
    """Filter a run result's text output in place, reporting what it did.

    Runs orchestrator-side AFTER the RPC and BEFORE the spill check, so a
    multi-megabyte output filtered to a handful of lines never spills at
    all and the caller saves the follow-up round trip.

    Two invariants keep this honest:

    * **The unfiltered text is never the thing that got thrown away.**
      Each field over ``_FILTER_STORE_MIN`` is written to the spill store
      first, and its sha is reported under ``filter.unfiltered``, so the
      complete output stays retrievable with ``read_artifact`` /
      ``grep_artifact``. A filter must not be the only copy.
    * A pattern that matches nothing reports ``lines_out: 0`` plus a hint
      naming ``grep_artifact`` with the stored sha, so an empty result can
      never be misread as empty command output.
    """
    if not isinstance(r, dict) or not (grep or tail_lines > 0):
        return r
    grep_context = max(0, int(grep_context))
    tail_lines = max(0, int(tail_lines))
    total_in = total_out = total_matches = 0
    touched: list[str] = []
    stored: dict[str, Any] = {}
    for field in _OUTPUT_FIELDS:
        val = r.get(field)
        if not isinstance(val, str) or not val:
            continue
        if spill_dir is not None and len(val) >= _FILTER_STORE_MIN:
            try:
                from .._spill import store_text as _store_text
                stored[field] = _store_text(val, spill_dir)
            except Exception as exc:  # noqa: BLE001
                # Storing is best effort, but a caller must never believe
                # the full output is retrievable when it is not.
                stored[field] = {"error": f"{type(exc).__name__}: {exc}"}
        new, lin, lout, m = _filter_text(
            val, grep=grep, grep_context=grep_context, tail_lines=tail_lines)
        r[field] = new
        total_in += lin
        total_out += lout
        total_matches += m
        touched.append(field)
    if not touched:
        return r
    info: dict[str, Any] = {
        "fields": touched,
        "lines_in": total_in,
        "lines_out": total_out,
    }
    if grep:
        info["grep"] = grep
        info["matches"] = total_matches
        if grep_context:
            info["grep_context"] = grep_context
    if tail_lines:
        info["tail_lines"] = tail_lines
    if stored:
        info["unfiltered"] = stored
        shas = [v.get("sha256") for v in stored.values() if v.get("sha256")]
        info["note"] = (
            "filtered orchestrator-side; the unfiltered output is stored in "
            "full — read it with file_manage(action='read_artifact'|"
            "'grep_artifact', sha256=filter.unfiltered.<field>.sha256)"
            if shas else
            "filtered orchestrator-side; storing the unfiltered output "
            "FAILED — see filter.unfiltered.<field>.error")
    else:
        info["note"] = ("filtered orchestrator-side; the output was small "
                        "enough that no full copy was stored")
    if grep and total_matches == 0:
        sha_hint = ""
        for v in stored.values():
            if v.get("sha256"):
                sha_hint = (f" or search the full payload with "
                            f"file_manage(action='grep_artifact', "
                            f"sha256='{v['sha256']}', pattern=...)")
                break
        info["hint"] = (
            f"grep {grep!r} matched no line in {total_in} lines of output — "
            f"this is an empty FILTER result, not empty output; retry with a "
            f"looser pattern{sha_hint}")
    r["filter"] = info
    return r


def _sync_run_result(action: str, r: Any, eff_ms: int,
                     elapsed_s: float, *,
                     grep: str = "", grep_context: int = 0,
                     tail_lines: int = 0, spill_dir: Any = None) -> Any:
    """fix14 response shaping for a foreground run_* result.

    A run the agent had to kill on timeout is an ERROR
    (``kind="timed_out"``), not a normal ``exit_code=1`` result: the
    partial output stays but is renamed ``partial_output`` so it can't be
    mistaken for the child's complete output. Pre-fix agents report no
    ``timed_out`` field at all (proto3 presence maps it to None) — for
    those an exit 1 that consumed (almost) the whole timeout only earns a
    warning, because nothing better is available."""
    if not isinstance(r, dict):
        return r
    if r.get("timed_out"):
        out: dict[str, Any] = {
            "ok": False, "kind": "timed_out",
            "error": (f"{action}: child exceeded timeout_ms={eff_ms} "
                      "and was killed; output is partial"),
        }
        if "output" in r:
            out["partial_output"] = r.pop("output")
        elif "stdout" in r:
            # run_exe / run_script shape: keep the stream split, all of it
            # explicitly partial.
            out["partial_output"] = r.pop("stdout")
            if "stderr" in r:
                out["partial_stderr"] = r.pop("stderr")
        survivors = r.pop("survivor_pids", None) or []
        out.update({k: v for k, v in r.items() if v is not None})
        out["side_effects"] = _SIDE_EFFECTS_NOTE
        if survivors:
            out["survivors"] = list(survivors)
            out["hint"] = ("processes outlived the kill (blocked in the "
                           "kernel or protected): inspect with "
                           "process_manage(get, pid=…)/thread_manage("
                           "list, pid=…)")
        return apply_output_filter(out, grep=grep,
                                   grep_context=grep_context,
                                   tail_lines=tail_lines,
                                   spill_dir=spill_dir)
    if (r.get("timed_out") is None and r.get("exit_code") == 1
            and eff_ms and elapsed_s >= eff_ms / 1000.0 - 1.0):
        # Old agent (no timed_out on run_cmd/run_powershell): an exit 1
        # that burned the whole timeout looks exactly like the kill the
        # agent just performed but cannot report.
        r.setdefault("warnings", []).append(
            f"may have timed out (agent predates timed_out on {action})")
    return apply_output_filter(r, grep=grep, grep_context=grep_context,
                               tail_lines=tail_lines, spill_dir=spill_dir)


# module-level so the lazy action-enum annotation resolves.
# Retired duplicates of process_manage verbs (which also guard pid=0).
_EXEC_MOVED: dict[str, tuple[str, str]] = {
    "kill_process": ("process_manage", "kill"),
    "suspend": ("process_manage", "suspend"),
    "resume": ("process_manage", "resume"),
}

EXEC_ACTIONS = ["run_exe", "run_powershell", "run_cmd", "start_shell",
                "write_console", "read_console", "stop_shell",
                "shells",
                # v15: remote function call (gate: security.allow_function_call)
                "call",
                "run_detached", "detached_status", "detached_tail",
                "detached_wait",
                "detached_kill", "detached_follow",
                "run_script",
                # discoverability:
                "actions"]


async def _cleanup_script(c, remote_full: str) -> None:
    """Best-effort removal of a run_script temp file. Agents started without
    ``--allow-delete`` refuse hard deletes (``no_trash=True`` ->
    ``kind='not_permitted'``); fall back to the agent's trash so the script
    doesn't linger in the work dir."""
    try:
        res = await c.file_delete(remote_full, no_trash=True)
    except Exception:  # noqa: BLE001 — cleanup never masks the run result
        return
    if isinstance(res, dict) and res.get("ok") is False:
        try:
            await c.file_delete(remote_full, no_trash=False)
        except Exception:  # noqa: BLE001
            pass


async def _maybe_cleanup_script(ctx, c, view: str, handle_id: str,
                                *, finished: bool) -> None:
    """Deferred run_script cleanup (see ``Context._script_cleanup``).

    A background ``run_script`` keeps its uploaded script on the target
    until the detached job has finished — deleting it right after
    ``run_detached`` raced cmd/powershell, which hadn't opened the file
    yet. The finishing observation is a ``detached_status``/
    ``detached_tail`` reporting ``running == False`` or any
    ``detached_kill``; whatever remains is swept per view / at session
    end."""
    if not finished:
        return
    remote_full = ctx._script_cleanup.pop((view, handle_id), None)
    if remote_full:
        await _cleanup_script(c, remote_full)


def register(mcp, ctx: Context) -> None:
    """Register the ``exec_manage`` tool on *mcp*, using *ctx* for state."""
    # ------------------------------------------------------------- exec_manage --

    _EXEC_ACTION_HELP = {
        "actions": {"one_liner": "this list — per-verb help",
                    "key_args": "none",
                    "example": "exec_manage(action='actions')"},
        "run_exe": {"one_liner": "spawn an exe on the target, capture "
                                 "stdout/stderr (timeout_ms bounded, 60s "
                                 "default; auto_retry_on_timeout re-runs "
                                 "once at 2x; background=true detaches)",
                    "key_args": "exe, args_list, workdir, timeout_ms, "
                                "background, timeout_s, "
                                "auto_retry_on_timeout",
                    "example": "exec_manage(action='run_exe', exe='whoami.exe', "
                               "timeout_ms=10000)"},
        "run_powershell": {"one_liner": "run a PowerShell command "
                                        "(auto-base64 encoded, quoting- "
                                        "safe; CLIXML <Objs> noise "
                                        "stripped by default — "
                                        "preserve_clixml=true keeps it; "
                                        "background=true detaches)",
                           "key_args": "command | script_b64, timeout_ms, "
                                       "background, timeout_s, "
                                       "preserve_clixml, "
                                       "auto_retry_on_timeout",
                           "example": "exec_manage(action='run_powershell', "
                                      "command='Get-Process -Name lsass')"},
        "run_cmd": {"one_liner": "run a cmd.exe command (double quotes "
                                 "and & get mangled through the double "
                                 "parse — non-trivial commands belong "
                                 "on run_script, which uploads the "
                                 "script verbatim; background=true "
                                 "detaches)",
                    "key_args": "command, timeout_ms, background, timeout_s, grep, grep_context, tail_lines",
                    "example": "exec_manage(action='run_cmd', command='dir C:\\\\')"},
        "start_shell": {"one_liner": "open a persistent interactive shell "
                                     "session on the target",
                        "key_args": "shell ('cmd'|'powershell')",
                        "example": "exec_manage(action='start_shell', "
                                   "shell='powershell')"},
        "write_console": {"one_liner": "send input to a shell session",
                          "key_args": "session_id, data",
                          "example": "exec_manage(action='write_console', "
                                     "session_id=3, data='dir\\n')"},
        "read_console": {"one_liner": "read buffered output from a shell "
                                      "session",
                         "key_args": "session_id",
                         "example": "exec_manage(action='read_console', "
                                    "session_id=3)"},
        "stop_shell": {"one_liner": "close a shell session",
                       "key_args": "session_id",
                       "example": "exec_manage(action='stop_shell', "
                                  "session_id=3)"},
        "shells": {"one_liner": "list live shell session ids on the agent",
                       "key_args": "none",
                       "example": "exec_manage(action='shells')"},
        "call": {"one_liner": "call a function in target context and read "
                              "rax (gate: security.allow_function_call)",
                 "key_args": ("address (int | '0x…' | 'module+offset' | "
                              "'module!export'), space ('user'|'kernel'), "
                              "pid (user), call_args, timeout_ms, "
                              "kill_on_timeout, force, name (view selector)"),
                 "example": ("exec_manage(action='call', space='user', "
                             "address='kernel32!GetCurrentProcessId', "
                             "pid=1234)")},
        "run_detached": {"one_liner": "spawn detached w/ per-handle log "
                                      "files — survives MCP timeouts. "
                                      "log_path= is sugar for both "
                                      "stdout_path+stderr_path AND a "
                                      "per-runtime unbuffer env.",
                         "key_args": "command (cmdline), workdir, "
                                     "stdout_path, stderr_path, "
                                     "log_path, timeout_s",
                         "example": "exec_manage(action='run_detached', "
                                    "command='python work.py', "
                                    "log_path='C:\\\\tmp\\\\work.log')"},
        "detached_status": {"one_liner": "poll a detached handle",
                            "key_args": "handle_id",
                            "example": "exec_manage(action='detached_status', "
                                       "handle_id='h1')"},
        "detached_tail": {"one_liner": "tail a detached job's stdout/stderr "
                                       "log files",
                          "key_args": "handle_id, tail_bytes",
                          "example": "exec_manage(action='detached_tail', "
                                     "handle_id='h1')"},
        "detached_kill": {"one_liner": "kill a detached job",
                          "key_args": "handle_id",
                          "example": "exec_manage(action='detached_kill', "
                                     "handle_id='h1')"},
        "detached_follow": {"one_liner": "subscribe to a detached job's "
                                         "stdout/stderr via follow_start "
                                         "plus exit status — change-notify "
                                         "instead of polling",
                            "key_args": "handle_id",
                            "example": "exec_manage(action='detached_follow', "
                                       "handle_id='h1')"},
        "run_script": {"one_liner": "run an orchestrator-side script file "
                                    "against the target (powershell: "
                                    "CLIXML <Objs> stripped by default, "
                                    "preserve_clixml=true keeps it)",
                       "key_args": "local_path | script, preserve_clixml",
                       "example": "exec_manage(action='run_script', "
                                  "local_path='scripts/x.ps1')"},
        "detached_wait": {"one_liner": "block server-side until a detached "
                                       "job exits — or, with grep=, until "
                                       "its log matches the regex (also "
                                       "returns on exit) — for up to "
                                       "timeout_s (default 30, cap "
                                       f"{int(_DETACHED_WAIT_MAX_S)}); "
                                       "replaces sleep/poll loops",
                          "key_args": "handle_id, timeout_s, grep, "
                                      "tail_bytes",
                          "example": "exec_manage(action='detached_wait', "
                                     "handle_id='h1', grep='READY', "
                                     "timeout_s=45)"},
    }
    # Say LOUDLY that a sync run is not
    # transactional. timeout_ms expiry kills the job tree, and so does a
    # cancelled / deadline-exceeded MCP call (the gRPC cancel reaches the
    # agent's drain loop) — mid-action, with no rollback.
    for _v in ("run_exe", "run_powershell", "run_cmd", "run_script"):
        _EXEC_ACTION_HELP[_v]["one_liner"] += _KILL_TREE_NOTE

    @mcp.tool(annotations=READONLY_FALSE, output_schema=None)
    async def exec_manage(action: Annotated[str, Field(json_schema_extra={"enum": EXEC_ACTIONS})],
                          exe: str = "", args_list: list[str] | None = None,
                          command: str = "", workdir: str = "", timeout_ms: int = 60000,
                          shell: str = "", session_id: int = 0, data: str = "",
                          pid: int = 0, script_b64: str = "",
                          handle_id: str = "",
                          stdout_path: str = "", stderr_path: str = "",
                          log_path: str = "",
                          tail_bytes: int = 65536,
                          local_path: str = "", script: str = "",
                          background: bool = False,
                          timeout_s: float = 0.0,
                          force: bool = False,
                          name: str = "",
                          space: str = "user",
                          address: Any = 0,
                          call_args: list | None = None,
                          kill_on_timeout: bool = False,
                          # T2.6 (PR#1): one-shot retry at 2x timeout when
                          # the first attempt comes back `timed_out=True`.
                          # Capped at the MCP ceiling.
                          auto_retry_on_timeout: bool = False,
                          # T2.2 (PR#1): keep trailing CLIXML <Objs ...>
                          # on stderr/stdout for diagnostic callers. Agent
                          # trims by default (noise reduction).
                          preserve_clixml: bool = False,
                          # Inline output filtering, applied
                          # orchestrator-side after the RPC and before the
                          # spill check: a big output reduced to the lines
                          # that matter never spills, so the follow-up
                          # read_artifact round trip disappears. The
                          # unfiltered text is stored in full and its sha
                          # reported under filter.unfiltered — a filter is
                          # never the only copy.
                          grep: str = "",
                          grep_context: int = 0,
                          tail_lines: int = 0) -> str:
        """Process execution: run_exe/run_cmd/run_powershell (sync),
        run_script (upload+run), run_detached + detached_* handles,
        start_shell/write_console/read_console persistent shells,
        call (in-context function call — gated by
        security.allow_function_call). Process kill/suspend/resume live
        on process_manage.

        Anything that CAN hang belongs on run_detached or background=true
        — the sync verbs lose stdout to DEADLINE_EXCEEDED. Anything beyond
        a trivial one-liner belongs on run_script (the cmd/powershell
        double parse mangles quoting).

        Big output: pass grep='regex' (with grep_context=N) and/or
        tail_lines=N to filter orchestrator-side before the response is
        built, so a huge stdout never spills and no follow-up read is
        needed. The unfiltered text is still stored in full — its sha
        arrives on filter.unfiltered.<field>.sha256 for
        file_manage(action='read_artifact'|'grep_artifact'). Per-verb
        help: exec_manage(action='actions', verb='<verb>')."""
        args_list = args_list or []
        args = {"action": action, "exe": exe, "command": command, "pid": pid}
        # Inline output filter, threaded into the sync-run shaping helper.
        _filt = {"grep": grep, "grep_context": grep_context,
                 "tail_lines": tail_lines,
                 "spill_dir": ctx.cfg.spill_dir()}

        async def run() -> str:
            nonlocal action, script, shell
            # discovery verb — pure compute, before require_client.
            if action == "actions":
                return _actions_help("exec_manage", _EXEC_ACTION_HELP)
            if action in _EXEC_MOVED:
                new_tool, new_action = _EXEC_MOVED[action]
                return _moved_verb("exec_manage", action, new_tool,
                                   new_action)
            # `script_b64` used to feed
            # `powershell -EncodedCommand`, which corrupted long payloads
            # mid-stream (padding/terminator bugs). Decode it here and run
            # the result through the run_script upload path — a file can't
            # get mangled by command-line quoting.
            if script_b64 and action in ("run_powershell", "run_script"):
                import base64 as _b64
                try:
                    decoded = _b64.b64decode(script_b64, validate=True) \
                        .decode("utf-16-le")
                except Exception as exc:
                    return _j({"ok": False, "kind": "bad_script_b64",
                               "error": f"script_b64 decode failed: {exc}",
                               "hint": "expected base64 of UTF-16LE text "
                                       "(the -EncodedCommand format); or pass "
                                       "script= with shell='powershell' to "
                                       "run_script instead"})
                action = "run_script"
                script = decoded
                shell = shell or "powershell"
            # name= resolves machine.view; the canonical key also
            # namespaces the exec_shell/exec_detached ownership tags below.
            try:
                view = ctx.session.resolve_view_name(name)
            except Exception as exc:
                if not name:
                    raise  # ambiguous/no-target: keep the original error
                # a job-name-looking name= here reads as "name my
                # detached job" but selects a target view — say so
                # instead of a bare unknown-machine error.
                return _j({
                    "ok": False, "kind": "bad_arg",
                    "error": f"exec_manage {action}: name selector "
                             f"{name!r} failed to resolve: {exc}",
                    "hint": ("exec_manage name= selects a target VIEW "
                             "('lab2.kernel'), not a job/label name — "
                             "drop it for run_detached; use handle_id= "
                             "for detached_status/tail/kill")})
            if action == "call":
                # The space/view-kind gate below must fire before
                # connectivity — a refused kernel-space call on a user
                # view reports bad_arg, not not_connected.
                c = ctx.session.clients.get(view)
            else:
                c = ctx.session.require_client(view)
            # background=true detaches the shell/run verbs through
            # run_detached — same cmdline assembly as run_script's. The
            # child survives the MCP call returning; stdout/stderr land in
            # the agent's per-handle log files.
            if background and action in ("run_exe", "run_powershell",
                                         "run_cmd"):
                if not hasattr(c, "run_detached"):
                    return _j({"ok": False,
                               "error": ("background=true needs agent >= v7 "
                                         "(Exec.RunDetached)."),
                               "hint": ("drop background=true, or rebuild "
                                        "the agent — fallback: start_shell "
                                        "+ write_console + read_console")})
                if action == "run_exe":
                    spawn_exe = exe or command
                    spawn_args = list(args_list)
                elif action == "run_powershell":
                    spawn_exe = "powershell.exe"
                    spawn_args = ["-NoProfile", "-Command", command]
                else:
                    spawn_exe = "cmd.exe"
                    spawn_args = ["/c", command]
                if not spawn_exe or (action != "run_exe" and not command):
                    return _j({"ok": False, "kind": "bad_arg",
                               "error": f"{action} background=true: "
                                        "command/exe is empty"})
                cmdline = f'"{spawn_exe}"' + "".join(
                    f' "{a}"' if " " in a else f" {a}" for a in spawn_args)
                try:
                    r = await _exec_deadline(
                        c.run_detached(cmdline, workdir,
                                       stdout_path, stderr_path),
                        timeout_s)
                except asyncio.TimeoutError:
                    return _deadline_err(action, timeout_s,
                                         _DETACHED_DEADLINE_HINT)
                except Exception as exc:
                    return _j({"ok": False, **_enrich_error(
                        "exec_manage", action, str(exc))})
                hid = r.get("handle_id") if isinstance(r, dict) else None
                if hid and ctx.ownership is not None:
                    await ctx.ownership.claim(
                        f"exec_detached:{view}", hid, current_client_id())
                out = dict(r) if isinstance(r, dict) else {"ok": True,
                                                           "result": r}
                out["ok"] = out.get("ok", True)
                out["background"] = True
                out["hint"] = ("detached spawn — poll exec_manage("
                               "action='detached_status'|'detached_tail', "
                               f"handle_id='{hid}'); kill with "
                               "detached_kill")
                return _j(out)
            if action == "run_exe":
                # honor timeout_s when timeout_ms is at
                # its default — a caller that raised timeout_s but left
                # timeout_ms alone used to see the orchestrator wait N
                # seconds while the agent killed the child at 30s.
                _eff_ms = _effective_timeout_ms(timeout_ms, timeout_s)
                _t0 = _time.monotonic()
                try:
                    r = await _exec_deadline(
                        c.run_exe(exe, args_list, workdir, _eff_ms),
                        _run_outer_deadline(timeout_s, _eff_ms))
                except asyncio.TimeoutError:
                    return _deadline_err(action, timeout_s,
                                         _RUN_DEADLINE_HINT)
                except Exception as exc:
                    e = _enrich_error("exec_manage", "run_exe", str(exc))
                    if e.get("kind") == "deadline_exceeded":
                        e["hint"] = ("switch to exec_manage(action='run_detached') "
                                     "for long-running / potentially-hanging commands; "
                                     "poll with detached_status / detached_tail")
                    return _j({"ok": False, **e})
                # T2.6 (PR#1): auto_retry_on_timeout=True re-runs ONCE with
                # 2x the agent-side ceiling when the first attempt came back
                # timed_out. For WMI-heavy calls on sticky boxes.
                if r.get("timed_out") and auto_retry_on_timeout:
                    retry_ms = min(_eff_ms * 2, _EXEC_TIMEOUT_MS_CEILING_MS)
                    try:
                        r = await _exec_deadline(
                            c.run_exe(exe, args_list, workdir, retry_ms),
                            _run_outer_deadline(timeout_s, retry_ms))
                        r["auto_retried"] = {"first_timeout_ms": _eff_ms,
                                             "retry_timeout_ms": retry_ms}
                    except asyncio.TimeoutError:
                        return _deadline_err(action, timeout_s,
                                             _RUN_DEADLINE_HINT)
                    except Exception as exc:
                        return _j({"ok": False, **_enrich_error(
                            "exec_manage", "run_exe", str(exc))})
                    _eff_ms = retry_ms  # the timeout that produced r
                # fix14: a run the agent killed on timeout is an error
                # (kind="timed_out", partial_output), not a plain result
                # with a hint bolted on.
                return _j(_sync_run_result("run_exe", r, _eff_ms,
                                           _time.monotonic() - _t0,
                                           **_filt))
            if action == "run_script":
                # first-class upload-and-run. Blessed path
                # for anything non-trivial (nested-cmd quoting breaks on
                # $/`/quotes; script_b64 is decoded into this path above).
                import os as _os
                import secrets as _secrets
                import tempfile as _tempfile
                from pathlib import Path as _P
                src = local_path
                if not src and not script:
                    return _j({"ok": False,
                                "error": "run_script: local_path or script required"})
                # shell auto-detect. Previously shell defaulted to
                # 'cmd' and a .ps1 got run as a batch file — PowerShell
                # bodies had to pass shell='powershell' explicitly.
                eff_shell = shell or _sniff_script_shell(script, src) or "cmd"
                # T2.2 (PR#1): prepend the SilentlyContinue preamble to
                # inline PowerShell scripts so run_script and the
                # run_powershell upload-fallback path both silence the
                # CLIXML progress stream. preserve_clixml=True opts out.
                # Only applies to inline `script=`; a caller-supplied
                # local_path= is left untouched — the operator may have
                # intentionally set their own preferences.
                if (eff_shell == "powershell" and script
                        and not preserve_clixml):
                    _preamble = ("$ProgressPreference='SilentlyContinue'; "
                                  "$ErrorActionPreference='Continue'\n")
                    if not script.startswith(_preamble):
                        script = _preamble + script
                if not src:
                    scratch = _os.environ.get("CLAUDE_SCRATCHPAD") or _tempfile.gettempdir()
                    ext = ".ps1" if eff_shell == "powershell" \
                        else (".cmd" if eff_shell == "cmd" else ".py")
                    src = str(_P(scratch) / f"pry_{_secrets.token_hex(6)}{ext}")
                    _P(src).write_text(script, encoding="utf-8")
                ext = _P(src).suffix or \
                    (".ps1" if eff_shell == "powershell" else ".cmd")
                remote_name = f"pry_{_secrets.token_hex(6)}{ext}"
                remote_full = f"C:\\Windows\\Temp\\{remote_name}"
                try:
                    await c.file_upload(src, remote_full)
                except Exception as exc:
                    return _j({"ok": False, **_enrich_error(
                        "exec_manage", "run_script", f"upload failed: {exc}")})
                exe_map = {"powershell": "powershell.exe", "cmd": "cmd.exe",
                            "python": "python.exe"}
                shell_exe = exe_map.get(eff_shell, eff_shell + ".exe")
                shell_args_map = {
                    "powershell": ["-NoProfile", "-ExecutionPolicy", "Bypass",
                                    "-File", remote_full],
                    "cmd":        ["/c", remote_full],
                    "python":     [remote_full],
                }
                spawn_args = shell_args_map.get(eff_shell, [remote_full]) \
                    + list(args_list or [])
                result: dict[str, Any]
                _t0 = _time.monotonic()
                try:
                    if background:
                        cmdline = f'"{shell_exe}"' + "".join(
                            f' "{a}"' if " " in a else f" {a}" for a in spawn_args)
                        result = await _exec_deadline(
                            c.run_detached(cmdline, workdir=workdir),
                            timeout_s)
                    else:
                        _eff_ms = _effective_timeout_ms(timeout_ms, timeout_s)
                        result = await _exec_deadline(
                            c.run_exe(shell_exe, spawn_args, workdir, _eff_ms),
                            _run_outer_deadline(timeout_s, _eff_ms))
                except Exception as exc:
                    if background:
                        # No handle to key on, and the spawn may still
                        # have succeeded — don't race the child; park the
                        # path for the session-end sweep instead.
                        ctx._script_cleanup[(view, "")] = remote_full
                    else:
                        await _cleanup_script(c, remote_full)
                    return _j({"ok": False, **_enrich_error(
                        "exec_manage", "run_script", str(exc))})
                if background:
                    # run_detached returns at SPAWN — cmd/powershell may
                    # not have opened the script yet, so deleting it here
                    # raced the child and it found no file. Keep the
                    # script until the detached job is observed finished
                    # (detached_status/tail/kill); what never gets that
                    # far is swept per view / at session end.
                    hid = result.get("handle_id") \
                        if isinstance(result, dict) else None
                    ctx._script_cleanup[(view, str(hid or ""))] = remote_full
                else:
                    # Best-effort cleanup of the remote script file.
                    await _cleanup_script(c, remote_full)
                    # fix14: foreground runs report agent-side kills as
                    # kind="timed_out" (run_script runs through run_exe).
                    result = _sync_run_result(
                        "run_script", result, _eff_ms,
                        _time.monotonic() - _t0, **_filt)
                out = dict(result) if isinstance(result, dict) else {"result": result}
                out["ok"] = out.get("ok", True)
                out.setdefault("uploaded", remote_full)
                out["shell"] = eff_shell
                if background:
                    out["script_kept_until_exit"] = True
                out.setdefault("hint", ("run_script is the blessed path for "
                                        "non-trivial scripts. For anything "
                                        "that can hang, pass background=true "
                                        "and poll detached_status."))
                return _j(out)
            if action == "run_powershell":
                # script_b64 was decoded into the run_script path above —
                # what remains here is a plain command line.
                # auto-route long / multi-line /
                # non-ASCII `command=` through the run_script upload
                # path. `powershell -Command <quoted>` collapses on
                # embedded quotes, backticks, newlines, or non-ASCII
                # (codepage mangling); a file on disk sidesteps every
                # one of those. The threshold is intentionally
                # conservative — a one-liner stays on the fast path.
                def _needs_upload(cmd: str) -> bool:
                    if not cmd:
                        return False
                    if len(cmd) > 1024:
                        return True
                    if "\n" in cmd or "\r" in cmd:
                        return True
                    try:
                        cmd.encode("ascii")
                    except UnicodeEncodeError:
                        return True
                    return False
                if _needs_upload(command):
                    # Fall through to the run_script upload path with
                    # the PowerShell body as the script. action rewrite
                    # is the shortest route — keeps the rest of the
                    # run_script branch unchanged.
                    action = "run_script"
                    script = command
                    shell = shell or "powershell"
                    # Reuse the fast path's recursion by re-entering run().
                    return await run()
                _eff_ms = _effective_timeout_ms(timeout_ms, timeout_s)
                # T2.2 (PR#1): forward preserve_clixml so the agent-side
                # client's run_shell can skip the ProgressPreference
                # prefix when the caller wants raw CLIXML.
                _run_shell_kwargs = {}
                try:
                    import inspect as _inspect
                    if "preserve_clixml" in _inspect.signature(
                            c.run_shell).parameters:
                        _run_shell_kwargs["preserve_clixml"] = \
                            bool(preserve_clixml)
                except (TypeError, ValueError):
                    pass
                _t0 = _time.monotonic()
                try:
                    r = await _exec_deadline(
                        c.run_shell(command, "powershell", workdir,
                                    _eff_ms, **_run_shell_kwargs),
                        _run_outer_deadline(timeout_s, _eff_ms))
                    return _j(_sync_run_result("run_powershell", r, _eff_ms,
                                               _time.monotonic() - _t0,
                                               **_filt))
                except asyncio.TimeoutError:
                    # T2.6 (PR#1): auto-retry only fires on the outer
                    # orchestrator deadline — run_exe surfaces timed_out
                    # cleanly and retries from the proto field; run_shell's
                    # agent-side kills are surfaced by _sync_run_result
                    # (fix14) but do not re-run.
                    if auto_retry_on_timeout and timeout_s and timeout_s > 0:
                        _retry_ms = min(_eff_ms * 2,
                                        _EXEC_TIMEOUT_MS_CEILING_MS)
                        try:
                            r = await _exec_deadline(
                                c.run_shell(command, "powershell", workdir,
                                            _retry_ms,
                                            **_run_shell_kwargs),
                                _run_outer_deadline(timeout_s * 2,
                                                    _retry_ms))
                            if isinstance(r, dict):
                                r["auto_retried"] = {
                                    "first_timeout_s": timeout_s}
                            return _j(_sync_run_result(
                                "run_powershell", r, _retry_ms,
                                _time.monotonic() - _t0, **_filt))
                        except asyncio.TimeoutError:
                            pass
                    return _deadline_err(action, timeout_s,
                                         _RUN_DEADLINE_HINT)
            if action == "run_cmd":
                _eff_ms = _effective_timeout_ms(timeout_ms, timeout_s)
                _t0 = _time.monotonic()
                try:
                    r = await _exec_deadline(
                        c.run_shell(command, "cmd", workdir, _eff_ms),
                        _run_outer_deadline(timeout_s, _eff_ms))
                    return _j(_sync_run_result("run_cmd", r, _eff_ms,
                                               _time.monotonic() - _t0,
                                               **_filt))
                except asyncio.TimeoutError:
                    if auto_retry_on_timeout and timeout_s and timeout_s > 0:
                        _retry_ms = min(_eff_ms * 2,
                                        _EXEC_TIMEOUT_MS_CEILING_MS)
                        try:
                            r = await _exec_deadline(
                                c.run_shell(command, "cmd", workdir,
                                            _retry_ms),
                                _run_outer_deadline(timeout_s * 2,
                                                    _retry_ms))
                            if isinstance(r, dict):
                                r["auto_retried"] = {
                                    "first_timeout_s": timeout_s}
                            return _j(_sync_run_result(
                                "run_cmd", r, _retry_ms,
                                _time.monotonic() - _t0, **_filt))
                        except asyncio.TimeoutError:
                            pass
                    return _deadline_err(action, timeout_s,
                                         _RUN_DEADLINE_HINT)
            if action == "start_shell":
                r = await c.start_shell(shell or "cmd", workdir)
                sid = r.get("session_id") if isinstance(r, dict) else None
                if sid is not None and ctx.ownership is not None:
                    await ctx.ownership.claim(
                        f"exec_shell:{view}", str(sid), current_client_id())
                return _j(r)
            if action == "shells":
                # v14: live session ids — recovery when a session_id got
                # stripped in transit or the table drifted.
                return _j(await c.list_shells())
            if action in ("write_console", "read_console", "stop_shell"):
                # v14: reject a missing/stripped session_id up front with
                # the live ids attached — a 0 that arrives via arg loss is
                # indistinguishable from a dead session without this.
                if not isinstance(session_id, int) or session_id <= 0:
                    live = await c.list_shells()
                    return _j({
                        "ok": False, "kind": "bad_arg",
                        "error": (f"{action}: session_id must be a positive "
                                  f"int (got {session_id!r}); live sessions "
                                  f"on the agent: {live.get('session_ids')}"),
                        "hint": ("if you DID pass session_id, the value was "
                                 "stripped between client and server — see "
                                 "received_args on this error's envelope"),
                    })
                if ctx.ownership is not None:
                    foreign = await ctx.ownership.is_foreign_or_none(
                        f"exec_shell:{view}", str(session_id),
                        current_client_id())
                    if foreign is True and not force:
                        owner = await ctx.ownership.owner_of(
                            f"exec_shell:{view}", str(session_id))
                        return _j({
                            "ok": False, "kind": "foreign_owned",
                            "resource": "exec_shell",
                            "view": view,
                            "session_id": session_id,
                            "owned_by": owner,
                            "hint": "another client owns this shell session; "
                                    "pass force=true to override or coordinate "
                                    "with the owner",
                        })
                if action == "write_console":
                    return _j(await c.shell_write(session_id, data + "\n"))
                if action == "read_console":
                    return _j(apply_output_filter(
                        await c.shell_read(session_id, timeout_ms), **_filt))
                # stop_shell
                r = await c.shell_stop(session_id)
                if isinstance(r, dict) and r.get("ok") and ctx.ownership is not None:
                    await ctx.ownership.release(
                        f"exec_shell:{view}", str(session_id))
                return _j(r)
            if action == "call":
                # v15: in-context function call — the strongest actuator in
                # the stack. Gate mirrors device_manage ioctl.
                if not getattr(ctx.cfg.security, "allow_function_call", False):
                    return _j({"ok": False, "kind": "not_allowed",
                               "error": ("exec_manage call: disabled "
                                         "(security.allow_function_call="
                                         "false) — remote function "
                                         "execution runs attacker-chosen "
                                         "code in target context"),
                               "hint": ("enable security.allow_function_call "
                                        "in the orchestrator config once the "
                                        "target is known-good")})
                if space not in ("user", "kernel"):
                    return _j({"ok": False, "kind": "bad_arg",
                               "error": f"call: space must be 'user' or "
                                        f"'kernel' (got {space!r})"})
                if space == "kernel" and ctx.session.view_kind_of(view) != "kernel":
                    return _j({"ok": False, "kind": "bad_arg",
                               "error": "call: kernel calls need the "
                                        "driver-backed view (pass name='kernel' "
                                        "or omit name)"})
                if space == "user" and not pid:
                    return _j({"ok": False, "kind": "bad_arg",
                               "error": "call: pid required for user space"})
                try:
                    c = ctx.session.require_client(name)
                except RuntimeError as exc:
                    return _j({"ok": False, "kind": "not_connected",
                               "error": str(exc)})
                argv = [_addr(a, "arg") for a in (call_args or [])]
                if len(argv) > 16:
                    return _j({"ok": False, "kind": "bad_arg",
                               "error": f"call: argc={len(argv)} > 16"})
                try:
                    addr = await _resolve_call_target(address, space, c, pid)
                except Exception as exc:  # noqa: BLE001 - resolution failures are user-facing
                    return _j({"ok": False, "kind": "bad_target",
                               "error": f"call: {exc}"})
                flags = (1 if kill_on_timeout else 0) | (2 if force else 0)
                try:
                    r = await c.call_function(
                        pid=pid, target_va=addr, args=argv, space=space,
                        timeout_ms=timeout_ms, flags=flags)
                except Exception as exc:  # noqa: BLE001 - UNIMPLEMENTED == agent_old
                    msg = str(exc)
                    if "UNIMPLEMENTED" in msg:
                        return _j({"ok": False, "kind": "agent_old",
                                   "error": f"call: {msg}",
                                   "hint": "rebuild agent with proto v15 "
                                           "(Exec.CallFunction)"})
                    return _j({"ok": False, "kind": "call_failed",
                               "error": msg})
                out: dict[str, Any] = {
                    "ok": r.get("ok", False),
                    "status": _call_status(r),
                    "error": r.get("error", ""),
                    "return_value": r.get("return_value", 0),
                    "return_value_hex": hex(int(r.get("return_value", 0))),
                    "last_error": r.get("last_error", 0),
                    "exit_code": r.get("exit_code", 0),
                    "timed_out": bool(r.get("timed_out")),
                    "exception": bool(r.get("exception")),
                    "exception_code": r.get("exception_code", 0),
                    "thread_tid": r.get("thread_tid", 0),
                    "stub_va": r.get("stub_va", 0),
                }
                if r.get("timed_out"):
                    out["hint"] = (
                        "thread terminated and stub page freed "
                        "(kill_on_timeout)"
                        if kill_on_timeout else
                        "thread left running — inspect "
                        "thread_tid / stub_va; free the page with "
                        "memory_manage(action='free'); retry with "
                        "kill_on_timeout=true to terminate + free")
                elif r.get("exception"):
                    out["hint"] = ("unhandled exception in the callee / SEH "
                                   "capture — see exception_code")
                return _j_hex(out)
            # ---- Phase 1.4: detached execution family (agent >= v7) ----
            if action == "run_detached":
                if not hasattr(c, "run_detached"):
                    return _j({"ok": False,
                               "error": "run_detached needs agent >= v7 (Exec.RunDetached).",
                               "hint": "fallback: start_shell + write_console(cmd) + read_console"})
                cmdline = exe or command
                if args_list:
                    cmdline = cmdline + " " + " ".join(
                        (f'"{a}"' if " " in a else a) for a in args_list)
                # log_path sugar. Explicit stdout_path /
                # stderr_path override; otherwise both go to log_path
                # and the agent_client wrapper layers an unbuffer env
                # keyed off the runtime at the start of the cmdline.
                eff_stdout = stdout_path or log_path
                eff_stderr = stderr_path or log_path
                try:
                    r = await _exec_deadline(
                        c.run_detached(cmdline, workdir, eff_stdout,
                                       eff_stderr, log_path=log_path), timeout_s)
                except asyncio.TimeoutError:
                    return _deadline_err(action, timeout_s,
                                         _DETACHED_DEADLINE_HINT)
                hid = r.get("handle_id") if isinstance(r, dict) else None
                if hid and ctx.ownership is not None:
                    await ctx.ownership.claim(
                        f"exec_detached:{view}", hid, current_client_id())
                # removed the universal CRT-buffering warning
                # that rode on every successful run_detached. It cost
                # ~260 B on every call and said the same thing each
                # time; the advisory now lives in exec_manage(action=
                # 'actions') + docs. A caller hitting an empty log
                # mid-run already has the hint on detached_follow.
                return _j(r)
            if action == "detached_follow":
                # v14: the detached logs are share-opened on the agent, so
                # LogFollow subscribes fine — wraps detached_status +
                # follow_start into one call (change-notify, not polling).
                if not handle_id:
                    return _j({"ok": False, "kind": "bad_arg",
                               "error": "detached_follow: handle_id is required "
                                        "(got empty string)"})
                if not hasattr(c, "detached_status"):
                    return _j({"ok": False, "error": "agent < v7"})
                if ctx.ownership is not None:
                    foreign = await ctx.ownership.is_foreign_or_none(
                        f"exec_detached:{view}", handle_id,
                        current_client_id())
                    if foreign is True and not force:
                        owner = await ctx.ownership.owner_of(
                            f"exec_detached:{view}", handle_id)
                        return _j({
                            "ok": False, "kind": "foreign_owned",
                            "resource": "exec_detached",
                            "view": view,
                            "handle_id": handle_id,
                            "owned_by": owner,
                            "hint": "another client owns this detached handle; "
                                    "pass force=true to override or coordinate "
                                    "with the owner",
                        })
                st = await c.detached_status(handle_id)
                out: dict[str, Any] = {
                    "ok": True, "handle_id": handle_id,
                    "running": st.get("running"),
                    "exit_code": st.get("exit_code"),
                    "pid": st.get("pid"),
                    "follows": {},
                }
                for which in ("stdout", "stderr"):
                    p = st.get(which + "_path")
                    if not p:
                        continue
                    fr = await _follow_start(
                        ctx, c, p,
                        from_offset=-1, initial_tail_bytes=65536,
                        poll_interval_ms=200, max_chunk_bytes=65536,
                        line_align=True, follow_rotation=True,
                        duration_s=600, max_bytes=0, ring_cap=256)
                    out["follows"][which] = fr
                out["hint"] = ("poll with file_manage(action='follow_poll', "
                               "follow_id=…); child-side CRT buffering can "
                               "delay writes — the agent can't flush another "
                               "process's stdio")
                return _j(out)
            if action in ("detached_status", "detached_tail", "detached_kill",
                          "detached_wait"):
                if not hasattr(c, "detached_status" if action == "detached_wait"
                               else action):
                    return _j({"ok": False, "error": "agent < v7"})
                if not handle_id:
                    return _j({"ok": False, "kind": "bad_arg",
                               "error": f"{action}: handle_id is required "
                                        "(got empty string)"})
                if ctx.ownership is not None:
                    foreign = await ctx.ownership.is_foreign_or_none(
                        f"exec_detached:{view}", handle_id,
                        current_client_id())
                    if foreign is True and not force:
                        owner = await ctx.ownership.owner_of(
                            f"exec_detached:{view}", handle_id)
                        return _j({
                            "ok": False, "kind": "foreign_owned",
                            "resource": "exec_detached",
                            "view": view,
                            "handle_id": handle_id,
                            "owned_by": owner,
                            "hint": "another client owns this detached handle; "
                                    "pass force=true to override or coordinate "
                                    "with the owner",
                        })
                if action == "detached_wait":
                    return _j(await _detached_wait(
                        ctx, c, view, handle_id, timeout_s=timeout_s,
                        pattern=grep, tail_bytes=tail_bytes))
                if action == "detached_status":
                    r = await c.detached_status(handle_id)
                    await _maybe_cleanup_script(
                        ctx, c, view, handle_id,
                        finished=not r.get("running"))
                    return _j(r)
                if action == "detached_tail":
                    # one poll must suffice: detached_status first — the
                    # stream paths decide merged-tail handling below and
                    # `running` drives the deferred run_script cleanup.
                    st = await c.detached_status(handle_id)
                    so = str(st.get("stdout_path") or "")
                    se = str(st.get("stderr_path") or "")
                    merged = bool(so) and so.lower() == se.lower()
                    t = await c.detached_tail(handle_id, tail_bytes,
                                              stderr_too=not merged)
                    await _maybe_cleanup_script(
                        ctx, c, view, handle_id,
                        finished=not st.get("running"))
                    out: dict[str, Any] = {
                        "running": st.get("running"),
                        "exit_code": st.get("exit_code"),
                        "pid": st.get("pid"),
                    }
                    if merged:
                        # log_path merged stdout+stderr into one file —
                        # the old code returned the same bytes twice
                        # (stdout_tail + an identical stderr_tail). One
                        # copy, and say the streams are merged.
                        out.update({
                            "ok": True,
                            "tail": t.get("stdout_tail"),
                            "total": t.get("stdout_total"),
                            "merged_streams": True,
                            "log_path": so,
                        })
                    else:
                        out.update(t)
                    return _j(apply_output_filter(out, **_filt))
                # detached_kill
                r = await c.detached_kill(handle_id)
                if isinstance(r, dict) and r.get("ok") and ctx.ownership is not None:
                    await ctx.ownership.release(
                        f"exec_detached:{view}", handle_id)
                await _maybe_cleanup_script(ctx, c, view, handle_id,
                                            finished=True)
                return _j(r)
            return _unknown_action("exec_manage", action, EXEC_ACTIONS, _EXEC_ACTION_HELP)

        return await _guard(ctx, "exec_manage", action, args, run)
