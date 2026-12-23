"""exec_manage: run_as, sleep, cmd / PowerShell quoting and the shell-idiom tips."""
from __future__ import annotations

import asyncio
import subprocess
import time
from pathlib import Path
from typing import Any

import pytest
from test_review_files_exec import (
    _NO_WINDOW,
    _call,
    _client,
    _err,
    _Fake,
    _server,
    windows_only,
)

from pry.agent_client.exec import ExecMixin
from pry.generated import pry_pb2 as pb


class _AsFake(_Fake):
    """Records what each spawn verb was asked for."""

    version = 1
    fail = ""               # message every spawn raises with
    result: dict[str, Any] = {}

    def __init__(self, *a: Any, **kw: Any) -> None:
        super().__init__(*a, **kw)
        self.sent: list[dict[str, Any]] = []
        self.deleted: list[str] = []

    async def feature_version(self, field: str) -> int:
        assert field == "run_as_version"
        return self.version

    def _note(self, verb: str, **kw: Any) -> dict[str, Any]:
        self.sent.append({"verb": verb, **kw})
        if self.fail:
            raise RuntimeError(self.fail)
        return {"ran_as": "PC\\bob"} if kw.get("run_as") else {}

    async def run_exe(self, exe: str, args: list[str] | None = None,
                      workdir: str = "", timeout_ms: int = 30000,
                      run_as: str = "") -> dict[str, Any]:
        out = self._note("run_exe", exe=exe, args=list(args or []),
                         run_as=run_as)
        return {"exit_code": 0, "stdout": "ok", "stderr": "",
                "timed_out": False, **out, **self.result}

    async def run_shell(self, command: str, shell: str = "cmd",
                        workdir: str = "", timeout_ms: int = 30000,
                        run_as: str = "") -> dict[str, Any]:
        out = self._note("run_shell", command=command, shell=shell,
                         run_as=run_as)
        return {"exit_code": 0, "output": "done", "timed_out": False,
                **out, **self.result}

    async def start_shell(self, shell: str = "cmd", workdir: str = "",
                          run_as: str = "") -> dict[str, Any]:
        out = self._note("start_shell", shell=shell, run_as=run_as)
        return {"session_id": 7, **out}

    async def run_detached(self, cmdline: str, workdir: str = "",
                           stdout_path: str = "", stderr_path: str = "",
                           hidden_window: bool = True, log_path: str = "",
                           env: dict[str, str] | None = None,
                           run_as: str = "") -> dict[str, Any]:
        out = self._note("run_detached", cmdline=cmdline, run_as=run_as,
                         hidden_window=hidden_window)
        return {"ok": True, "handle_id": f"h{len(self.sent)}", "pid": 7, **out}

    async def file_delete(self, path: str,
                          no_trash: bool = False) -> dict[str, Any]:
        self.deleted.append(path)
        return {"ok": True}


_SPAWNS = [
    ({"action": "run_exe", "exe": "w.exe"}, "run_exe"),
    ({"action": "run_cmd", "command": "ver"}, "run_shell"),
    ({"action": "run_powershell", "command": "Get-Date"}, "run_shell"),
    ({"action": "run_script", "script": "echo hi", "shell": "cmd"}, "run_exe"),
    ({"action": "run_detached", "command": "w.exe"}, "run_detached"),
    ({"action": "start_shell"}, "start_shell"),
    ({"action": "run_exe", "exe": "w.exe", "background": True},
     "run_detached"),
    ({"action": "run_cmd", "command": "ver", "background": True},
     "run_detached"),
    ({"action": "run_powershell", "command": "Get-Date", "background": True},
     "run_detached"),
    ({"action": "run_script", "script": "echo hi", "shell": "cmd",
      "background": True}, "run_detached"),
]


# --------------------------------------------------------------------------- #
# run_as
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("call,verb", _SPAWNS)
@pytest.mark.parametrize("run_as", ["user", "user_elevated"])
async def test_run_as_reaches_the_agent(
        tmp_path, monkeypatch, call, verb, run_as) -> None:
    ctx, server = await _server(tmp_path, monkeypatch, cls=_AsFake)
    body = await _call(server, "exec_manage", run_as=run_as, **call)
    assert body["ok"] is True, body
    sent = _client(ctx).sent[-1]
    assert (sent["verb"], sent["run_as"]) == (verb, run_as)
    if verb == "run_detached":
        assert sent["hidden_window"] is False      # GUI programs must show
    assert body["data"]["ran_as"] == "PC\\bob"


async def test_without_run_as_a_detached_window_stays_hidden(
        tmp_path, monkeypatch) -> None:
    ctx, server = await _server(tmp_path, monkeypatch, cls=_AsFake)
    body = await _call(server, "exec_manage", action="run_detached",
                       command="w.exe")
    assert _client(ctx).sent[-1]["hidden_window"] is True
    assert "ran_as" not in body["data"]


@pytest.mark.parametrize("call,verb", _SPAWNS)
async def test_old_agent_is_refused_before_anything_is_sent(
        tmp_path, monkeypatch, call, verb) -> None:
    class Old(_AsFake):
        version = 0

    ctx, server = await _server(tmp_path, monkeypatch, cls=Old)
    body = await _call(server, "exec_manage", run_as="user", **call)
    assert body["ok"] is False
    assert _err(body)["kind"] == "agent_version", body
    assert "update_target.py" in _err(body)["hint"]
    assert _client(ctx).sent == [] and _client(ctx).uploads == []


async def test_run_as_other_value_is_bad_arg(tmp_path, monkeypatch) -> None:
    ctx, server = await _server(tmp_path, monkeypatch, cls=_AsFake)
    body = await _call(server, "exec_manage", action="run_cmd",
                       command="ver", run_as="system")
    assert _err(body)["kind"] == "bad_arg", body
    assert "user_elevated" in _err(body)["error"]
    assert _client(ctx).sent == []


async def test_run_as_script_goes_where_the_user_can_read_it(
        tmp_path, monkeypatch) -> None:
    ctx, server = await _server(tmp_path, monkeypatch, cls=_AsFake)
    await _call(server, "exec_manage", action="run_script", script="echo hi",
                shell="cmd", run_as="user")
    fake = _client(ctx)
    remote = fake.uploads[-1][0]
    assert remote.startswith("C:\\ProgramData\\pry\\scripts\\pry_"), remote
    assert fake.sent[-1]["args"] == ["/c", remote]
    assert fake.deleted == [remote]

    await _call(server, "exec_manage", action="run_script", script="echo hi",
                shell="cmd")
    assert fake.uploads[-1][0].startswith("C:\\Windows\\Temp\\")


async def test_failed_script_upload_runs_nothing(tmp_path, monkeypatch) -> None:
    class Full(_AsFake):
        async def file_upload(self, local: str, remote: str,
                              **kw: Any) -> dict[str, Any]:
            return {"ok": False, "error": "cannot open temp file (gle=5)"}

    ctx, server = await _server(tmp_path, monkeypatch, cls=Full)
    body = await _call(server, "exec_manage", action="run_script",
                       script="echo hi", shell="cmd")
    assert body["ok"] is False, body
    assert "upload failed" in _err(body)["error"]
    assert _client(ctx).sent == []


_AGENT_REFUSALS = [
    ("nobody is logged on at the target, so there is no user session to run in",
     "no_session", "log"),
    ("the logged-in user is not an administrator, so there is no elevated "
     "token to run with", "privilege_absent", "run_as='user'"),
    ("the agent does not run as SYSTEM, so it cannot start a process as the "
     "logged-in user", "privilege_absent", "SYSTEM"),
    ("CreateProcessAsUser failed (740)", "privilege_absent", "user_elevated"),
    ("CreateProcessAsUser failed (2)", "file_not_found", "path"),
    ("WTSQueryUserToken failed (1008)", "run_failed", "run_as"),
]


@pytest.mark.parametrize("message,kind,word", _AGENT_REFUSALS)
@pytest.mark.parametrize("call", [c for c, _ in _SPAWNS])
async def test_agent_refusal_keeps_a_fitting_kind(
        tmp_path, monkeypatch, call, message, kind, word) -> None:
    class Refusing(_AsFake):
        fail = message

    _ctx, server = await _server(tmp_path, monkeypatch, cls=Refusing)
    body = await _call(server, "exec_manage", run_as="user_elevated", **call)
    assert body["ok"] is False, body
    assert _err(body)["kind"] == kind, body
    assert word in _err(body)["hint"], body


@pytest.mark.parametrize("call", [
    {"action": "run_exe", "exe": "notepad.exe"},
    {"action": "run_cmd", "command": "notepad"},
    {"action": "run_script", "script": "notepad", "shell": "cmd"},
])
async def test_run_as_timeout_points_at_run_detached(
        tmp_path, monkeypatch, call) -> None:
    class Slow(_AsFake):
        result = {"timed_out": True}

    _ctx, server = await _server(tmp_path, monkeypatch, cls=Slow)
    body = await _call(server, "exec_manage", run_as="user", **call)
    assert body["ok"] is False
    assert _err(body)["kind"] == "timed_out", body
    assert "run_detached" in _err(body)["hint"], body


@pytest.mark.parametrize("call", [
    {"action": "run_exe", "exe": "notepad.exe"},
    {"action": "run_cmd", "command": "notepad"},
    {"action": "run_script", "script": "notepad", "shell": "cmd"},
])
async def test_run_as_outer_deadline_points_at_run_detached(
        tmp_path, monkeypatch, call) -> None:
    class Hung(_AsFake):
        async def run_exe(self, *a: Any, **kw: Any) -> dict[str, Any]:
            await asyncio.sleep(5)
            return {}

        async def run_shell(self, *a: Any, **kw: Any) -> dict[str, Any]:
            await asyncio.sleep(5)
            return {}

    ctx, server = await _server(tmp_path, monkeypatch, cls=Hung)
    body = await _call(server, "exec_manage", run_as="user", timeout_s=0.2,
                       **call)
    assert _err(body)["kind"] == "deadline_exceeded", body
    assert "run_detached" in _err(body)["hint"], body
    if call["action"] == "run_script":
        assert _client(ctx).deleted, "the uploaded script stays behind"


# --------------------------------------------------------------------------- #
# the client puts run_as on the wire and reads ran_as back
# --------------------------------------------------------------------------- #

class _Wire(ExecMixin):
    def __init__(self, reply: Any) -> None:
        self.reply = reply
        self.requests: list[Any] = []

        class _Stub:
            def __getattr__(self, name: str) -> str:
                return name

        self.exec_ = _Stub()

    async def _call(self, fn: Any, request: Any, timeout: float = 0) -> Any:
        self.requests.append(request)
        return self.reply


@pytest.mark.parametrize("method,args,reply", [
    ("run_exe", ("w.exe",), pb.RunExeResponse),
    ("run_shell", ("ver",), pb.RunShellResponse),
    ("start_shell", (), pb.StartShellResponse),
    ("run_detached", ("w.exe",), pb.RunDetachedResponse),
])
async def test_client_carries_run_as(method, args, reply) -> None:
    msg = reply(status=pb.OpStatus(ok=True), ran_as="PC\\bob")
    wire = _Wire(msg)
    out = await getattr(wire, method)(*args, run_as="user_elevated")
    assert wire.requests[-1].run_as == "user_elevated"
    assert out["ran_as"] == "PC\\bob"

    wire = _Wire(reply(status=pb.OpStatus(ok=True)))
    out = await getattr(wire, method)(*args)
    assert wire.requests[-1].run_as == ""
    assert "ran_as" not in out


# --------------------------------------------------------------------------- #
# sleep
# --------------------------------------------------------------------------- #

@pytest.fixture
def slept(monkeypatch) -> list[float]:
    """The pauses asked for, without waiting them out."""
    seen: list[float] = []
    real = asyncio.sleep

    async def _fake(s: float, *a: Any) -> Any:
        seen.append(s)
        return await real(0, *a)

    monkeypatch.setattr(asyncio, "sleep", _fake)
    return seen


@pytest.mark.parametrize("args,seconds", [
    ({"timeout_s": 1.5}, 1.5),
    ({"timeout_ms": 1500}, 1.5),
    ({"timeout_ms": 60000}, 50),          # passed on purpose, so capped
])
async def test_sleep(tmp_path, monkeypatch, slept, args, seconds) -> None:
    _ctx, server = await _server(tmp_path, monkeypatch, views=(), cls=_AsFake)
    body = await _call(server, "exec_manage", action="sleep", **args)
    assert body["ok"] is True, body
    assert body["data"]["slept_s"] == seconds
    assert seconds in slept
    capped = [w for w in body.get("warnings") or [] if "capped" in w]
    assert bool(capped) == (seconds == 50), body
    if capped:
        assert "50" in capped[0]


@pytest.mark.parametrize("args", [{}, {"timeout_s": -1}, {"timeout_ms": 0}])
async def test_sleep_needs_a_duration(tmp_path, monkeypatch, args) -> None:
    _ctx, server = await _server(tmp_path, monkeypatch, views=(), cls=_AsFake)
    body = await _call(server, "exec_manage", action="sleep", **args)
    assert body["ok"] is False
    assert _err(body)["kind"] == "bad_arg", body


async def test_sleep_is_cancellable_and_blocks_nobody(
        tmp_path, monkeypatch) -> None:
    ctx, server = await _server(tmp_path, monkeypatch, cls=_AsFake)
    napping = asyncio.ensure_future(
        _call(server, "exec_manage", action="sleep", timeout_s=30))
    await asyncio.sleep(0.05)
    t0 = time.monotonic()
    body = await _call(server, "exec_manage", action="run_cmd", command="ver")
    assert body["ok"] is True and time.monotonic() - t0 < 5
    napping.cancel()
    with pytest.raises(asyncio.CancelledError):
        await napping


async def test_sleep_help_names_the_better_verbs(tmp_path, monkeypatch) -> None:
    _ctx, server = await _server(tmp_path, monkeypatch, views=(), cls=_AsFake)
    body = await _call(server, "exec_manage", action="actions", verb="sleep")
    text = str(body["data"]["actions"]["sleep"])
    for better in ("file_manage(action='wait')",
                   "desktop_manage(action='wait_window')",
                   "process_manage(action='wait')", "detached_wait"):
        assert better in text, better


# --------------------------------------------------------------------------- #
# cmd.exe quoting: the lines are really run on this PC
# --------------------------------------------------------------------------- #

def _run_line(cmdline: str, cwd: Path) -> tuple[int, list[str]]:
    p = subprocess.run(cmdline, capture_output=True, cwd=cwd,
                       creationflags=_NO_WINDOW, timeout=60)
    return p.returncode, [ln.rstrip() for ln in
                          p.stdout.decode("utf-8", "replace").splitlines()]


#: command -> a line its output must hold, exactly
_CMD_CASES = [
    ("echo hi", "hi"),
    ('echo "hi there"', '"hi there"'),
    ("echo a & echo b", "b"),
    ('if exist "C:\\Program Files" echo there', "there"),
    ('dir "C:\\Windows\\System32\\drivers\\etc" /b', "hosts"),
    ('"C:\\Windows\\System32\\cmd.exe" /d /c echo "x y"', '"x y"'),
    ('echo "a  b" | findstr "a"', '"a  b"'),
]


@windows_only
@pytest.mark.parametrize("command,line", _CMD_CASES)
@pytest.mark.parametrize("form", ["run_cmd", "run_exe", "run_detached"])
async def test_cmd_lines_run_as_written(
        tmp_path, monkeypatch, form, command, line) -> None:
    ctx, server = await _server(tmp_path, monkeypatch, cls=_AsFake)
    if form == "run_cmd":
        args: dict[str, Any] = {"action": "run_cmd", "command": command,
                                "background": True}
    else:
        args = {"action": form, "exe": "cmd", "args_list": ["/c", command]}
        if form == "run_exe":
            args["background"] = True
    await _call(server, "exec_manage", **args)
    cmdline = _client(ctx).sent[-1]["cmdline"]
    code, out = _run_line(cmdline, tmp_path)
    assert code == 0 and line in out, (cmdline, code, out)


@windows_only
@pytest.mark.parametrize("args,line", [
    (["/c", "echo", "hi"], "hi"),
    (["/c", "echo", "two words"], '"two words"'),
    (["/q", "/c", "echo", "a&b"], '"a&b"'),
    (["/C", "echo hi"], "hi"),
])
async def test_detached_cmd_split_arguments(
        tmp_path, monkeypatch, args, line) -> None:
    ctx, server = await _server(tmp_path, monkeypatch, cls=_AsFake)
    await _call(server, "exec_manage", action="run_exe", exe="cmd.exe",
                args_list=args, background=True)
    cmdline = _client(ctx).sent[-1]["cmdline"]
    code, out = _run_line(cmdline, tmp_path)
    assert code == 0 and line in out, (cmdline, code, out)


@windows_only
@pytest.mark.parametrize("background", [False, True])
async def test_multi_line_run_cmd_runs_every_line(
        tmp_path, monkeypatch, background) -> None:
    ctx, server = await _server(tmp_path, monkeypatch, cls=_AsFake)
    body = await _call(server, "exec_manage", action="run_cmd",
                       command="echo one\r\necho two\necho three\n",
                       background=background)
    assert body["ok"] is True, body
    fake = _client(ctx)
    assert not [s for s in fake.sent if s["verb"] == "run_shell"]
    script = tmp_path / "sent.cmd"
    script.write_bytes(fake.uploads[-1][1])
    p = subprocess.run(["cmd.exe", "/d", "/c", str(script)], cwd=tmp_path,
                       capture_output=True, creationflags=_NO_WINDOW,
                       timeout=60)
    # no echoed command lines, and nothing after the first line is lost
    assert p.stdout.split() == [b"one", b"two", b"three"], p.stdout
    assert any("batch" in w for w in body["warnings"]), body


@pytest.mark.parametrize("args", [
    {"action": "run_cmd", "command": "echo one\necho two"},
    {"action": "run_powershell", "command": "'one'\n'two'"},
    {"action": "run_powershell", "command": "'x' #" + "x" * 2000},
])
async def test_a_command_run_from_a_file_answers_like_any_other(
        tmp_path, monkeypatch, args) -> None:
    """The caller cannot see which way a command was sent, so the keys of the
    answer must not depend on it."""
    _ctx, server = await _server(tmp_path, monkeypatch, cls=_AsFake)
    short = await _call(server, "exec_manage", action=args["action"],
                        command="ver")
    body = await _call(server, "exec_manage", **args)
    assert body["data"]["output"] == "ok"
    assert set(body["data"]) == set(short["data"])


async def test_trailing_newline_stays_on_the_command_line(
        tmp_path, monkeypatch) -> None:
    ctx, server = await _server(tmp_path, monkeypatch, cls=_AsFake)
    await _call(server, "exec_manage", action="run_cmd", command="ver\n")
    assert _client(ctx).sent[-1]["verb"] == "run_shell"
    assert _client(ctx).uploads == []


# --------------------------------------------------------------------------- #
# PowerShell: a command wrapped in its own quotes only prints itself
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("call", [
    {"action": "run_exe", "exe": "powershell"},
    {"action": "run_exe", "exe": r"C:\x\pwsh.exe"},
    {"action": "run_exe", "exe": "powershell.exe", "background": True},
    {"action": "run_detached", "exe": "powershell.exe"},
])
@pytest.mark.parametrize("flag", ["-Command", "-c", "-COMMAND"])
async def test_outer_quotes_are_removed(
        tmp_path, monkeypatch, call, flag) -> None:
    ctx, server = await _server(tmp_path, monkeypatch, cls=_AsFake)
    body = await _call(server, "exec_manage",
                       args_list=["-NoProfile", flag, '"Copy-Item a b; ver"'],
                       **call)
    assert body["ok"] is True, body
    sent = _client(ctx).sent[-1]
    if "args" in sent:
        assert sent["args"][-1] == "Copy-Item a b; ver"
    else:
        assert '""' not in sent["cmdline"] and '\\"' not in sent["cmdline"]
        assert "Copy-Item a b; ver" in sent["cmdline"]
    assert any("quotes" in w for w in body["warnings"]), body


@pytest.mark.parametrize("exe,args", [
    ("powershell", ["-Command", "Copy-Item a b"]),
    ("powershell", ["-Command", '"C:\\a b\\x.exe" "y"']),
    ("powershell", ["-Command", '"a"', '"b"']),
    ("powershell", ["-File", '"x.ps1"']),
    ("findstr", ["-c", '"two words"']),
])
async def test_other_quoting_is_left_alone(
        tmp_path, monkeypatch, exe, args) -> None:
    ctx, server = await _server(tmp_path, monkeypatch, cls=_AsFake)
    body = await _call(server, "exec_manage", action="run_exe", exe=exe,
                       args_list=args)
    assert _client(ctx).sent[-1]["args"] == args
    assert not body.get("warnings"), body


@windows_only
async def test_unwrapped_command_really_runs(tmp_path, monkeypatch) -> None:
    ctx, server = await _server(tmp_path, monkeypatch, cls=_AsFake)
    await _call(server, "exec_manage", action="run_exe", exe="powershell.exe",
                args_list=["-NoProfile", "-Command", '"Write-Output (2+3)"'],
                background=True)
    code, out = _run_line(_client(ctx).sent[-1]["cmdline"], tmp_path)
    assert (code, out) == (0, ["5"])


@pytest.mark.parametrize("command,warned", [
    ('"Get-Date"', True),
    ("'Get-Date; Get-Process'", True),
    ('  "a `" b"  ', True),
    ('"a" + "b"', False),
    ('& "C:\\a b\\x.exe"', False),
    ('"x" | Out-File y', False),
])
@pytest.mark.parametrize("background", [False, True])
async def test_quoted_string_command_is_run_as_given_with_a_warning(
        tmp_path, monkeypatch, command, warned, background) -> None:
    ctx, server = await _server(tmp_path, monkeypatch, cls=_AsFake)
    body = await _call(server, "exec_manage", action="run_powershell",
                       command=command, background=background)
    if not background:
        assert _client(ctx).sent[-1]["command"] == command
    assert bool(body.get("warnings")) is warned, body


@pytest.mark.parametrize("call,error", [
    ({"action": "run_exe", "exe": "cmd /c echo hi"},
     "CreateProcess (2) The system cannot find the file specified."),
    ({"action": "run_exe", "exe": r"C:\Program Files\a\b.exe -x",
      "background": True}, "CreateProcessW failed gle=2"),
    ({"action": "run_exe", "exe": "cmd /c echo hi", "run_as": "user"},
     "CreateProcessAsUser failed (2)"),
])
async def test_command_line_in_exe_gets_a_hint(
        tmp_path, monkeypatch, call, error) -> None:
    class NoFile(_AsFake):
        fail = error

    _ctx, server = await _server(tmp_path, monkeypatch, cls=NoFile)
    body = await _call(server, "exec_manage", **call)
    assert _err(body)["kind"] == "file_not_found", body
    assert "args_list" in _err(body)["hint"] and "run_cmd" in _err(body)["hint"]


@pytest.mark.parametrize("exe", [r"C:\Program Files\a\b.exe", "nosuch.exe",
                                 r"C:\Program Files\a\tool"])
async def test_a_missing_path_with_spaces_is_not_a_command_line(
        tmp_path, monkeypatch, exe) -> None:
    class NoFile(_AsFake):
        fail = "CreateProcess (2) The system cannot find the file specified."

    _ctx, server = await _server(tmp_path, monkeypatch, cls=NoFile)
    body = await _call(server, "exec_manage", action="run_exe", exe=exe)
    assert "args_list" not in _err(body).get("hint", ""), body


# --------------------------------------------------------------------------- #
# tips for shell habits that have a pry verb
# --------------------------------------------------------------------------- #

_TIPS = [
    ("run_powershell", "Start-Sleep 5", "action='sleep'"),
    ("run_powershell", "Start-Sleep -Seconds 5;", "action='sleep'"),
    ("run_cmd", "powershell -NoProfile -Command \"Start-Sleep -s 3\"",
     "action='sleep'"),
    ("run_cmd", "powershell Start-Sleep 5", "action='sleep'"),
    ("run_cmd", "timeout /t 10 /nobreak >nul", "action='sleep'"),
    ("run_cmd", "taskkill /F /IM game.exe 2>nul", "action='kill'"),
    ("run_powershell", "Stop-Process -Name game -Force -ErrorAction "
     "SilentlyContinue", "action='kill'"),
    ("run_cmd", "tasklist", "action='list'"),
    ("run_cmd", 'tasklist | findstr /i "game"', "action='list'"),
    ("run_powershell", "Get-Process game* | Select-Object Id,Path",
     "action='list'"),
    ("run_cmd", r'findstr /i "error" "C:\log & more.txt"', "action='search'"),
    ("run_powershell", r"Select-String -Path C:\l.txt -Pattern 'a|b;c'",
     "action='search'"),
    ("run_powershell", r"Get-Content C:\l.txt -Tail 20", "action='tail'"),
    ("run_powershell", r"Get-Content C:\l.txt | Select-String fail",
     "action='search'"),
    # other work too: no tip
    ("run_powershell", "Start-Sleep 5; Get-Date", ""),
    ("run_cmd", "taskkill /im a.exe & start a.exe", ""),
    ("run_cmd", "timeout /t 5 && echo ok", ""),
    ("run_powershell", "Get-Process game | Stop-Process", ""),
    ("run_powershell", "Get-Process -Id 4 -Module", ""),
    ("run_cmd", r"dir C:\x | findstr a", ""),
    ("run_cmd", "taskkill /PID 12", ""),
    ("run_powershell", r"Get-Content C:\l.txt", ""),
    ("run_powershell", "Start-Sleep 5\nGet-Date", ""),
]


@pytest.mark.parametrize("action,command,expected", _TIPS)
async def test_tip_names_the_pry_call(
        tmp_path, monkeypatch, action, command, expected) -> None:
    _ctx, server = await _server(tmp_path, monkeypatch, cls=_AsFake)
    body = await _call(server, "exec_manage", action=action, command=command)
    assert body["ok"] is True, body
    tip = (body.get("data") or {}).get("tip", "")
    if expected:
        assert expected in tip and len(tip) <= 120, (len(tip), tip)
    else:
        assert not tip, tip


async def test_tip_once_per_chat_per_idiom(tmp_path, monkeypatch) -> None:
    from pry.caller import CLIENT_ID

    _ctx, server = await _server(tmp_path, monkeypatch, cls=_AsFake)

    async def tip(chat: str, command: str) -> str:
        token = CLIENT_ID.set(chat)
        try:
            res = await server.call_tool(
                "exec_manage", {"action": "run_cmd", "command": command})
        finally:
            CLIENT_ID.reset(token)
        return res.structured_content["data"].get("tip", "")

    assert await tip("a", "tasklist")
    assert not await tip("a", "tasklist /fi \"pid eq 4\"")
    assert await tip("a", "timeout /t 1")          # another idiom
    assert await tip("b", "tasklist")              # another chat


@pytest.mark.parametrize("result", [{"exit_code": 128}, {"timed_out": True}])
async def test_no_tip_on_failure(tmp_path, monkeypatch, result) -> None:
    class Failing(_AsFake):
        pass

    Failing.result = result
    ctx, server = await _server(tmp_path, monkeypatch, cls=Failing)
    body = await _call(server, "exec_manage", action="run_cmd",
                       command="taskkill /im a.exe")
    assert "tip" not in (body.get("data") or {}), body
    _client(ctx).result = {"exit_code": 0, "timed_out": False}
    body = await _call(server, "exec_manage", action="run_cmd",
                       command="taskkill /im a.exe")
    assert "tip" in body["data"], "a failure must not use up the one tip"


# --------------------------------------------------------------------------- #
# what the tool says about itself
# --------------------------------------------------------------------------- #

async def test_help_no_longer_claims_quotes_are_mangled(
        tmp_path, monkeypatch) -> None:
    _ctx, server = await _server(tmp_path, monkeypatch, views=(), cls=_AsFake)
    tool = await server.get_tool("exec_manage")
    body = await _call(server, "exec_manage", action="actions")
    assert "mangl" not in (tool.description + str(body["data"])).lower()
    assert "run_as" in str(body["data"]["actions"]["run_exe"])


# The "ignored X=" warning is derived from the source, so a verb that reroutes
# or post-processes must not make every param look read.
@pytest.mark.parametrize("kwargs, ignored", [
    ({"action": "sleep", "timeout_ms": 10}, ""),
    ({"action": "sleep", "timeout_s": 0.01, "run_as": "user"}, "run_as"),
    ({"action": "shells", "run_as": "user"}, "run_as"),
    ({"action": "run_cmd", "command": "echo hi", "run_as": "user"}, ""),
    ({"action": "run_cmd", "command": "echo hi", "script": "x"}, "script"),
    ({"action": "run_cmd", "command": "echo a\necho b", "run_as": "user"}, ""),
    ({"action": "run_exe", "exe": "a.exe", "run_as": "user",
      "background": True}, ""),
    ({"action": "run_detached", "command": "a.exe", "run_as": "user"}, ""),
])
async def test_ignored_params_stay_accurate(
        tmp_path, monkeypatch, kwargs, ignored) -> None:
    _ctx, server = await _server(tmp_path, monkeypatch, cls=_AsFake)
    body = await _call(server, "exec_manage", **kwargs)
    said = [w for w in body.get("warnings") or [] if " ignored " in w]
    if ignored:
        assert said and f"ignored {ignored}=" in said[0], body
    else:
        assert not said, body
