"""`pry start|stop|restart|status|logs|open` with every OS call faked."""
from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from pry.cli import lifecycle, main, proc
from pry.cli.endpoints import Endpoints, FetchError

NETSTAT = """
Active Connections

  Proto  Local Address          Foreign Address        State           PID
  TCP    0.0.0.0:8765           0.0.0.0:0              LISTENING       17888
  TCP    127.0.0.1:87650        0.0.0.0:0              LISTENING       1
  TCP    127.0.0.1:8766         0.0.0.0:0              LISTENING       17888
  TCP    127.0.0.1:51000        127.0.0.1:8765         ESTABLISHED     4242
  TCP    [::]:8765              [::]:0                 LISTENING       17888
"""


def test_parse_netstat_matches_port_exactly():
    assert proc.parse_netstat_listeners(NETSTAT, 8765) == [17888]
    assert proc.parse_netstat_listeners(NETSTAT, 87650) == [1]
    assert proc.parse_netstat_listeners(NETSTAT, 9999) == []


def test_parse_sc_query():
    out = ("SERVICE_NAME: PryOrchestrator\n        TYPE               : 10  WIN32\n"
           "        STATE              : 4  RUNNING\n")
    assert proc.parse_sc_query(out) == "RUNNING"
    assert proc.parse_sc_query("nothing") is None


@pytest.mark.parametrize("image,cmd,want", [
    ("python.exe", 'python.exe "x\\.venv\\Scripts\\pry-server.exe" --config c', True),
    ("python.exe", "python.exe -m pry.server", True),
    ("python.exe", "python.exe -m http.server 8765", False),
    ("nginx.exe", None, None),
    ("python.exe", None, True),
])
def test_looks_like_pry(image, cmd, want):
    assert proc.ProcInfo(1, image, cmd).looks_like_pry is want


def _cfg(**mcp):
    m = {"bind": "127.0.0.1", "port": 8765, "path": "/mcp", "auth_token": ""}
    m.update(mcp)
    return SimpleNamespace(mcp=SimpleNamespace(**m),
                           dashboard=SimpleNamespace(enabled=True,
                                                     bind="127.0.0.1", port=8766))


def test_endpoints_from_config():
    ep = Endpoints.from_config(_cfg(bind="0.0.0.0"))
    assert ep.mcp_url == "http://127.0.0.1:8765/mcp"
    assert ep.dashboard_url() == "http://127.0.0.1:8766/"
    ep = Endpoints.from_config(_cfg(auth_token="s3"))
    assert ep.dashboard_url(with_token=True) == "http://127.0.0.1:8766/?token=s3"
    cfg = _cfg()
    cfg.dashboard.port = 8765
    assert Endpoints.from_config(cfg).dashboard_url() == "http://127.0.0.1:8765/"
    cfg.dashboard.enabled = False
    assert Endpoints.from_config(cfg).dashboard_url() is None


# ------------------------------------------------------------ command tests

@pytest.fixture
def env(tmp_path, monkeypatch):
    """Config in tmp, orchestrator dir in tmp, and a fake OS."""
    cfg = tmp_path / "local.yaml"
    cfg.write_text("mcp:\n  port: 8765\nlogging:\n  file: pry.log\n",
                   encoding="utf-8")
    monkeypatch.setenv("PRY_CONFIG", str(cfg))
    orch = tmp_path / "orchestrator"
    orch.mkdir()
    monkeypatch.setattr(lifecycle, "_orch_dir", lambda: orch)
    monkeypatch.setattr(lifecycle.time, "sleep", lambda s: None)
    monkeypatch.setattr(proc.time, "sleep", lambda s: None)

    state = SimpleNamespace(pid=None, service=proc.ServiceState(False, None),
                            killed=[], spawned=[], health_ok=True, child_rc=None,
                            info=proc.ProcInfo(17888, "python.exe",
                                               "python -m pry.server"))
    monkeypatch.setattr(proc, "listener_pid", lambda port: state.pid)
    monkeypatch.setattr(proc, "service_state", lambda: state.service)
    monkeypatch.setattr(proc, "logon_task_installed", lambda: False)
    monkeypatch.setattr(proc, "proc_info", lambda pid: state.info)

    def kill(pid):
        state.killed.append(pid)
        state.pid = None
        return True, "", []
    monkeypatch.setattr(proc, "stop_tree", kill)

    class Child:
        pid = 555

        def poll(self):
            return state.child_rc

        @property
        def returncode(self):
            return state.child_rc

    def spawn(argv, cwd, out, err):
        state.spawned.append(argv)
        if state.child_rc is not None:
            err.write_text("Traceback ...\nValueError: bad config\n", encoding="utf-8")
        else:
            state.pid = 555
        return Child()
    monkeypatch.setattr(proc, "spawn_detached", spawn)

    def get_json(ep, path, timeout=3.0):
        if not state.health_ok or state.pid is None:
            raise FetchError(f"{path}: connection refused")
        return {"/health": {"ok": True, "server_version": "0.0.0", "tool_count": 32},
                "/healthz": {"ok": True, "uptime_ms": 3_723_000,
                             "driver_health": [{"view": "lab2.user",
                                                "endpoint": "10.0.0.5:50075",
                                                "state": "connected"}]},
                "/api/machines": {"machines": [{"machine": "lab2", "connected": True}],
                                  "focus": "lab2"}}[path]
    monkeypatch.setattr(lifecycle, "get_json", get_json)
    state.orch = orch
    return state


def _json(capsys):
    return json.loads(capsys.readouterr().out)


def test_status_not_running(env, capsys):
    assert main(["status", "--json"]) == lifecycle.EXIT_NOT_RUNNING
    assert _json(capsys)["running"] is False


def test_status_running(env, capsys):
    env.pid = 17888
    assert main(["status", "--json"]) == 0
    st = _json(capsys)
    assert st["pid"] == 17888 and st["health"]["tool_count"] == 32
    assert st["machines"]["focus"] == "lab2"
    assert main(["status", "--no-color"]) == 0
    out = capsys.readouterr().out
    assert "up 1h 2m 3s" in out and "lab2.user" in out and "(focus)" in out


def test_start_when_already_running(env, capsys):
    env.pid = 17888
    assert main(["start", "--json"]) == 0
    assert _json(capsys)["action"] == "already_running"
    assert env.spawned == []


def test_start_spawns_and_waits(env, capsys):
    assert main(["start", "--json"]) == 0
    assert _json(capsys)["action"] == "started"
    (argv,) = env.spawned
    assert argv[1:3] == ["-m", "pry.server"] and "--config" in argv


def test_start_failure_shows_stderr_tail(env, capsys):
    env.child_rc = 1
    assert main(["start", "--json"]) == 1
    out = _json(capsys)
    assert out["action"] == "failed" and "exited with code 1" in out["reason"]
    assert out["stderr_tail"][-1] == "ValueError: bad config"


def test_start_uses_service_when_installed(env, monkeypatch, capsys):
    env.service = proc.ServiceState(True, "STOPPED")
    calls = []

    def ctl(verb):
        calls.append(verb)
        env.pid = 777
        return True, ""
    monkeypatch.setattr(proc, "service_control", ctl)
    assert main(["start", "--json"]) == 0
    assert calls == ["start"] and env.spawned == []


def test_stop_kills_pry_listener(env, capsys):
    env.pid = 17888
    assert main(["stop", "--json"]) == 0
    assert env.killed == [17888] and _json(capsys)["action"] == "stopped"


@pytest.fixture
def machine(monkeypatch):
    """A process table: pid -> (parent, started, command line)."""
    table = {10: (1, 5, "python -m pry.server"),
             20: (10, 6, "python -m idalib_shim"),
             21: (20, 7, "python -m pry_idalib_ext x.sys"),
             30: (10, 8, "java ghidra"),
             40: (10, 2, "older than its 'parent': the pid was reused"),
             99: (1, 1, "something else")}
    ended: list[list[str]] = []
    clock = [0.0]

    def run(argv):
        if argv[0] == "taskkill":
            ended.append(argv)
            table.pop(int(argv[2]), None)
            return SimpleNamespace(returncode=0, stdout="", stderr="")
        return SimpleNamespace(returncode=0, stdout=json.dumps([
            {"ProcessId": p, "ParentProcessId": pp, "CommandLine": c, "T": t}
            for p, (pp, t, c) in table.items()]))

    def sleep(seconds):
        clock[0] += seconds
        for at, pid in list(leave.items()):
            if clock[0] >= at:
                table.pop(pid, None)
    leave: dict[float, int] = {}
    monkeypatch.setattr(proc, "run", run)
    monkeypatch.setattr(proc.time, "sleep", sleep)
    monkeypatch.setattr(proc.time, "monotonic", lambda: clock[0])
    return SimpleNamespace(table=table, ended=ended, leave=leave)


def test_stop_tree_lets_ida_save(machine):
    machine.leave.update({3.0: 21, 4.0: 20, 5.0: 30})
    assert proc.stop_tree(10) == (True, "", [])
    assert machine.ended == [["taskkill", "/PID", "10", "/F"]]  # no /T
    assert set(machine.table) == {40, 99}


def test_stop_tree_ends_the_rest_but_never_ida(machine):
    ok, _, left = proc.stop_tree(10, grace_s=5)
    assert ok and {h.pid for h in left} == {20, 21}
    assert ["taskkill", "/PID", "30", "/T", "/F"] in machine.ended
    assert set(machine.table) == {20, 21, 40, 99}


def test_stop_refuses_foreign_process_without_force(env, capsys):
    env.pid = 4000
    env.info = proc.ProcInfo(4000, "python.exe", "python -m http.server 8765")
    assert main(["stop"]) == 1
    assert env.killed == []
    assert main(["stop", "--force", "--json"]) == 0
    assert env.killed == [4000]


def test_stop_when_not_running(env, capsys):
    assert main(["stop", "--json"]) == 0
    assert _json(capsys)["action"] == "not_running"


def test_restart(env, capsys):
    env.pid = 17888
    assert main(["restart", "--no-color"]) == 0
    assert env.killed == [17888] and len(env.spawned) == 1


def test_logs_tail_and_default_choice(env, capsys):
    (env.orch / "orchestrator-boot.err").write_text("e1\ne2\n", encoding="utf-8")
    # logging.file is set but missing -> falls back to err
    assert main(["logs", "-n", "1"]) == 0
    assert capsys.readouterr().out == "e2\n"
    (env.orch / "pry.log").write_text("a\nb\nc\n", encoding="utf-8")
    assert main(["logs", "-n", "2"]) == 0
    assert capsys.readouterr().out == "b\nc\n"
    assert main(["logs", "service"]) == 1


def test_open_print(env, capsys):
    assert main(["open", "--print"]) == 0
    assert capsys.readouterr().out.strip() == "http://127.0.0.1:8766/"
    assert main(["open", "logs", "--print"]) == 0
    assert capsys.readouterr().out.strip() == str(env.orch)


def test_bare_pry_prints_overview(env, capsys):
    assert main([]) == 0
    out = capsys.readouterr().out
    assert "not running" in out and "pry clients add --detected" in out
