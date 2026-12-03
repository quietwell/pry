"""Tests for pry.mitm.proxy: the mitmdump supervisor.

No real mitmdump is started. Processes, job objects and readiness probes are
fakes. The one real subprocess test runs the Python interpreter with an
argument it rejects, which exercises the early-exit path of the default
process factory.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import os
import socket
import sys
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pry.mitm import proxy
from pry.mitm.proxy import (
    JobObject,
    ProxyStartError,
    ProxySupervisor,
    build_command,
    find_mitmdump,
    resolve_proxy_host,
    write_addon_config,
)

SESSION_ID = "01234567-89ab-cdef-0123-456789abcdef"
MITMDUMP = "/opt/mitm/bin/mitmdump"
ADDON = Path("/opt/pry/src/pry/mitm/addon.py")
CONFIG_ENV = "PRY_MITM_CONFIG"
EXPIRES = 1_800_000_000.0


# --- fakes -----------------------------------------------------------------------


class FakeProc:
    """Stands in for asyncio.subprocess.Process. Exit is driven by the test."""

    def __init__(
        self,
        pid: int = 4242,
        *,
        ignore_terminate: bool = False,
        stderr: bytes = b"",
    ) -> None:
        self.pid = pid
        self.returncode: int | None = None
        self.stdout = None
        self.stderr = asyncio.StreamReader()
        if stderr:
            self.stderr.feed_data(stderr)
        self.terminate_calls = 0
        self.kill_calls = 0
        self._ignore_terminate = ignore_terminate
        self._done = asyncio.Event()

    async def wait(self) -> int:
        await self._done.wait()
        assert self.returncode is not None
        return self.returncode

    def finish(self, code: int, stderr: bytes = b"") -> None:
        if self.returncode is not None:
            return
        if stderr:
            self.stderr.feed_data(stderr)
        self.stderr.feed_eof()
        self.returncode = code
        self._done.set()

    def terminate(self) -> None:
        self.terminate_calls += 1
        if not self._ignore_terminate:
            self.finish(-15)

    def kill(self) -> None:
        self.kill_calls += 1
        self.finish(-9)


class FakeJob:
    def __init__(self, *, attach: bool = True) -> None:
        self.attach = attach
        self.assigned: list[int] = []
        self.closes = 0

    def assign(self, pid: int) -> bool:
        self.assigned.append(pid)
        return self.attach

    def close(self) -> None:
        self.closes += 1


class FakePopen:
    def __init__(
        self,
        proc: FakeProc | None = None,
        *,
        on_spawn: Callable[[FakeProc], None] | None = None,
        error: Exception | None = None,
    ) -> None:
        self.proc = proc or FakeProc()
        self.calls: list[tuple[list[str], dict[str, str]]] = []
        self._on_spawn = on_spawn
        self._error = error

    async def __call__(self, cmd: list[str], env: dict[str, str]) -> FakeProc:
        self.calls.append((list(cmd), dict(env)))
        if self._error is not None:
            raise self._error
        if self._on_spawn is not None:
            self._on_spawn(self.proc)
        return self.proc


class ScriptedProbe:
    """Answers readiness probes from a script; the last answer repeats."""

    def __init__(self, *answers: bool) -> None:
        self._answers = list(answers) or [False]
        self.calls: list[tuple[str, int]] = []

    async def __call__(self, host: str, port: int) -> bool:
        self.calls.append((host, port))
        if len(self._answers) > 1:
            return self._answers.pop(0)
        return self._answers[0]


def make_supervisor(tmp_path: Path, **overrides: Any) -> ProxySupervisor:
    session_dir = tmp_path / "sess"
    session_dir.mkdir(exist_ok=True)
    kwargs: dict[str, Any] = dict(
        session_id=SESSION_ID,
        session_dir=session_dir,
        confdir=session_dir / "confdir",
        db_path=session_dir / "flows.sqlite3",
        listen_host="127.0.0.1",
        listen_port=8080,
        allowed_client_ips=["10.0.0.5"],
        scope_domains=["example.com"],
        expires_epoch=EXPIRES,
        body_cap_bytes=262_144,
        mitmdump=MITMDUMP,
        addon_path=ADDON,
        popen_factory=FakePopen(),
        job_factory=FakeJob,
        health_probe=ScriptedProbe(True),
        start_timeout_s=5.0,
        stop_timeout_s=2.0,
    )
    kwargs.update(overrides)
    return ProxySupervisor(**kwargs)


async def _wait_for(predicate: Callable[[], bool], timeout: float = 2.0) -> None:
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    while not predicate():
        if loop.time() >= deadline:
            raise AssertionError("condition not reached in time")
        await asyncio.sleep(0.01)


# --- build_command ---------------------------------------------------------------


def test_build_command_exact_argument_list(tmp_path: Path):
    confdir = tmp_path / "confdir"
    cmd = build_command(
        mitmdump="mitmdump",
        listen_host="127.0.0.1",
        listen_port=8080,
        confdir=confdir,
        addon_path=ADDON,
    )
    assert cmd == [
        "mitmdump",
        "--listen-host",
        "127.0.0.1",
        "--listen-port",
        "8080",
        "--set",
        f"confdir={confdir}",
        "-s",
        str(ADDON),
        "--set",
        "flow_detail=0",
        "--set",
        "termlog_verbosity=warn",
        "--set",
        "stream_large_bodies=1m",
        "--set",
        "http2=true",
    ]


@pytest.mark.parametrize(("host", "port"), [("10.1.2.3", 18443), ("0.0.0.0", 1)])
def test_build_command_varies_only_listen_args(host: str, port: int, tmp_path: Path):
    cmd = build_command(
        mitmdump="/x/mitmdump",
        listen_host=host,
        listen_port=port,
        confdir=tmp_path,
        addon_path=ADDON,
    )
    assert cmd[1:5] == ["--listen-host", host, "--listen-port", str(port)]


def test_build_command_never_relaxes_tls_or_changes_mode(tmp_path: Path):
    cmd = build_command(
        mitmdump="mitmdump",
        listen_host="127.0.0.1",
        listen_port=8080,
        confdir=tmp_path,
        addon_path=ADDON,
    )
    assert "--ssl-insecure" not in cmd
    assert "--upstream" not in cmd
    assert not any(arg.startswith("--mode") for arg in cmd)


# --- find_mitmdump ---------------------------------------------------------------


def test_find_mitmdump_prefers_interpreter_sibling(tmp_path: Path, monkeypatch):
    bindir = tmp_path / "venv" / ("Scripts" if sys.platform == "win32" else "bin")
    bindir.mkdir(parents=True)
    name = "mitmdump.exe" if sys.platform == "win32" else "mitmdump"
    (bindir / name).write_text("", encoding="utf-8")
    monkeypatch.setattr(sys, "executable", str(bindir / "python"))
    monkeypatch.setattr(proxy.shutil, "which", lambda _name: "/usr/bin/mitmdump")
    assert find_mitmdump() == str(bindir / name)


def test_find_mitmdump_falls_back_to_path(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(sys, "executable", str(tmp_path / "python"))
    monkeypatch.setattr(
        proxy.shutil, "which", lambda name: "/usr/bin/mitmdump" if name == "mitmdump" else None
    )
    assert find_mitmdump() == "/usr/bin/mitmdump"


def test_find_mitmdump_none_when_absent(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(sys, "executable", str(tmp_path / "python"))
    monkeypatch.setattr(proxy.shutil, "which", lambda _name: None)
    assert find_mitmdump() is None


# --- write_addon_config ----------------------------------------------------------


def _write(path: Path, **overrides: Any) -> None:
    kwargs: dict[str, Any] = dict(
        session_id=SESSION_ID,
        db_path=path.parent / "flows.sqlite3",
        allowed_client_ips=["10.0.0.5", "fd00::1"],
        scope_domains=["example.com", "lab.test"],
        expires_epoch=EXPIRES,
        body_cap_bytes=4096,
    )
    kwargs.update(overrides)
    write_addon_config(path, **kwargs)


def test_write_addon_config_round_trip(tmp_path: Path):
    path = tmp_path / "addon.json"
    _write(path)
    data = json.loads(path.read_text(encoding="utf-8"))
    assert data == {
        "session_id": SESSION_ID,
        "db_path": str(tmp_path / "flows.sqlite3"),
        "allowed_client_ips": ["10.0.0.5", "fd00::1"],
        "scope_domains": ["example.com", "lab.test"],
        "expires_epoch": EXPIRES,
        "body_cap_bytes": 4096,
    }
    assert list(tmp_path.iterdir()) == [path]


@pytest.mark.parametrize(
    ("overrides", "match"),
    [
        ({"allowed_client_ips": []}, "allowed_client_ips"),
        ({"scope_domains": []}, "scope_domains"),
        ({"allowed_client_ips": ["  "]}, "allowed_client_ips"),
        ({"scope_domains": ["example.com", ""]}, "scope_domains"),
        ({"scope_domains": "example.com"}, "scope_domains"),
        ({"body_cap_bytes": -1}, "body_cap_bytes"),
        ({"body_cap_bytes": True}, "body_cap_bytes"),
        ({"session_id": ""}, "session_id"),
    ],
)
def test_write_addon_config_refuses_bad_input(tmp_path: Path, overrides, match):
    path = tmp_path / "addon.json"
    with pytest.raises(ValueError, match=match):
        _write(path, **overrides)
    assert not path.exists()
    assert list(tmp_path.iterdir()) == []


def test_write_addon_config_is_atomic(tmp_path: Path, monkeypatch):
    path = tmp_path / "addon.json"
    path.write_text('{"old": true}', encoding="utf-8")

    def broken_replace(src, dst):
        raise OSError("disk went away")

    monkeypatch.setattr(os, "replace", broken_replace)
    with pytest.raises(OSError, match="disk went away"):
        _write(path)
    assert path.read_text(encoding="utf-8") == '{"old": true}'
    assert list(tmp_path.iterdir()) == [path]


# --- resolve_proxy_host ----------------------------------------------------------


def test_resolve_proxy_host_loopback_target_returns_loopback():
    local = resolve_proxy_host("127.0.0.1")
    assert ipaddress.ip_address(local).is_loopback


class _FakeSocket:
    """UDP socket stand-in: records the connect target and reports a canned local address."""

    local = "192.168.1.20"
    connect_error: Exception | None = None
    connected: list[tuple[str, int]] = []

    def __init__(self, *_args: Any, **_kwargs: Any) -> None:
        pass

    def __enter__(self) -> _FakeSocket:
        return self

    def __exit__(self, *_exc: Any) -> bool:
        return False

    def connect(self, addr: tuple[str, int]) -> None:
        if self.connect_error is not None:
            raise self.connect_error
        _FakeSocket.connected.append(addr)

    def getsockname(self) -> tuple[str, int]:
        return (self.local, 0)


def _patch_socket(monkeypatch, local: str = "192.168.1.20", error: Exception | None = None):
    _FakeSocket.local = local
    _FakeSocket.connect_error = error
    _FakeSocket.connected = []
    fake = SimpleNamespace(AF_INET=socket.AF_INET, SOCK_DGRAM=socket.SOCK_DGRAM, socket=_FakeSocket)
    monkeypatch.setattr(proxy, "socket", fake)


def test_resolve_proxy_host_connects_to_discard_port_without_sending(monkeypatch):
    _patch_socket(monkeypatch, local="192.168.1.20")
    assert resolve_proxy_host("203.0.113.7") == "192.168.1.20"
    assert _FakeSocket.connected == [("203.0.113.7", 9)]


@pytest.mark.parametrize("local", ["127.0.0.1", "0.0.0.0"])
def test_resolve_proxy_host_rejects_unusable_local_address(monkeypatch, local: str):
    _patch_socket(monkeypatch, local=local)
    with pytest.raises(ValueError, match="no usable local address"):
        resolve_proxy_host("203.0.113.7")


def test_resolve_proxy_host_rejects_unroutable_target(monkeypatch):
    _patch_socket(monkeypatch, error=socket.gaierror("no such host"))
    with pytest.raises(ValueError, match="cannot route"):
        resolve_proxy_host("no-such-host.invalid")


# --- default health probe ----------------------------------------------------------


async def test_health_default_probe_sees_real_listener(tmp_path: Path):
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    port = server.getsockname()[1]
    sup = make_supervisor(tmp_path, health_probe=None, listen_port=port)
    try:
        assert await sup.health() is True
    finally:
        server.close()
    assert await sup.health() is False


# --- start -----------------------------------------------------------------------


async def test_start_success_runs_mitmdump_with_config_and_job(tmp_path: Path):
    popen = FakePopen()
    job = FakeJob()
    probe = ScriptedProbe(False, True)
    sup = make_supervisor(
        tmp_path, popen_factory=popen, job_factory=lambda: job, health_probe=probe
    )
    await sup.start()
    try:
        assert len(popen.calls) == 1
        cmd, env = popen.calls[0]
        session_dir = tmp_path / "sess"
        assert cmd == build_command(
            mitmdump=MITMDUMP,
            listen_host="127.0.0.1",
            listen_port=8080,
            confdir=session_dir / "confdir",
            addon_path=ADDON,
        )
        config_path = session_dir / "addon.json"
        assert env[CONFIG_ENV] == str(config_path)
        assert env["PATH"] == os.environ["PATH"]
        assert json.loads(config_path.read_text(encoding="utf-8")) == {
            "session_id": SESSION_ID,
            "db_path": str(session_dir / "flows.sqlite3"),
            "allowed_client_ips": ["10.0.0.5"],
            "scope_domains": ["example.com"],
            "expires_epoch": EXPIRES,
            "body_cap_bytes": 262_144,
        }
        assert job.assigned == [popen.proc.pid]
        assert sup.job_attached is True
        assert sup.running is True
        assert sup.pid == 4242
        assert sup.returncode is None
        assert probe.calls[-1] == ("127.0.0.1", 8080)
    finally:
        await sup.stop()


async def test_start_refuses_empty_allowlist_before_spawning(tmp_path: Path):
    popen = FakePopen()
    sup = make_supervisor(tmp_path, popen_factory=popen, allowed_client_ips=[])
    with pytest.raises(ValueError, match="allowed_client_ips"):
        await sup.start()
    assert popen.calls == []


async def test_start_reports_missing_mitmdump(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(proxy, "find_mitmdump", lambda: None)
    popen = FakePopen()
    sup = make_supervisor(tmp_path, popen_factory=popen, mitmdump=None)
    with pytest.raises(ProxyStartError) as info:
        await sup.start()
    assert str(info.value) == (
        "mitmdump not found - install the 'mitm' extra: uv sync --extra mitm"
    )
    assert popen.calls == []


async def test_start_refused_twice(tmp_path: Path):
    sup = make_supervisor(tmp_path)
    await sup.start()
    try:
        with pytest.raises(RuntimeError, match="already called"):
            await sup.start()
    finally:
        await sup.stop()


async def test_start_after_stop_refused(tmp_path: Path):
    sup = make_supervisor(tmp_path)
    await sup.stop()
    with pytest.raises(RuntimeError, match="stopped"):
        await sup.start()


async def test_start_fails_when_process_exits_early(tmp_path: Path):
    job = FakeJob()
    popen = FakePopen(
        on_spawn=lambda proc: proc.finish(3, b"ValueError: bad allowlist\n"),
    )
    sup = make_supervisor(
        tmp_path, popen_factory=popen, job_factory=lambda: job, health_probe=ScriptedProbe(False)
    )
    with pytest.raises(ProxyStartError) as info:
        await sup.start()
    message = str(info.value)
    assert "exited during startup (exit code 3)" in message
    assert "bad allowlist" in message
    assert job.closes == 1
    assert sup.running is False
    assert sup._monitor_task is None


async def test_start_timeout_terminates_and_reports(tmp_path: Path):
    job = FakeJob()
    popen = FakePopen(FakeProc(stderr=b"proxy: waiting for certificate store\n"))
    sup = make_supervisor(
        tmp_path,
        popen_factory=popen,
        job_factory=lambda: job,
        health_probe=ScriptedProbe(False),
        start_timeout_s=0.3,
        stop_timeout_s=1.0,
    )
    with pytest.raises(ProxyStartError, match="did not start listening") as info:
        await sup.start()
    assert "waiting for certificate store" in str(info.value)
    assert popen.proc.terminate_calls == 1
    assert popen.proc.kill_calls == 0
    assert job.closes == 1
    assert sup.running is False


async def test_start_timeout_kills_process_that_ignores_terminate(tmp_path: Path):
    popen = FakePopen(FakeProc(ignore_terminate=True))
    sup = make_supervisor(
        tmp_path,
        popen_factory=popen,
        health_probe=ScriptedProbe(False),
        start_timeout_s=0.3,
        stop_timeout_s=0.2,
    )
    with pytest.raises(ProxyStartError, match="did not start listening"):
        await sup.start()
    assert popen.proc.terminate_calls == 1
    assert popen.proc.kill_calls == 1
    assert sup.running is False


async def test_start_reports_launch_failure(tmp_path: Path):
    sup = make_supervisor(tmp_path, popen_factory=FakePopen(error=OSError("exec format error")))
    with pytest.raises(ProxyStartError, match="could not launch mitmdump: exec format error"):
        await sup.start()


async def test_start_warns_when_job_not_attached(tmp_path: Path, caplog):
    caplog.set_level(logging.WARNING, logger="pry.mitm.proxy")
    sup = make_supervisor(tmp_path, job_factory=lambda: FakeJob(attach=False))
    await sup.start()
    try:
        assert sup.job_attached is False
        assert sup.running is True
        assert "not in a job object" in caplog.text
    finally:
        await sup.stop()


async def test_default_popen_reports_early_exit_of_real_process(tmp_path: Path):
    """Run the default factory against the interpreter, which rejects the mitmdump flags."""
    sup = make_supervisor(
        tmp_path,
        mitmdump=sys.executable,
        popen_factory=None,
        health_probe=ScriptedProbe(False),
        start_timeout_s=20.0,
    )
    with pytest.raises(ProxyStartError, match="exited during startup") as info:
        await sup.start()
    assert "listen-host" in str(info.value)
    assert sup.running is False


async def test_stderr_tail_is_bounded_to_recent_output(tmp_path: Path):
    noise = b"x" * 10_000 + b"-LAST-LINE"
    popen = FakePopen(FakeProc(stderr=noise))
    sup = make_supervisor(tmp_path, popen_factory=popen)
    await sup.start()
    await sup.stop()
    tail = sup.stderr_tail
    assert tail.endswith("-LAST-LINE")
    assert len(tail.encode("utf-8")) <= proxy.STDERR_TAIL_BYTES


# --- stop ------------------------------------------------------------------------


async def test_stop_is_idempotent_and_graceful(tmp_path: Path):
    job = FakeJob()
    popen = FakePopen()
    sup = make_supervisor(tmp_path, popen_factory=popen, job_factory=lambda: job)
    await sup.start()
    await sup.stop()
    await sup.stop()
    assert popen.proc.terminate_calls == 1
    assert popen.proc.kill_calls == 0
    assert sup.running is False
    assert sup.returncode == -15
    assert job.closes == 1


async def test_stop_kills_when_terminate_is_ignored(tmp_path: Path):
    popen = FakePopen(FakeProc(ignore_terminate=True))
    sup = make_supervisor(tmp_path, popen_factory=popen, stop_timeout_s=0.2)
    await sup.start()
    await sup.stop()
    assert popen.proc.terminate_calls == 1
    assert popen.proc.kill_calls == 1
    assert sup.running is False


async def test_stop_before_start_is_a_no_op(tmp_path: Path):
    sup = make_supervisor(tmp_path)
    await sup.stop()
    assert sup.running is False
    assert sup.returncode is None
    assert sup.pid is None


async def test_stop_never_fires_on_death(tmp_path: Path):
    deaths: list[int | None] = []
    sup = make_supervisor(tmp_path, on_death=deaths.append)
    await sup.start()
    await sup.stop()
    await asyncio.sleep(0.05)
    assert deaths == []


# --- on_death --------------------------------------------------------------------


@pytest.mark.parametrize("kind", ["sync", "async"])
async def test_unexpected_death_fires_on_death_once(tmp_path: Path, kind: str):
    calls: list[int | None] = []
    if kind == "sync":

        def callback(code: int | None) -> None:
            calls.append(code)

    else:

        async def callback(code: int | None) -> None:
            calls.append(code)

    proc = FakeProc()
    job = FakeJob()
    sup = make_supervisor(
        tmp_path, popen_factory=FakePopen(proc), job_factory=lambda: job, on_death=callback
    )
    await sup.start()
    proc.finish(3)
    await _wait_for(lambda: bool(calls))
    await asyncio.sleep(0.05)
    assert calls == [3]
    assert sup.running is False
    assert sup.returncode == 3
    assert job.closes == 1
    await sup.stop()
    assert calls == [3]


async def test_on_death_callback_may_call_stop_without_deadlock(tmp_path: Path):
    # live 2026-11-30: the session manager's callback tears the target down and
    # then calls supervisor.stop(); stop() waits for the monitor task, which used
    # to be awaiting the callback -> deadlock, session stuck in TEARDOWN.
    proc = FakeProc()
    holder: dict = {}
    done = asyncio.Event()

    async def callback(code: int | None) -> None:
        await holder["sup"].stop()
        done.set()

    sup = make_supervisor(tmp_path, popen_factory=FakePopen(proc), on_death=callback)
    holder["sup"] = sup
    await sup.start()
    proc.finish(1)
    await asyncio.wait_for(done.wait(), timeout=5)


@pytest.mark.parametrize("kind", ["sync", "async"])
async def test_raising_on_death_callback_is_swallowed(tmp_path: Path, caplog, kind: str):
    caplog.set_level(logging.ERROR, logger="pry.mitm.proxy")
    calls: list[int | None] = []
    if kind == "sync":

        def callback(code: int | None) -> None:
            calls.append(code)
            raise RuntimeError("callback exploded")

    else:

        async def callback(code: int | None) -> None:
            calls.append(code)
            raise RuntimeError("callback exploded")

    proc = FakeProc()
    sup = make_supervisor(tmp_path, popen_factory=FakePopen(proc), on_death=callback)
    await sup.start()
    proc.finish(1)
    await _wait_for(lambda: bool(calls))
    await asyncio.sleep(0.05)
    assert calls == [1]
    assert "on_death callback raised" in caplog.text
    assert sup._monitor_task is not None
    assert sup._monitor_task.done()
    assert sup._monitor_task.exception() is None
    await sup.stop()


# --- health ----------------------------------------------------------------------


async def test_health_uses_injected_probe(tmp_path: Path):
    probe = ScriptedProbe(True, False)
    sup = make_supervisor(tmp_path, health_probe=probe, listen_port=9999)
    assert await sup.health() is True
    assert await sup.health() is False
    assert probe.calls == [("127.0.0.1", 9999), ("127.0.0.1", 9999)]


async def test_health_treats_probe_exception_as_unhealthy(tmp_path: Path):
    async def broken(_host: str, _port: int) -> bool:
        raise OSError("probe broke")

    sup = make_supervisor(tmp_path, health_probe=broken)
    assert await sup.health() is False


# --- job object ------------------------------------------------------------------


@pytest.mark.skipif(sys.platform != "win32", reason="Windows Job Objects only")
def test_job_object_smoke_windows():
    job = JobObject()
    assert job.available is True
    job.close()
    job.close()
    assert job.available is False
    assert job.assign(os.getpid()) is False


@pytest.mark.skipif(sys.platform == "win32", reason="stand-in is used off Windows only")
def test_job_object_stand_in_off_windows():
    job = JobObject()
    assert job.available is False
    assert job.assign(os.getpid()) is False
    job.close()
    job.close()
