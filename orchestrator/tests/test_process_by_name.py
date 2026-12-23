"""process_manage kill / suspend / resume by image name, and wait by image."""
from __future__ import annotations

from typing import Any

import pytest
from test_review_files_exec import _call, _client, _err, _Fake, _server

_T0 = 133_000_000_000_000_000      # FILETIME ticks, 2022


def _p(pid: int, image: str, session: int = 1, created: int = 0) -> dict:
    return {"pid": pid, "parent_pid": 4, "image_name": image,
            "session_id": session, "create_time_100ns": created or _T0 + pid}


class _Procs(_Fake):
    """A process table that kill_process edits."""

    def __init__(self, *a: Any, **kw: Any) -> None:
        super().__init__(*a, **kw)
        self.table = [
            _p(4, "System", 0), _p(100, "Registry", 0), _p(500, "lsass.exe", 0),
            _p(600, "csrss.exe", 1), _p(700, "pry_agent.exe", 0),
            _p(701, "pry_umagent.exe", 1), _p(10, "game.exe"),
            _p(11, "Game.EXE", 2), _p(20, "notepad.exe"),
            _p(30, "gamelauncher.exe"),
        ]
        self.acted: list[tuple[str, int]] = []
        self.refuse: dict[int, str] = {}
        self.stuck: set[int] = set()
        self.listings = 0
        self.on_listing: Any = None

    async def mem_processes(self, with_cmdline: bool = False,
                            full: bool = False) -> dict[str, Any]:
        self.listings += 1
        if self.on_listing:
            self.on_listing(self)
        return {"processes": [dict(r) for r in self.table], "source": "agent"}

    async def kill_process(self, pid: int) -> dict[str, Any]:
        self.acted.append(("kill", pid))
        if pid in self.refuse:
            return {"ok": False, "error": self.refuse[pid]}
        if pid not in self.stuck:
            self.table = [r for r in self.table if r["pid"] != pid]
        return {"ok": True, "error": ""}

    async def suspend_process(self, pid: int) -> dict[str, Any]:
        self.acted.append(("suspend", pid))
        return {"ok": True, "error": ""}

    async def resume_process(self, pid: int) -> dict[str, Any]:
        self.acted.append(("resume", pid))
        return {"ok": True, "error": ""}


async def _setup(tmp_path, monkeypatch):
    ctx, server = await _server(tmp_path, monkeypatch, cls=_Procs)
    return server, _client(ctx)


async def _pm(server, action: str, **args: Any) -> dict:
    return await _call(server, "process_manage", action=action, **args)


@pytest.mark.parametrize("image", ["notepad", "NOTEPAD.exe", "Notepad.EXE"])
async def test_kill_by_name(tmp_path, monkeypatch, image) -> None:
    server, fake = await _setup(tmp_path, monkeypatch)
    body = await _pm(server, "kill", image=image)
    assert body["ok"] is True, body
    assert fake.acted == [("kill", 20)]
    assert body["data"]["items"] == [
        {"pid": 20, "image_name": "notepad.exe", "ok": True, "error": "",
         "exited": True}]


async def test_no_match_names_similar_processes(tmp_path, monkeypatch) -> None:
    server, fake = await _setup(tmp_path, monkeypatch)
    body = await _pm(server, "kill", image="notpad.exe")
    assert body["ok"] is False
    assert _err(body)["kind"] == "not_found", body
    assert "notepad.exe" in body["data"]["similar"]
    assert len(body["data"]["similar"]) <= 5
    assert fake.acted == []


async def test_several_matches_need_all_matches(tmp_path, monkeypatch) -> None:
    server, fake = await _setup(tmp_path, monkeypatch)
    body = await _pm(server, "kill", image="game")
    assert body["ok"] is False and fake.acted == [], body
    assert _err(body)["kind"] == "too_many_instances"
    assert "all_matches" in _err(body)["hint"]
    rows = body["data"]["candidates"]
    assert [(r["pid"], r["session_id"]) for r in rows] == [(10, 1), (11, 2)]
    assert all(r["start_time"].startswith("2022-") for r in rows), rows

    body = await _pm(server, "kill", image="game", all_matches=True)
    assert body["ok"] is True, body
    assert fake.acted == [("kill", 10), ("kill", 11)]   # not gamelauncher


async def test_one_failure_of_two_is_not_ok(tmp_path, monkeypatch) -> None:
    server, fake = await _setup(tmp_path, monkeypatch)
    fake.refuse[11] = "OpenProcess (5) Access is denied."
    body = await _pm(server, "kill", image="game", all_matches=True)
    assert body["ok"] is False
    assert "pid 11" in _err(body)["error"] and "1 of 2" in _err(body)["error"]
    rows = body["data"]["items"]
    assert [(r["pid"], r["ok"], r["exited"]) for r in rows] == [
        (10, True, True), (11, False, False)]


@pytest.mark.parametrize("args", [
    {}, {"pid": 20, "image": "notepad"}, {"image": r"C:\x\notepad.exe"},
    {"image": "note*"}, {"image": "   "},
])
async def test_bad_args(tmp_path, monkeypatch, args) -> None:
    server, fake = await _setup(tmp_path, monkeypatch)
    for verb in ("kill", "suspend", "resume"):
        body = await _pm(server, verb, **args)
        assert _err(body)["kind"] == "bad_arg", body
    assert fake.acted == []


@pytest.mark.parametrize("who,why", [
    ({"image": "lsass"}, "bugcheck"),
    ({"pid": 500}, "bugcheck"),
    ({"image": "Registry"}, "bugcheck"),
    ({"pid": 4}, "bugcheck"),
    ({"image": "csrss.exe"}, "bugcheck"),
    ({"image": "pry_agent"}, "connection"),
    ({"pid": 701}, "connection"),
])
@pytest.mark.parametrize("verb", ["kill", "suspend"])
async def test_protected_processes(
        tmp_path, monkeypatch, verb, who, why) -> None:
    server, fake = await _setup(tmp_path, monkeypatch)
    body = await _pm(server, verb, **who)
    assert body["ok"] is False and fake.acted == [], body
    assert _err(body)["kind"] == "not_allowed"
    assert why in _err(body)["error"] and "force=true" in _err(body)["hint"]

    body = await _pm(server, verb, force=True, **who)
    assert body["ok"] is True, body
    assert len(fake.acted) == 1


async def test_resume_needs_no_force(tmp_path, monkeypatch) -> None:
    server, fake = await _setup(tmp_path, monkeypatch)
    body = await _pm(server, "resume", image="lsass")
    assert body["ok"] is True, body
    assert fake.acted == [("resume", 500)]
    assert "exited" not in body["data"]["items"][0]


async def test_suspend_and_resume_by_name(tmp_path, monkeypatch) -> None:
    server, fake = await _setup(tmp_path, monkeypatch)
    for verb in ("suspend", "resume"):
        body = await _pm(server, verb, image="notepad")
        assert body["ok"] is True, body
    assert fake.acted == [("suspend", 20), ("resume", 20)]


@pytest.mark.parametrize("image,created,verb,ok", [
    ("svchost.exe", _T0 + 999, "kill", True),     # pid now someone else's
    ("notepad.exe", _T0 + 999, "kill", True),     # same name, new process
    ("svchost.exe", _T0 + 999, "suspend", False),
])
async def test_reused_pid_is_not_touched(
        tmp_path, monkeypatch, image, created, verb, ok) -> None:
    server, fake = await _setup(tmp_path, monkeypatch)

    def reuse(f: _Procs) -> None:
        if f.listings == 2:
            f.table = [r for r in f.table if r["pid"] != 20]
            f.table.append(_p(20, image, created=created))

    fake.on_listing = reuse
    body = await _pm(server, verb, image="notepad")
    assert fake.acted == [], fake.acted
    assert body["ok"] is ok, body
    row = body["data"]["items"][0]
    assert "not touched" in str(row)
    if verb == "kill":
        assert row["exited"] is True


async def test_kill_that_does_not_finish_says_so(tmp_path, monkeypatch) -> None:
    server, fake = await _setup(tmp_path, monkeypatch)
    fake.stuck.add(20)
    body = await _pm(server, "kill", pid=20)
    assert body["ok"] is True, body
    assert body["data"]["items"][0]["exited"] is False
    assert any("still" in w for w in body["warnings"]), body
    assert fake.listings > 3            # it did wait for the exit


async def test_kill_by_pid_reports_the_name(tmp_path, monkeypatch) -> None:
    server, fake = await _setup(tmp_path, monkeypatch)
    body = await _pm(server, "kill", pid=20)
    assert body["data"]["items"] == [
        {"pid": 20, "image_name": "notepad.exe", "ok": True, "error": "",
         "exited": True}]
    fake.refuse[9999] = "OpenProcess (87) The parameter is incorrect."
    body = await _pm(server, "kill", pid=9999)
    assert body["ok"] is False, body
    assert "exited" not in body["data"]["items"][0]


async def test_unlistable_processes_need_force(tmp_path, monkeypatch) -> None:
    server, fake = await _setup(tmp_path, monkeypatch)

    def boom(_f: _Procs) -> None:
        raise RuntimeError("enumeration broke")

    fake.on_listing = boom
    body = await _pm(server, "kill", pid=20)
    assert body["ok"] is False and fake.acted == []
    assert "force=true" in _err(body)["hint"], body
    body = await _pm(server, "kill", pid=20, force=True)
    assert body["ok"] is True, body
    assert fake.acted == [("kill", 20)]


async def test_wait_by_exact_image(tmp_path, monkeypatch) -> None:
    server, fake = await _setup(tmp_path, monkeypatch)

    def spawn(f: _Procs) -> None:
        if f.listings == 2:
            f.table.append(_p(40, "gamelauncher.exe"))
            f.table.append(_p(41, "game.exe"))

    fake.on_listing = spawn
    body = await _pm(server, "wait", image="Game", timeout_s=5)
    assert body["data"]["met"] is True, body
    assert [r["pid"] for r in body["data"]["new_processes"]] == [41]
    assert body["data"]["already_running"] == [10, 11]


@pytest.mark.parametrize("args", [
    {"image": "game", "pid": 10}, {"image": "game", "filter": "ga"},
    {"image": "ga*"},
])
async def test_wait_takes_one_selector(tmp_path, monkeypatch, args) -> None:
    server, _fake = await _setup(tmp_path, monkeypatch)
    body = await _pm(server, "wait", timeout_s=1, **args)
    assert _err(body)["kind"] == "bad_arg", body


async def test_help_says_how_to_start_a_program(tmp_path, monkeypatch) -> None:
    _ctx, server = await _server(tmp_path, monkeypatch, views=(), cls=_Procs)
    tool = await server.get_tool("process_manage")
    start = "exec_manage(action='run_detached')"
    assert start in tool.description
    body = await _call(server, "process_manage", action="actions")
    assert start in str(body["data"]["actions"])
