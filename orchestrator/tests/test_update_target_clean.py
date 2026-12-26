"""``update_target.py --clean``: what it keeps, and that quarantined files
survive the run that quarantined them.

It used to move the agent's token file into ``prev\\<ts>`` and delete that
folder in the same run, so the agent could not start again.
"""
from __future__ import annotations

import importlib.util
import re
from pathlib import Path

import pytest

_SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "update_target.py"
_spec = importlib.util.spec_from_file_location("update_target_clean", _SCRIPT)
ut = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ut)

ROOT = ut.REMOTE_DIR
PREV = ROOT + r"\prev"
_SC_QC = """[SC] QueryServiceConfig SUCCESS

SERVICE_NAME: PryAgent
        TYPE               : 10  WIN32_OWN_PROCESS
        BINARY_PATH_NAME   : "C:\\pry\\pry_agent.exe" --port 50074 \
--token-file "C:\\pry\\my secret.txt" --log C:\\pry\\custom.log
        DISPLAY_NAME       : Pry Agent
"""


class Target:
    """C:\\pry as cmd.exe would leave it: a set of paths."""

    def __init__(self, *names: str, refuse: str = "", locked: str = ""):
        self.paths = {f"{ROOT}\\{n}" for n in names} | {PREV}
        self.dirs = {PREV}
        self.refuse, self.locked = refuse, locked

    def names(self, folder: str = ROOT) -> set[str]:
        return {p[len(folder) + 1:] for p in self.paths
                if p.startswith(folder + "\\")
                and "\\" not in p[len(folder) + 1:]}

    async def file_list_dir(self, path: str) -> list[dict]:
        return [{"name": f"{path}\\{n}", "dir": f"{path}\\{n}" in self.dirs,
                 "mtime_unix": 1} for n in sorted(self.names(path))]

    async def run_shell(self, cmd: str, *_args) -> dict:
        if self.refuse and self.refuse in cmd:
            return {"exit_code": 1, "output": "Access is denied."}
        if cmd.startswith("sc.exe qc PryAgent"):
            return {"exit_code": 0, "output": _SC_QC}
        if cmd.startswith("sc.exe"):
            return {"exit_code": 1060, "output": "does not exist"}
        args = re.findall(r'"([^"]+)"', cmd)
        if cmd.startswith("mkdir"):
            self.paths.add(args[0])
            self.dirs.add(args[0])
        elif cmd.startswith("move"):
            if self.locked and args[0].endswith(self.locked):
                return {"exit_code": 0, "output": ""}  # said ok, did nothing
            self.paths.remove(args[0])
            self.paths.add(args[1] + args[0].rsplit("\\", 1)[-1])
        elif cmd.startswith(("rmdir", "del")):
            self.paths = {p for p in self.paths
                          if p != args[0] and not p.startswith(args[0] + "\\")}
        else:
            raise AssertionError(f"unexpected command: {cmd}")
        return {"exit_code": 0, "output": ""}


@pytest.fixture(autouse=True)
def _clock(monkeypatch):
    monkeypatch.setattr(ut.time, "time", lambda: 1700000000.0)


async def test_clean_keeps_what_the_agent_needs():
    needed = {"pry_agent.exe", "agent.token", "pry_agent.log", "logs",
              "symbols", ".pry_driver_autoload.marker",
              "my secret.txt", "custom.log"}  # the last two: from sc qc
    t = Target(*needed, "old_tool.exe", "notes.txt")
    assert await ut.sweep(t) == 0
    assert t.names() == needed | {"prev"}


async def test_quarantine_outlives_the_run_that_made_it():
    t = Target("a.txt", "b.txt", "prev\\1600000000",
               "prev\\1600000000\\older.txt", "prev\\pry_driver.5.sys")
    t.dirs.add(PREV + "\\1600000000")
    assert await ut.sweep(t) == 0
    assert t.names(PREV + "\\1700000000") == {"a.txt", "b.txt"}
    assert t.names(PREV) == {"1700000000", "pry_driver.5.sys"}


async def test_nothing_is_touched_without_a_quarantine_folder(capsys):
    t = Target("a.txt", "prev\\old.log", refuse="mkdir")
    before = set(t.paths)
    assert await ut.sweep(t) == 1
    assert t.paths == before
    assert "nothing was moved" in capsys.readouterr().out


async def test_a_move_that_did_not_happen_is_reported(capsys):
    t = Target("a.txt", "busy.dll", locked="busy.dll")
    assert await ut.sweep(t) == 1
    out = capsys.readouterr().out
    assert "quarantined 1 files" in out and "busy.dll  (NOT moved)" in out


async def test_unreadable_service_config_stops_everything(capsys):
    """Without it the operator's own token file cannot be told apart."""
    t = Target("my secret.txt", "a.txt", "prev\\old.log", refuse="sc.exe qc PryAgent")
    before = set(t.paths)
    assert await ut.sweep(t) == 1
    assert t.paths == before
    assert "Nothing was moved" in capsys.readouterr().out


async def test_failed_deletions_are_reported(capsys):
    t = Target("prev\\old.log", refuse="del /q")
    assert await ut.sweep(t) == 1
    assert "prev\\old.log  (NOT deleted)" in capsys.readouterr().out
