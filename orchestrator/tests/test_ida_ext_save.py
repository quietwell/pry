"""Saving inside the IDA backend.

The fakes carry only what the installed IDA 9.1 really has: ``save_database``
lives on ``ida_loader`` (``idapro`` has none) and returns False instead of
raising, and IDA answers on the main thread only. The previous code got all
three wrong, so nothing was ever saved.
"""
from __future__ import annotations

import asyncio
import importlib
import sys
import threading
import types
from pathlib import Path

import pytest

_ORCH_DIR = Path(__file__).resolve().parents[1]
if str(_ORCH_DIR) not in sys.path:
    sys.path.insert(0, str(_ORCH_DIR))


class _Ida:
    """One fake IDA: records saves, writes the file like the real one."""

    def __init__(self, monkeypatch) -> None:
        self.saves: list[tuple[str, int]] = []
        self.threads: list[threading.Thread] = []
        self.closed: list[bool] = []
        self.save_ok = True
        self.db_path = ""

        loader = types.ModuleType("ida_loader")
        loader.PATH_TYPE_IDB = 1
        loader.get_path = lambda _kind: self.db_path
        loader.save_database = self._save
        auto = types.ModuleType("ida_auto")
        auto.AU_NONE = 0
        auto.get_auto_state = self._state

        idapro = types.ModuleType("idapro")
        idapro.open_database = lambda path, run_auto_analysis=True: 0
        idapro.close_database = lambda save=True: self.closed.append(save)

        class _Tools:
            async def call_tool(self, name, *_a, **_kw):
                return name

        core = types.ModuleType("ida_pro_mcp.idalib_server")
        core.idapro = idapro
        core.mcp = types.SimpleNamespace(_tool_manager=_Tools())
        self.core = core
        pkg = types.ModuleType("ida_pro_mcp")
        pkg.idalib_server = core
        for name, mod in {"ida_loader": loader, "ida_auto": auto,
                          "ida_pro_mcp": pkg,
                          "ida_pro_mcp.idalib_server": core}.items():
            monkeypatch.setitem(sys.modules, name, mod)
        self.loader = loader

    def _state(self) -> int:
        self.threads.append(threading.current_thread())
        return 0

    def _save(self, outfile=None, flags=-1, root=None, attr=None) -> bool:
        self.threads.append(threading.current_thread())
        self.saves.append((outfile, flags))
        if self.save_ok:
            Path(outfile).write_bytes(b"IDA2")
        return self.save_ok


@pytest.fixture()
def rig(monkeypatch, tmp_path):
    ida = _Ida(monkeypatch)
    for name in [m for m in sys.modules if m.startswith("idalib_ext")]:
        monkeypatch.delitem(sys.modules, name)
    save = importlib.import_module("idalib_ext.save")
    save._record_input_path()
    ida.input = tmp_path / "drv.sys"
    ida.input.write_bytes(b"MZ")
    ida.db = str(ida.input) + ".i64"
    ida.save = save
    yield ida
    for name in [m for m in sys.modules if m.startswith("idalib_ext")]:
        sys.modules.pop(name, None)


def _open(rig, path=None) -> None:
    rig.core.idapro.open_database(str(path or rig.input))


def test_idb_save_writes_next_to_the_input(rig):
    _open(rig)
    out = rig.save.idb_save("checkpoint")
    assert out["ok"] is True and out["target"] == rig.db
    assert out["bytes"] == 4 and Path(rig.db).read_bytes() == b"IDA2"
    assert rig.save._DIRTY is False


def test_a_refused_save_is_not_a_success(rig):
    _open(rig)
    rig.save_ok = False
    out = rig.save.idb_save()
    assert out["ok"] is False and "could not write" in out["error"]
    assert rig.save._DIRTY is True and rig.save._LAST_SAVE["ok"] is False


def test_guard_never_overwrites_the_input(rig):
    _open(rig)
    rig.save._patch_safe_save()
    for target in (str(rig.input), str(rig.input).upper(), None, "notes.txt"):
        rig.loader.save_database(target, 0)
    assert {t for t, _flags in rig.saves} == {rig.db}
    assert rig.input.read_bytes() == b"MZ"


def test_opening_a_database_saves_back_into_it(rig, tmp_path):
    db = tmp_path / "work.i64"
    db.write_bytes(b"old")
    rig.db_path = str(db)
    _open(rig, db)
    assert rig.save._RESTORED is True
    assert rig.save.idb_save()["target"] == str(db)


@pytest.mark.parametrize("left_behind", ["", ".i64", ".id0"])
def test_restored_means_a_database_was_there(rig, left_behind):
    if left_behind:
        Path(str(rig.input) + left_behind).write_bytes(b"x")
    _open(rig)
    assert rig.save._RESTORED is bool(left_behind)


def test_shutdown_saves_then_closes_once(rig):
    _open(rig)
    out = rig.save.idb_shutdown(save=True)
    assert out["saved"] is True and rig.closed == [False]
    assert rig.save.idb_shutdown(save=True) is out  # late retry
    assert len(rig.saves) == 1 and rig.closed == [False]


def test_shutdown_keeps_the_database_when_saving_fails(rig):
    _open(rig)
    rig.save_ok = False
    out = rig.save.idb_shutdown(save=True)
    assert out["ok"] is False and out["saved"] is False and rig.closed == []
    assert rig.save.idb_shutdown(save=False)["saved"] is False
    assert rig.closed == [False]


async def test_only_changing_tools_mark_the_database(rig):
    rig.save._track_changes()
    call = rig.core.mcp._tool_manager.call_tool
    rig.save._DIRTY = False
    for name in ("get_metadata", "decompile_function", "ida_status"):
        assert await call(name, {}) == name
    assert rig.save._DIRTY is False
    await call("rename_function", {})
    assert rig.save._DIRTY is True


async def test_autosave_runs_on_the_main_thread_and_survives_a_failure(
        rig, monkeypatch):
    _open(rig)
    monkeypatch.setenv("PRY_IDA_SAVE_EVERY_S", "0.02")
    rig.save_ok = False

    async def serve(*_args) -> str:
        async def until(ready) -> None:
            while not ready():
                await asyncio.sleep(0.01)
        await asyncio.wait_for(until(lambda: len(rig.saves) >= 2), 5)
        rig.save_ok = True
        await asyncio.wait_for(until(lambda: not rig.save._DIRTY), 5)
        done = len(rig.saves)
        await asyncio.sleep(0.1)  # nothing changed since: no more saves
        assert len(rig.saves) == done
        return "served"

    rig.core.mcp.run_sse_async = serve
    rig.save._install_periodic_saver()
    assert await rig.core.mcp.run_sse_async(None) == "served"
    assert set(rig.threads) == {threading.main_thread()}
    assert Path(rig.db).read_bytes() == b"IDA2"


def test_a_copy_elsewhere_is_no_checkpoint(rig, tmp_path):
    """After a crash IDA starts from <input>.i64, not from the copy."""
    save = rig.save
    _open(rig)
    save._DIRTY = True
    assert save.idb_save(target=str(tmp_path / "backup.i64"))["ok"] is True
    assert save._DIRTY is True
    save._autosave_tick()
    assert save._DIRTY is False
    assert [p for p, _ in rig.saves] == [str(tmp_path / "backup.i64"), rig.db]


@pytest.mark.parametrize("works_at, code, tries", [(1, 0, 1), (3, 0, 3), (99, 1, 5)])
async def test_leaves_when_the_shim_is_gone(rig, monkeypatch, works_at, code, tries):
    save = rig.save
    polls = iter([True, True, False])
    attempts: list[bool] = []

    def shutdown(do_save):
        attempts.append(do_save)
        return {"ok": len(attempts) >= works_at, "error": "disk full"}

    class Exit(Exception):
        pass

    def leave(rc):
        raise Exit(rc)

    monkeypatch.setattr(save, "_SHIM_POLL_S", 0)
    monkeypatch.setattr(save, "idb_shutdown", shutdown)
    monkeypatch.setattr(save.os, "_exit", leave)
    with pytest.raises(Exit) as exc:
        await save._leave_with_shim(lambda: next(polls))
    assert exc.value.args == (code,) and attempts == [True] * tries


def test_shim_watch_follows_the_process_not_its_pid(rig, monkeypatch):
    import subprocess
    monkeypatch.delenv("PRY_IDA_SHIM_PID", raising=False)
    assert rig.save._shim_watch() is None       # started by hand
    child = subprocess.Popen([sys.executable, "-c", "input()"],
                             stdin=subprocess.PIPE)
    try:
        monkeypatch.setenv("PRY_IDA_SHIM_PID", str(child.pid))
        alive = rig.save._shim_watch()
        assert alive() is True
    finally:
        child.communicate(b"\n")
    assert alive() is False
