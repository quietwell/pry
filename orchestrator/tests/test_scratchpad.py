"""The scratchpad folder: what is kept there, and when it goes away."""
from __future__ import annotations

import importlib
import os
import tempfile
import time
from pathlib import Path

import pytest

from pry.config import PryConfig
from pry.ghidra_bridge import GhidraConfigLite
from pry.ida_bridge import IdaConfigLite
from pry.mcp import _scratchpad as store

HOUR = 3600.0


def _aged(folder, text: str, hours: float):
    path = store.keep(folder, text.encode(), ".ps1", keep_hours=0, max_mb=0)
    then = time.time() - hours * HOUR
    os.utime(path, (then, then))
    return path


def test_the_same_script_is_one_file_and_counts_as_used_again(tmp_path):
    first = _aged(tmp_path, "whoami", hours=47)
    again = store.keep(tmp_path, b"whoami", ".ps1", keep_hours=48, max_mb=1)
    assert again == first
    assert time.time() - first.stat().st_mtime < HOUR
    assert first.read_bytes() == b"whoami"
    assert store.keep(tmp_path, b"whoami", ".cmd", keep_hours=48, max_mb=1) != first


def test_an_edited_copy_is_not_overwritten(tmp_path):
    path = _aged(tmp_path, "whoami", hours=1)
    path.write_text("whoami /all")
    again = store.keep(tmp_path, b"whoami", ".ps1", keep_hours=48, max_mb=1)
    assert again.read_bytes() == b"whoami"
    assert path.read_text() == "whoami /all"


def test_unused_scripts_go_after_the_limit(tmp_path):
    old, recent = _aged(tmp_path, "old", hours=49), _aged(tmp_path, "recent", hours=47)
    store.prune(tmp_path, keep_hours=48, max_mb=1)
    assert (old.exists(), recent.exists()) == (False, True)


def test_the_oldest_go_first_when_the_folder_is_too_big(tmp_path):
    third = "x" * (400 << 10)
    a, b, c = (_aged(tmp_path, name + third, hours) for name, hours in
               (("a", 3), ("b", 1), ("c", 2)))
    store.prune(tmp_path, keep_hours=48, max_mb=1)
    assert (a.exists(), c.exists(), b.exists()) == (False, True, True)


def test_the_script_about_to_run_stays_even_when_it_is_over_the_limit(tmp_path):
    big = store.keep(tmp_path, b"x" * (2 << 20), ".ps1", keep_hours=48, max_mb=1)
    assert big.exists()


def test_zero_switches_a_limit_off(tmp_path):
    old = _aged(tmp_path, "x" * (2 << 20), hours=1000)
    store.prune(tmp_path, keep_hours=0, max_mb=0)
    assert old.exists()


def test_files_of_others_are_left_alone(tmp_path):
    then = time.time() - 1000 * HOUR
    logs = {"pry_idalib_tcpip.log", "pry_idalib_tcpip.log.1", "pry_pyghidra_backend.log",
            "pry_ghidra_shim_env_12.txt"}
    others = {"deploy.ps1", "notes.txt", "pry_agent.exe"}
    for name in logs | others:
        (tmp_path / name).write_text("important")
        os.utime(tmp_path / name, (then, then))
    store.prune(tmp_path, keep_hours=48, max_mb=1)
    assert {p.name for p in tmp_path.iterdir()} == others


@pytest.mark.parametrize("shim", ["idalib_shim", "ghidra_shim"])
def test_the_helpers_log_into_the_scratchpad(tmp_path, monkeypatch, shim):
    logging = importlib.import_module(f"{shim}.logging")
    monkeypatch.setenv("PRY_SCRATCHPAD_DIR", str(tmp_path / "pad"))
    assert logging.scratch_dir() == tmp_path / "pad" and (tmp_path / "pad").is_dir()
    monkeypatch.delenv("PRY_SCRATCHPAD_DIR")
    assert logging.scratch_dir() == Path(tempfile.gettempdir())


def test_both_bridges_name_the_scratchpad_to_their_helper(monkeypatch, tmp_path):
    cfg = PryConfig()
    monkeypatch.setenv("PRY_SCRATCHPAD_DIR", str(tmp_path))
    for lite in (IdaConfigLite.from_config(cfg.ida, cfg),
                 GhidraConfigLite.from_config(cfg.ghidra, cfg)):
        assert lite.scratchpad_dir == str(tmp_path)


def test_a_missing_folder_is_nothing_to_prune(tmp_path):
    store.prune(tmp_path / "none", keep_hours=48, max_mb=1)


def test_a_kept_script_is_reused_by_name_and_counts_as_used(tmp_path):
    for by_path in (False, True):
        kept = _aged(tmp_path, "whoami", hours=47)
        assert store.reuse(str(kept) if by_path else kept.name, tmp_path) == str(kept)
        assert time.time() - kept.stat().st_mtime < HOUR
    (tmp_path / "deploy.ps1").write_text("x")
    for other in ("deploy.ps1", "0123456789ab.ps1", f"../{kept.name}"):
        assert store.reuse(other, tmp_path) == other
