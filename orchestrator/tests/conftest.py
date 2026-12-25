"""Suite-wide fixtures.

Endpoint self-heal (``pry.endpoint_hints``) has two background behaviors
that must never fire by accident in unit tests:

* hostname-based endpoint discovery would call the real OS resolver when a
  fake connect fails;
* the per-view link watcher would poll fake clients from a background task.

Both are on in production and off here; the tests that exercise them turn
them on explicitly (and patch the resolver).

No test may write below the real ``~/.pry``, where the user's own pry keeps
its state: see ``_pry_home_in_tmp`` and ``_guard_real_pry``.
"""
from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

import pytest


@pytest.fixture(autouse=True)
def _endpoint_heal_off_by_default(monkeypatch):
    monkeypatch.setenv("PRY_NAME_RESOLVE", "0")
    monkeypatch.setenv("PRY_LINK_HEAL", "0")
    yield


@pytest.fixture(autouse=True, scope="session")
def _temp_files_in_tmp(tmp_path_factory):
    """What the code under test leaves in the temp folder goes away with
    pytest's own files instead of piling up in the real one."""
    previous = tempfile.tempdir
    tempfile.tempdir = str(tmp_path_factory.mktemp("temp"))
    yield
    tempfile.tempdir = previous


@pytest.fixture(autouse=True, scope="session")
def _pry_home_in_tmp(tmp_path_factory):
    """Keep what pry stores in the home folder out of the real ~/.pry.

    Every Session() opens a per-process audit directory; without this the
    suite left one real directory per run (tens of thousands on the dev
    host). An IDA or Ghidra bridge writes down which databases are open, and
    one that a test made replaced the user's list with its own."""
    from pry import pdb_layout_cache
    home = tmp_path_factory.mktemp("pry_home")
    with pytest.MonkeyPatch.context() as patch:
        patch.setenv("PRY_AUDIT_BASE_DIR", str(home / "audit"))
        patch.setenv("PRY_SCRATCHPAD_DIR", str(home / "scratchpad"))
        patch.setenv("PRY_IDA_MANIFEST", str(home / "ida_sessions.json"))
        patch.setenv("PRY_GHIDRA_MANIFEST", str(home / "ghidra_sessions.json"))
        patch.setattr(pdb_layout_cache, "CACHE_DIR", home / "pdb_layouts")
        yield


# ------------------------------------------------- the real ~/.pry is guarded ----

_REAL_PRY = os.path.normcase(Path.home() / ".pry")     # before any test can patch it
_WRITING = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND
# audit event -> which of its arguments are paths that it changes
_CHANGES = {"os.mkdir": (0,), "os.remove": (0,), "os.rmdir": (0,), "os.truncate": (0,),
            "os.utime": (0,), "os.chmod": (0,), "os.rename": (0, 1), "os.link": (1,),
            "os.symlink": (1,), "shutil.copyfile": (1,), "sqlite3.connect": (0,)}
_blocked: list[str] = []


def _guard_real_pry(event: str, args: tuple) -> None:
    """Refuse to change anything below the real ~/.pry, and remember it: much
    of the code under test goes on after an OSError."""
    if event == "open":
        paths = args[:1] if isinstance(args[2], int) and args[2] & _WRITING else ()
    elif event in _CHANGES:
        paths = [args[i] for i in _CHANGES[event]]
    else:
        return
    for path in paths:
        if not isinstance(path, (str, bytes, os.PathLike)):
            continue                                   # an open file's number
        full = os.path.normcase(os.path.abspath(os.fsdecode(path))).removeprefix("\\\\?\\")
        if full == _REAL_PRY or full.startswith(_REAL_PRY + os.sep):
            _blocked.append(f"{event} {full}")
            raise PermissionError(f"a test must not write below ~/.pry: {full}")


sys.addaudithook(_guard_real_pry)


@pytest.fixture(autouse=True)
def _real_pry_is_left_alone():
    """Fails the test that tried to write there, or during which something
    else of this process did. Child processes only get the redirection above."""
    yield
    tried = _blocked[:]
    _blocked.clear()
    assert not tried, f"writes below the real ~/.pry, all refused: {tried}"
