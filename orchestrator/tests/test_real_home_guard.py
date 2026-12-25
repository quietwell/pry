"""The guard of ``conftest.py``: no test writes below the user's real ~/.pry.

It is tried out in a pytest of its own, for which ``real`` is a made-up home."""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from pry import audit, pdb_layout_cache
from pry.ghidra_bridge import config as ghidra
from pry.ida_bridge import config as ida

TRIES = '''
import os, shutil, sqlite3
from pathlib import Path
import pytest
PRY = Path.home() / ".pry"

def swallowed(work):
    try:
        work()
    except OSError:
        pass

@pytest.mark.parametrize("work", [
    lambda: (PRY / "new.json").write_text("x"),
    lambda: (PRY / "kept.json").open("a"),
    lambda: (PRY / "kept.json").open("r+"),
    lambda: os.open(PRY / "new", os.O_CREAT | os.O_WRONLY),
    lambda: (PRY / "sub" / "folder").mkdir(parents=True),
    lambda: (PRY / "kept.json").unlink(),
    lambda: os.replace(PRY / "kept.json", PRY.parent / "taken.json"),
    lambda: os.replace(PRY.parent / "other.json", PRY / "kept.json"),
    lambda: shutil.copyfile(PRY.parent / "other.json", PRY / "new.json"),
    lambda: sqlite3.connect(PRY / "new.db"),
    lambda: open("\\\\\\\\?\\\\" + str(PRY / "new.json"), "w"),
    lambda: open(str(PRY.parent / "x" / ".." / ".PRY" / "new.json"), "w"),
])
def test_bad(work):
    swallowed(work)

def test_good(tmp_path):
    assert (PRY / "kept.json").read_text() == "mine"
    (PRY.parent / ".pryx").write_text("a neighbour")
    (tmp_path / ".pry").mkdir()
    (tmp_path / ".pry" / "x").write_text("y")
'''


@pytest.mark.skipif(os.name != "nt", reason="uses the way Windows writes paths")
def test_a_write_fails_the_test_and_does_not_happen(tmp_path):
    home, tests = tmp_path / "home", tmp_path / "tests"
    (home / ".pry").mkdir(parents=True)
    tests.mkdir()
    (home / ".pry" / "kept.json").write_text("mine")
    (home / "other.json").write_text("other")
    (tests / "conftest.py").write_bytes((Path(__file__).parent / "conftest.py").read_bytes())
    (tests / "test_tries.py").write_text(TRIES)
    (tests / "pytest.ini").write_text("[pytest]\n")
    done = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "--tb=line",
         f"--basetemp={tmp_path / 'inner'}", str(tests)], cwd=tests, text=True,
        capture_output=True, timeout=120,
        env={**os.environ, "USERPROFILE": str(home), "PYTHONPATH": os.pathsep.join(sys.path)})
    assert "13 passed, 12 errors" in done.stdout, done.stdout + done.stderr
    assert done.stdout.count("writes below the real ~/.pry, all refused") >= 12
    assert [p.name for p in (home / ".pry").iterdir()] == ["kept.json"]
    assert (home / ".pry" / "kept.json").read_text() == "mine"


def test_everything_pry_keeps_at_home_is_elsewhere(tmp_path):
    """Here and in a child process."""
    ours = [audit.default_base(),
            ida._default_manifest_path(), ghidra._default_manifest_path(),
            pdb_layout_cache.CACHE_DIR]
    child = subprocess.run(
        [sys.executable, "-c", "import json;"
         "from pry.ida_bridge import config as i; from pry.ghidra_bridge import config as g;"
         "print(json.dumps([str(c._default_manifest_path()) for c in (i, g)]))"],
        capture_output=True, text=True, check=True, timeout=60)
    real = Path.home() / ".pry"
    for path in [*ours, *map(Path, json.loads(child.stdout))]:
        assert not Path(path).is_relative_to(real), path
