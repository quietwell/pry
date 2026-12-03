"""Focused regression tests for the hardened driver swap in
``scripts/update_target.py``.

The script is not a package module — it is loaded from the repo root with
importlib (same pattern as test_driver_trace_scan.py). Every target call goes
through ``FakeClient``, a tiny in-memory model of C:\\pry: no network, no
target. The tests pin two failure modes seen in service-path testing:

* ``if not exist ... mkdir ... & move ...`` silently skips the backup move
  when prev\\ already exists while ERRORLEVEL stays 0 — the swap must NOT
  promote in that case (and must detect it via the pre-swap sha).
* shell results carry combined text in ``output``; ``stdout``/``stderr`` reads
  are blind.
"""

from __future__ import annotations

import hashlib
import importlib.util
import re
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[2]
_SCRIPT = _ROOT / "scripts" / "update_target.py"

_spec = importlib.util.spec_from_file_location("update_target_under_test", _SCRIPT)
ut = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ut)

EXE = ut.COMPONENTS["driver"]["exe"]
STAGED = EXE + ".new"
PREV = ut.REMOTE_DIR + "\\prev"


def _make_src(tmp_path: Path) -> Path:
    src = tmp_path / "pry_driver.sys"
    src.write_bytes(b"new driver build " * 64)
    return src


class FakeClient:
    """In-memory stand-in for AgentClient's file/shell/driver surface.

    ``fail`` names operations that return a nonzero exit code / not-ok status
    ("mkdir", "backup", "promote"). ``backup_mode`` models the backup move:
    "ok" moves the file, "skip" returns exit 0 without moving anything (the
    observed cmd-parsing bug), "corrupt" moves it but stores wrong bytes.
    """

    def __init__(self, *, live_sha: str = "a" * 64, fail: set[str] | None = None,
                 backup_mode: str = "ok", exerciser_out: str = "PASS",
                 load_ok: bool = True, restore_corrupt: bool = False,
                 driver_state: str = "DRIVER_ABSENT"):
        self.files: dict[str, str] = {EXE: live_sha}
        self.live_sha = live_sha
        self.fail = fail or set()
        self.backup_mode = backup_mode
        self.exerciser_out = exerciser_out
        self.load_ok = load_ok
        self.restore_corrupt = restore_corrupt
        self.driver_state = driver_state
        self.log: list[str] = []
        self.promotions = 0

    # ---- AgentClient surface ------------------------------------------
    async def file_upload(self, local: str, staged: str) -> dict:
        data = Path(local).read_bytes()
        sha = hashlib.sha256(data).hexdigest()
        self.files[staged] = sha
        self.log.append("upload")
        return {"ok": True, "sha256": sha,
                "bytes_written": len(data), "local_bytes": len(data)}

    async def file_hash(self, path: str) -> dict:
        self.log.append(f"hash:{path}")
        return {"sha256": self.files.get(path, "")}

    async def status(self) -> dict:
        return {"ok": True, "driver_state": self.driver_state,
                "driver_version": "t", "driver_abi_version": "",
                "agent_abi_version": ""}

    async def driver_unload(self, delete_service: bool = False) -> dict:
        self.log.append("unload")
        self.driver_state = "DRIVER_ABSENT"
        return {"ok": True}

    async def driver_load(self, method: str = "") -> dict:
        self.log.append("load")
        self.driver_state = "DRIVER_SERVICE" if self.load_ok else "DRIVER_ABSENT"
        return {"ok": True} if self.load_ok else {"ok": False,
                                                 "error": "service refused to start"}

    async def run_shell(self, cmd: str, shell: str = "cmd", workdir: str = "",
                        timeout_ms: int = 0) -> dict:
        if "drv_exerciser.exe ping" in cmd:
            self.log.append("exerciser")
            return {"exit_code": 0, "output": self.exerciser_out}
        if cmd.lstrip().startswith("del /q"):
            m = re.search(r'"([^"]+)"', cmd)
            if m:
                self.files.pop(m.group(1), None)
            self.log.append("del")
            return {"exit_code": 0, "output": ""}
        if "mkdir" in cmd:
            self.log.append("mkdir")
            return {"exit_code": 1 if "mkdir" in self.fail else 0, "output": ""}
        m = re.search(r'\b(move|copy) /y "([^"]+)" "([^"]+)"', cmd)
        if m:
            return self._transfer(m.group(1), m.group(2), m.group(3))
        return {"exit_code": 0, "output": ""}

    def _transfer(self, op: str, src: str, dst: str) -> dict:
        if ".failed." in dst:                       # rollback quarantine
            self.log.append("quarantine")
            self.files[dst] = self.files.pop(src, "")
            return {"exit_code": 0, "output": ""}
        if src == EXE and dst != STAGED:            # backup of the live driver
            self.log.append("backup")
            if "backup" in self.fail:
                return {"exit_code": 1,
                        "output": "The system cannot find the file specified."}
            if self.backup_mode == "skip":
                # reported success but the move never ran (the observed bug)
                return {"exit_code": 0, "output": ""}
            sha = self.files.pop(src, "")
            self.files[dst] = "c" * 64 if self.backup_mode == "corrupt" else sha
            return {"exit_code": 0, "output": ""}
        if src == STAGED and dst == EXE:            # promotion
            self.log.append("promote")
            self.promotions += 1
            if "promote" in self.fail:
                return {"exit_code": 1, "output": "Access is denied."}
            self.files[dst] = self.files.pop(src, "")
            return {"exit_code": 0, "output": ""}
        if dst == EXE:                              # restore
            self.log.append("restore")
            sha = self.files.get(src, "")
            if self.restore_corrupt:
                sha = "d" * 64
            if op == "move":
                self.files.pop(src, None)
            self.files[dst] = sha
            return {"exit_code": 0, "output": ""}
        return {"exit_code": 0, "output": ""}


# ---------------------------------------------------------------- _shell_output


def test_shell_output_reads_every_result_shape() -> None:
    assert ut._shell_output({"output": "abc"}) == "abc"
    assert ut._shell_output({"stdout": "a", "stderr": "b"}) == "ab"
    # both shapes at once must not double-print the same text
    assert ut._shell_output({"output": "ab", "stdout": "a", "stderr": "b"}) == "ab"
    assert ut._shell_output({}) == ""
    assert ut._shell_output({"output": None, "stderr": "e"}) == "e"


async def test_shell_ok_failure_diagnostic_sees_output(capsys) -> None:
    class C:
        async def run_shell(self, *a, **k):
            return {"exit_code": 1, "output": "ACCESS IS DENIED."}

    ok = await ut._shell_ok(C(), "move /y a b", "backup of the live driver")
    assert ok is False
    assert "ACCESS IS DENIED." in capsys.readouterr().out


async def test_shell_ok_exit_code_still_gates(capsys) -> None:
    class C:
        async def run_shell(self, *a, **k):
            # scary text, but exit 0 — the exit code is the gate
            return {"exit_code": 0, "output": "moved 1 file(s) FAIL-ish text"}

    assert await ut._shell_ok(C(), "move /y a b", "op") is True
    assert capsys.readouterr().out == ""


# ------------------------------------------------------- swap_driver ordering


async def test_happy_path_backup_proven_before_promote(tmp_path, capsys) -> None:
    src = _make_src(tmp_path)
    c = FakeClient()
    rc = await ut.swap_driver(c, src)
    out = capsys.readouterr().out
    assert rc == 0
    assert c.promotions == 1
    # the backup's sha is read (and matched) strictly before the promote move
    proof = next(i for i, e in enumerate(c.log)
                 if e.startswith("hash:") and PREV in e)
    assert proof < c.log.index("promote")
    assert "previous build kept" in out
    assert c.files[EXE] == ut.local_sha256(src)


async def test_prev_dir_creation_failure_aborts_before_promotion(tmp_path, capsys) -> None:
    src = _make_src(tmp_path)
    c = FakeClient(fail={"mkdir"})
    rc = await ut.swap_driver(c, src)
    out = capsys.readouterr().out
    assert rc == 1
    assert c.promotions == 0
    assert "promote" not in c.log
    assert "previous build kept" not in out
    assert c.files[EXE] == c.live_sha          # live driver untouched
    assert c.files.get(STAGED)                 # build still staged


async def test_backup_move_failure_aborts_before_promotion(tmp_path, capsys) -> None:
    src = _make_src(tmp_path)
    c = FakeClient(fail={"backup"})
    rc = await ut.swap_driver(c, src)
    out = capsys.readouterr().out
    assert rc == 1
    assert c.promotions == 0
    assert "promote" not in c.log
    assert "previous build kept" not in out
    assert c.files[EXE] == c.live_sha
    assert c.files.get(STAGED)


async def test_silent_backup_skip_detected_before_promotion(tmp_path, capsys) -> None:
    """The observed bug: the backup move silently never runs but reports
    success. The pre-swap sha check must catch it and stop the promotion."""
    src = _make_src(tmp_path)
    c = FakeClient(backup_mode="skip")
    rc = await ut.swap_driver(c, src)
    out = capsys.readouterr().out
    assert rc == 1
    assert c.promotions == 0
    assert "promote" not in c.log
    assert "previous build kept" not in out
    assert c.files[EXE] == c.live_sha          # nothing was swapped
    assert c.files.get(STAGED)


async def test_backup_hash_mismatch_aborts_before_promotion(tmp_path, capsys) -> None:
    src = _make_src(tmp_path)
    c = FakeClient(backup_mode="corrupt")
    rc = await ut.swap_driver(c, src)
    out = capsys.readouterr().out
    assert rc == 1
    assert c.promotions == 0
    assert "promote" not in c.log
    assert "previous build kept" not in out
    assert EXE in c.files                     # live path not left empty


async def test_exerciser_fail_text_in_output_fails_swap(tmp_path, capsys) -> None:
    """run_shell returns combined text in `output`; the FAIL scan must see it."""
    src = _make_src(tmp_path)
    c = FakeClient(exerciser_out="probe 2 FAIL: ioctl 0x222000 returned 5")
    rc = await ut.swap_driver(c, src)
    out = capsys.readouterr().out
    assert rc == 1
    assert "probe 2 FAIL" in out


async def test_load_failure_rolls_back_and_verifies_restored_bytes(tmp_path, capsys) -> None:
    src = _make_src(tmp_path)
    c = FakeClient(load_ok=False)
    rc = await ut.swap_driver(c, src)
    out = capsys.readouterr().out
    assert rc == 1
    assert c.promotions == 1
    assert "ROLLBACK" in out
    assert "restore" in c.log
    assert c.files[EXE] == c.live_sha         # proven backup bytes are back
    # the restored file is hashed after the restore, before the reload
    ri = c.log.index("restore")
    assert any(e == f"hash:{EXE}" for e in c.log[ri:])
    assert c.log.index("restore") < c.log.index("load", c.log.index("load") + 1)


async def test_rollback_detects_bad_restored_bytes(tmp_path, capsys) -> None:
    src = _make_src(tmp_path)
    c = FakeClient(load_ok=False, restore_corrupt=True)
    rc = await ut.swap_driver(c, src)
    out = capsys.readouterr().out
    assert rc == 1
    assert "is not the backed-up build" in out
