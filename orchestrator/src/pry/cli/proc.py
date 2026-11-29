"""Find, start and stop the orchestrator process (Windows-first).

No psutil: ``netstat -ano`` finds the listener, ``tasklist`` / CIM give
its image and command line, ``taskkill`` stops it and ``sc.exe`` drives
the optional ``PryOrchestrator`` service. Every subprocess call is
wrapped so a missing tool degrades to "unknown" instead of a traceback.
"""

from __future__ import annotations

import csv
import io
import os
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path

SERVICE_NAME = "PryOrchestrator"
LOGON_TASK = "Pry Orchestrator"

#: images a pry orchestrator runs as (uv's pry-server.exe trampoline
#: starts python.exe, which is what owns the socket)
PRY_IMAGES = {"python.exe", "pythonw.exe", "pry-server.exe", "pry.exe"}

def _run(argv: list[str], timeout: float = 15) -> subprocess.CompletedProcess[str]:
    return subprocess.run(argv, capture_output=True, text=True, timeout=timeout,
                          encoding="utf-8", errors="replace")


def run(argv: list[str]) -> subprocess.CompletedProcess[str] | None:
    """Run a helper tool; None when it is missing or hangs."""
    try:
        return _run(argv)
    except (OSError, subprocess.SubprocessError):
        return None


# ------------------------------------------------------------ the listener


def parse_netstat_listeners(text: str, port: int) -> list[int]:
    """PIDs listening on ``port`` in ``netstat -ano -p tcp`` output."""
    pids: list[int] = []
    for line in text.splitlines():
        parts = line.split()
        if (len(parts) >= 5 and parts[0].upper() == "TCP"
                and parts[3].upper() == "LISTENING"
                and parts[1].rsplit(":", 1)[-1] == str(port)):
            try:
                pid = int(parts[4])
            except ValueError:
                continue
            if pid not in pids:
                pids.append(pid)
    return pids


def listener_pid(port: int) -> int | None:
    r = run(["netstat", "-ano", "-p", "tcp"])
    if r is None or r.returncode != 0:
        return None
    pids = parse_netstat_listeners(r.stdout, port)
    return pids[0] if pids else None


@dataclass
class ProcInfo:
    pid: int
    image: str | None
    cmdline: str | None

    @property
    def looks_like_pry(self) -> bool | None:
        """True/False when we could tell, None when we couldn't."""
        if self.cmdline:
            low = self.cmdline.lower()
            return "pry.server" in low or "pry-server" in low or "pry.cli" in low \
                or "pry.exe" in low
        if self.image:
            return self.image.lower() in PRY_IMAGES or None
        return None


def proc_info(pid: int) -> ProcInfo:
    image: str | None = None
    r = run(["tasklist", "/FI", f"PID eq {pid}", "/FO", "CSV", "/NH"])
    if r is not None and r.returncode == 0:
        for row in csv.reader(io.StringIO(r.stdout)):
            if len(row) >= 2 and row[1].strip() == str(pid):
                image = row[0]
                break
    cmdline: str | None = None
    r = run(["powershell", "-NoProfile", "-NonInteractive", "-Command",
             f"(Get-CimInstance Win32_Process -Filter 'ProcessId={pid}')"
             ".CommandLine"])
    if r is not None and r.returncode == 0 and r.stdout.strip():
        cmdline = r.stdout.strip()
    return ProcInfo(pid, image, cmdline)


def kill_tree(pid: int) -> tuple[bool, str]:
    r = run(["taskkill", "/PID", str(pid), "/T", "/F"])
    if r is None:
        return False, "taskkill not available"
    return r.returncode == 0, (r.stdout + r.stderr).strip()


def wait_port(port: int, *, free: bool, timeout_s: float) -> bool:
    deadline = time.monotonic() + timeout_s
    while True:
        busy = listener_pid(port) is not None
        if busy != free:
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.25)


# ------------------------------------------------------- service / logon task


@dataclass
class ServiceState:
    installed: bool
    state: str | None            # RUNNING | STOPPED | START_PENDING ...


def parse_sc_query(text: str) -> str | None:
    for line in text.splitlines():
        if "STATE" in line and ":" in line:
            # "        STATE              : 4  RUNNING"
            tail = line.split(":", 1)[1].split()
            return tail[1] if len(tail) >= 2 else None
    return None


def service_state() -> ServiceState:
    if sys.platform != "win32":
        return ServiceState(False, None)
    r = run(["sc.exe", "query", SERVICE_NAME])
    if r is None or r.returncode != 0:
        return ServiceState(False, None)       # 1060: not installed
    return ServiceState(True, parse_sc_query(r.stdout))


def service_control(verb: str) -> tuple[bool, str]:
    r = run(["sc.exe", verb, SERVICE_NAME])
    if r is None:
        return False, "sc.exe not available"
    out = (r.stdout + r.stderr).strip()
    if r.returncode == 5 or "Access is denied" in out:
        return False, ("access denied: controlling the service needs an "
                       "elevated prompt")
    return r.returncode == 0, out


def logon_task_installed() -> bool:
    if sys.platform != "win32":
        return False
    r = run(["schtasks", "/Query", "/TN", LOGON_TASK])
    return r is not None and r.returncode == 0


# ---------------------------------------------------------------- starting


def _open_log(path: Path) -> io.BufferedWriter:
    """Truncate, so the log holds this run only (as Start-Process -Redirect
    does); append when another process still holds the file open."""
    try:
        return open(path, "wb")
    except OSError:
        return open(path, "ab")


def spawn_detached(argv: list[str], cwd: Path, stdout: Path, stderr: Path
                   ) -> subprocess.Popen[bytes]:
    """Start ``argv`` with no console, outliving this process."""
    flags = 0
    if sys.platform == "win32":
        flags = (subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP
                 | subprocess.CREATE_NO_WINDOW)
    out = _open_log(stdout)
    err = _open_log(stderr)
    try:
        return subprocess.Popen(
            argv, cwd=cwd, stdout=out, stderr=err, stdin=subprocess.DEVNULL,
            creationflags=flags, close_fds=True,
            start_new_session=sys.platform != "win32",
            env={**os.environ, "PYTHONUNBUFFERED": "1"})
    finally:
        out.close()
        err.close()
