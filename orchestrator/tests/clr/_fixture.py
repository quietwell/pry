"""Starts the .NET test program of ``clrhost/fixture`` and always ends it.

Build it with ``scripts/build_clr_fixture.ps1``. In a test module::

    from ._fixture import VARIANTS, start_target, target    # pytest finds them by name

    def test_x(target): ...                  # one process per variant and test module
    def test_y(start_target): t = start_target("net48-x64", "--churn")

``target.manifest`` says what the process contains, as read back by the process
itself; Fixture.cs builds it. Addresses are hex strings.

* ``pid``, ``runtime`` ('framework' | 'core'), ``runtime_version``, ``arch``
  ('x64' | 'x86'), ``module`` (file name of the main assembly)
* ``widgets``: how many ``Pry.Fixture.Widget`` exist; ``Id`` runs from 0 and
  ``Name`` is 'widget-<Id>'
* ``strings``, ``statics``: static fields. Each entry has ``declaring_type``,
  ``name``, ``auto_property`` (only on a backing field), ``field_type``, and the
  value: ``type``, ``kind`` and, by kind, ``value`` (null, string, char, primitive,
  enum with ``label``), ``length`` and ``items`` (array), or ``fields`` (struct, object;
  the fields of base classes come last)
* ``threads``: ``name``, ``managed_id``, ``os_tid``, ``method``, ``exception`` (``type`` and
  ``message``, or null), ``code_address`` (inside the native code of ``method``) and
  ``frames``: the methods of this program on the stack, innermost first. The thread
  'caught' waits inside a catch block, so its stack may show the frames of the
  throw between the ones listed; the frames of the other threads are adjacent.
  ``main_thread`` has the same ids and ``frames`` for the thread that reads stdin.
* ``memory_assembly`` and ``memory_assembly_info`` (``size``, ``sha256`` of its bytes, ``type``,
  ``method``, ``argument``, ``result``); ``dynamic_method``
* ``on_demand``: ``method``, and the ``command()`` that compiles it, or that calls it
  until .NET 10 has moved it to optimized code; both answer with ``code_address``
* more commands: ``entries`` (what reflection gives as the address of some 400 methods),
  ``emit`` (makes objects of types that are made at run time, and gives their ``counts`` by
  name) and ``wipe FILE PART`` (overwrites a part of the headers of a module of its own)
* ``churn``: null, or with '--churn' the thread and a ``static`` field that always has
  this value but never stays at its address
* ``winforms``: null, or in the winforms variants the thread, the ``form`` and its
  ``text_boxes``: ``name``, ``path``, ``text``, ``text_field`` and ``hwnd``. Only the box that never
  had a window has its text in the managed field: WinForms hands the text of a
  shown box to Windows and keeps null. ``button``: ``name``, ``hwnd`` and ``runs``, the
  methods that run for the first time when somebody presses it.
"""
from __future__ import annotations

import hashlib
import json
import os
import queue
import re
import subprocess
import sys
import tempfile
import threading
from pathlib import Path
from typing import Any

import pytest

from pry.mitm.proxy import JobObject

from ._local_client import LocalClient

ROOT = Path(__file__).resolve().parents[3]
SOURCE = ROOT / "clrhost" / "fixture"
BUILD = ROOT / "build" / "clrhost" / "fixture"
VARIANTS = ("net48-x64", "net48-x86", "net10-x64", "net10-x86", "net10-x64-single")
OBJECT_VARIANTS = tuple(f"{variant}-objects" for variant in VARIANTS)      # ObjectsZoo.cs
WINFORMS_VARIANTS = ("net48-x64-winforms", "net48-x86-winforms", "net10-x64-winforms")

_START_S = 60.0            # the first WinForms start on a cold PC takes several seconds
_END_S = 20.0
_CREATE_NO_WINDOW = 0x08000000
_job: JobObject | None = None


def unavailable(variant: str) -> str:
    """Why this variant cannot run here; empty when it can."""
    if sys.platform != "win32":
        return "Windows only"
    folder = BUILD / variant
    if not (folder / "pry-clr-fixture.exe").is_file():
        return f"fixture {variant} is not built: run scripts/build_clr_fixture.ps1"
    if not is_of(folder / "source.sha256", SOURCE):
        return f"fixture {variant} is older than its source: run scripts/build_clr_fixture.ps1"
    return ""


def is_of(stamp: Path, source: Path) -> bool:
    """Whether the build script made this stamp from the files that are in ``source``
    now. Line endings do not count, because git may change them."""
    built = stamp.read_text().split() if stamp.is_file() else []
    for digest, name in zip(built[::2], built[1::2]):
        text = (source / name).read_bytes().replace(b"\r\n", b"\n")
        # the second one: the stamps of older builds are of files as Windows has them
        if digest not in (hashlib.sha256(text).hexdigest(),
                          hashlib.sha256(text.replace(b"\n", b"\r\n")).hexdigest()):
            return False
    return bool(built)


# for monkeypatch.setenv: then .NET Framework uses no NGEN image, and compiles all code while the
# program runs
WITHOUT_NATIVE_IMAGES = ("COMPlus_ZapDisable", "1")


async def native_images(made: Target) -> set[str]:
    """The assemblies of which the program runs the NGEN image, in small letters. Which images
    there are differs from machine to machine. Windows says it here, and not the helper."""
    names = [str(row["name"]).lower() for row in await made.client.mem_modules(made.pid)]
    return {name.removesuffix(".ni.dll") for name in names if name.endswith(".ni.dll")}


def in_job(proc: subprocess.Popen) -> None:
    """Windows ends the process when this one goes away, however it goes."""
    global _job
    _job = _job or JobObject()
    if not _job.assign(proc.pid) and proc.poll() is None:
        proc.kill()
        proc.wait()
        raise RuntimeError("cannot put the process into a job object")


class Target:
    """A running fixture. ``close()`` always ends it; so does the end of pytest."""

    def __init__(self, variant: str, *args: str) -> None:
        self.variant = variant
        self.killed = False
        self.client: LocalClient | None = None
        self.proc = subprocess.Popen(
            [str(BUILD / variant / "pry-clr-fixture.exe"), *args], stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, encoding="ascii",
            creationflags=_CREATE_NO_WINDOW)
        try:
            in_job(self.proc)
            self._lines: queue.Queue[str] = queue.Queue()
            threading.Thread(target=self._read, daemon=True).start()
            self.manifest = self._answer(_START_S)
            if self.manifest.get("ok") is False:
                raise RuntimeError(f"fixture {variant}: {self.manifest['error']}")
            self.pid: int = self.manifest["pid"]
            self.client = LocalClient(self.pid)
        except BaseException:
            self.close()
            raise

    def _read(self) -> None:
        for line in self.proc.stdout:
            self._lines.put(line)
        self._lines.put("")

    def _answer(self, timeout_s: float) -> dict[str, Any]:
        try:
            line = self._lines.get(timeout=timeout_s)
        except queue.Empty:
            raise TimeoutError(f"fixture {self.variant} said nothing for {timeout_s} s") from None
        if not line:
            raise RuntimeError(f"fixture {self.variant} has ended")
        return json.loads(line)

    def command(self, text: str, timeout_s: float = 60.0) -> dict[str, Any]:
        self.proc.stdin.write(text + "\n")
        self.proc.stdin.flush()
        return self._answer(timeout_s)

    def thread(self, name: str) -> dict[str, Any]:
        return next(t for t in self.manifest["threads"] if t["name"] == name)

    def close(self) -> int:
        """Asks it to end with an empty line, and kills it if it does not. The exit code."""
        client, self.client = self.client, None
        if client:
            client.close()
        try:
            if self.proc.poll() is None:
                self.proc.stdin.write("\n")
                self.proc.stdin.flush()
            return self.proc.wait(_END_S)
        except (OSError, ValueError, subprocess.TimeoutExpired):
            pass                             # killed below
        finally:
            if self.proc.poll() is None:
                self.killed = True
                self.proc.kill()
                self.proc.wait()
            try:
                self.proc.stdin.close()
            except OSError:
                pass                         # an unsent line; nobody reads it any more
        return self.proc.returncode

    def __enter__(self) -> Target:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()


@pytest.fixture(scope="module", params=VARIANTS)
def target(request):
    """One running process per variant, shared by the tests of a module."""
    reason = unavailable(request.param)
    if reason:
        pytest.skip(reason)
    with Target(request.param) as made:
        yield made


@pytest.fixture
def start_target():
    """``start_target(variant, *args)`` for a process of one's own."""
    made: list[Target] = []

    def start(variant: str, *args: str) -> Target:
        reason = unavailable(variant)
        if reason:
            pytest.skip(reason)
        made.append(Target(variant, *args))
        return made[-1]

    yield start
    for one in made:
        one.close()


# ------------------------------------------------ the second judge ----


def debugger(arch: str) -> Path | None:
    """cdb.exe of this bitness: SOS needs the one of its target."""
    kits = Path(os.environ.get("ProgramFiles(x86)", ""), "Windows Kits", "10", "Debuggers")
    path = kits / arch / "cdb.exe"
    return path if path.is_file() else None


def start_debugger(arch: str, pid: int, *args: str, attach: bool = False,
                   **popen: Any) -> subprocess.Popen:
    """cdb of this bitness on a process, without invading it (-pv): the process stands
    still meanwhile and runs on afterwards. With ``attach`` it is debugged, so that
    breakpoints work, and ends with cdb. Skips the test when there is no cdb.

    Start cdb only through here. Without a symbol path it uses ``srv*``: it fetches
    PDB files from Microsoft, tens of megabytes, into C:\\ProgramData\\Dbg\\sym. Only
    -sins together with -y replaces that path, and -i does it for program files."""
    exe = debugger(arch)
    if exe is None:
        pytest.skip(f"no {arch} cdb.exe (Windows SDK debuggers)")
    nothing = Path(tempfile.gettempdir(), "pry-no-symbols")
    nothing.mkdir(exist_ok=True)
    env = {**os.environ, "_NT_SYMBOL_PATH": "", "_NT_ALT_SYMBOL_PATH": "",
           "_NT_EXECUTABLE_IMAGE_PATH": ""}
    proc = subprocess.Popen(
        [str(exe), "-sins", "-y", str(nothing), "-i", str(nothing), "-G" if attach else "-pv",
         "-p", str(pid), *args],
        **{"stdout": subprocess.PIPE, "stderr": subprocess.STDOUT, "env": env,
           "creationflags": _CREATE_NO_WINDOW, **popen})
    in_job(proc)
    return proc


def ask_debugger(on: Target, *commands: str, sos: bool = True) -> list[str]:
    """What cdb prints for each command. SOS here is the one of .NET Framework. It
    works without symbols, but complains with its first answer: that one is dropped."""
    script = [".loadby sos clr", "!eeversion"] if sos else []
    for command in commands:
        script += [".echo <<<<", command]
    proc = start_debugger(on.manifest["arch"], on.pid, stdin=subprocess.PIPE, text=True,
                          errors="replace")
    try:
        out, _ = proc.communicate("\n".join([*script, ".echo <<<<", "q", ""]), timeout=120)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
    prompt = re.compile(r"^(?:\d+:\d+(?::x86)?> )+", re.M)
    parts = prompt.sub("", out).split("<<<<\n")[1:-1]
    assert len(parts) == len(commands), out
    return parts
