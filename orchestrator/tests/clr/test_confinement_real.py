"""What the helper that is shipped has given up, seen from pry's side: its rights,
its handles, and the DLLs it may load. Damaged data of a target can have code run in
it (docs/CLR.md). What such code can do is tried from inside in
``clrhost/tests/ConfinementTests.cs``; pry's own part, with the stand-in, in
``test_host.py``."""
from __future__ import annotations

import ctypes
import hashlib
import os
import struct
import sys
from collections import Counter
from collections.abc import Iterator
from pathlib import Path

import pytest

from pry.clr import host as host_module
from pry.clr.host import ClrHost

from ._fixture import target  # noqa: F401 — pytest finds the fixture by name
from .test_helper_real import HELPERS, opened, store  # noqa: F401
from .test_helper_real import pytestmark as _built

pytestmark = [*_built, pytest.mark.skipif(
    sys.maxsize < 1 << 32, reason="the lists of Windows are read as a 64-bit program gets them")]

LOW, CHANGE_NOTIFY = 0x1000, 23
IMAGES, NOT_REMOTE, NOT_LOW, WINDOWS_FIRST = 10, 1, 2, 4
EVERY_PROGRAM_HAS = {"no_child_processes": (13, 1), "no_extension_points": (6, 1),
                     "handle_checks": (3, 3)}
PIPE = 3


class Seen:
    """A process, as Windows tells of it."""

    def __init__(self, pid: int) -> None:
        self.pid = pid
        self.k = ctypes.WinDLL("kernel32", use_last_error=True)
        self.a = ctypes.WinDLL("advapi32", use_last_error=True)
        self.n = ctypes.WinDLL("ntdll")
        for made in (self.k.OpenProcess, self.k.GetCurrentProcess):
            made.restype = ctypes.c_void_p
        self.handle = ctypes.c_void_p(self.k.OpenProcess(0x400 | 0x40, False, pid))
        assert self.handle, ctypes.WinError(ctypes.get_last_error())

    def close(self) -> None:
        self.k.CloseHandle(self.handle)

    def policy(self, kind: int) -> int:
        flags = ctypes.c_uint32()
        assert self.k.GetProcessMitigationPolicy(self.handle, kind, ctypes.byref(flags),
                                                 ctypes.c_size_t(4))
        return flags.value

    def _token(self, kind: int) -> bytes:
        token, size = ctypes.c_void_p(), ctypes.c_uint32()
        assert self.a.OpenProcessToken(self.handle, 8, ctypes.byref(token))
        try:
            self.a.GetTokenInformation(token, kind, None, 0, ctypes.byref(size))
            found = ctypes.create_string_buffer(size.value)
            assert self.a.GetTokenInformation(token, kind, found, size, ctypes.byref(size))
            return found.raw
        finally:
            self.k.CloseHandle(token)

    def integrity(self) -> int:
        return struct.unpack("<I", self._token(25)[-4:])[0]       # the end of S-1-16-<level>

    def privileges(self) -> list[int]:
        found = self._token(3)
        return sorted(struct.unpack_from("<Q", found, 4 + 12 * i)[0]
                      for i in range(struct.unpack_from("<I", found)[0]))

    def handles(self) -> Iterator[tuple[str, ctypes.c_void_p]]:
        """The kind of each, and a copy of it."""
        room, needed = ctypes.create_string_buffer(1 << 20), ctypes.c_uint32()
        assert self.n.NtQueryInformationProcess(self.handle, 51, room, len(room),
                                                ctypes.byref(needed)) == 0
        for i in range(struct.unpack_from("<Q", room)[0]):
            value, = struct.unpack_from("<Q", room, 16 + 40 * i)
            copy = ctypes.c_void_p()
            if not self.k.DuplicateHandle(self.handle, ctypes.c_void_p(value),
                                          ctypes.c_void_p(self.k.GetCurrentProcess()),
                                          ctypes.byref(copy), 0, False, 2):
                continue                    # closed since, or one that cannot be copied
            try:
                told = ctypes.create_string_buffer(1 << 12)
                assert self.n.NtQueryObject(copy, 2, told, len(told), None) == 0
                length, _, start = struct.unpack_from("<HHxxxxQ", told)
                yield ctypes.string_at(start, length).decode("utf-16-le"), copy
            finally:
                self.k.CloseHandle(copy)


@pytest.fixture(params=("win-x64", "win-x86"))
async def helper(request, tmp_path, monkeypatch):
    """``await helper()`` starts one as pry does."""
    for name in ("TEMP", "TMP"):
        monkeypatch.setenv(name, str(tmp_path))
    monkeypatch.setattr(host_module, "_told", set())
    made = []

    async def start() -> tuple[ClrHost, Seen]:
        host = await ClrHost.start(HELPERS / request.param / "pry-clrhost.exe")
        made.append((host, Seen(host._proc.pid)))
        return made[-1]

    yield start
    for host, seen in made:
        await host.close()
        seen.close()
    assert not list(tmp_path.glob("pry-clrhost-*"))


def has_rights(path: Path) -> bool:
    """Whether the drive knows who may change a file. FAT and exFAT do not."""
    flags = ctypes.c_uint32()
    assert ctypes.WinDLL("kernel32").GetVolumeInformationW(
        str(path.anchor), None, 0, None, None, ctypes.byref(flags), None, 0)
    return bool(flags.value & 8)


async def test_what_the_shipped_helper_has_given_up(helper):
    host, seen = await helper()
    expected = [] if has_rights(HELPERS) else ["file_rights"]
    assert host.hello["not_in_force"] == expected
    assert (seen.integrity(), seen.privileges()) == (LOW, [CHANGE_NOTIFY])
    for name, (kind, flags) in EVERY_PROGRAM_HAS.items():
        assert seen.policy(kind) == flags, name
    assert seen.policy(IMAGES) == NOT_REMOTE | WINDOWS_FIRST
    # a job object that pry itself is in rules out the limits of the screen
    assert host._job.lacks in ([], ["ui_limits"])
    text = ", ".join(expected + host._job.lacks)
    assert host_module._told == ({text} if text else set())

    here = Seen(os.getpid())                 # what all that is taken from
    assert here.integrity() > LOW and len(here.privileges()) > 1
    here.close()


async def test_of_pry_it_has_three_pipes_and_nothing_else(helper, tmp_path):
    import msvcrt
    other = tmp_path / "other"
    with other.open("wb") as file:           # Windows would hand this one down
        os.set_handle_inheritable(msvcrt.get_osfhandle(file.fileno()), True)
        host, seen = await helper()
    other.unlink()                           # nobody has it any more
    kinds: Counter[str] = Counter()
    for kind, copy in seen.handles():
        kinds[kind] += 1
        if kind == "File" and seen.k.GetFileType(copy) == PIPE:
            kinds["pipe"] += 1
        if kind == "Process":
            assert seen.k.GetProcessId(copy) == seen.pid
        if kind == "Thread":
            assert seen.k.GetProcessIdOfThread(copy) == seen.pid
    print(dict(kinds))
    assert kinds["pipe"] == 3 and kinds["File"] and not kinds["Job"]


async def test_no_dll_of_its_own_folder_loads_once_the_target_is_open(target, store):  # noqa: F811
    async with opened(store, target) as session:
        seen = Seen(session._host._proc.pid)
        try:
            assert session.runtimes[0]["status"] == "ready"
            # until then the debugging DLL has to load from there, see LoadedTests in C#
            result = await session.call("modules", {"runtime": 0}, timeout_s=50)
            assert result["data"]["rows"]
            assert seen.policy(IMAGES) == NOT_REMOTE | NOT_LOW | WINDOWS_FIRST
            assert seen.integrity() == LOW
        finally:
            seen.close()


async def test_an_assembly_that_needs_several_answers(target, store, tmp_path):  # noqa: F811
    """The helper hands it over; it could not write into this folder."""
    if target.manifest["runtime"] != "core":
        pytest.skip("mscorlib has less than 8 MiB")
    async with opened(store, target) as session:
        result = await session.call("dump_assembly", {
            "runtime": 0, "module": "System.Private.CoreLib.dll"}, timeout_s=50, save_to=tmp_path)
    row = result["data"]["row"]
    file, = tmp_path.iterdir()
    assert file.name == row["file"] and file.stat().st_size == row["size"] > 8 << 20
    assert hashlib.sha256(file.read_bytes()).hexdigest() == row["sha256"]
    assert "bytes" not in result["data"]
