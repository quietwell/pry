"""What the bridge itself wants to know of a process dump: the helper that fits,
and whether the list of modules can be believed."""
from __future__ import annotations

import bisect
import struct
from collections.abc import Iterator
from pathlib import Path, PureWindowsPath
from typing import BinaryIO, NamedTuple

from ..minidump.mdmp import _read_mdmp_string
from .errors import ClrError, quoted
from .hidden import Image, can_run

NO_MODULES = "it has no list of modules"

_MODULES, _SYSTEM_INFO, _MEMORY, _REGIONS = 4, 7, 9, 16          # streams
_MODULE_SIZE = 108
_MAX_STREAMS = 4096
_MAX_MODULES = 20_000
_MAX_RUNS = 500_000       # of memory, and regions
_ARCH = {0: "x86", 9: "x64"}
_COMMITTED, _IMAGE = 0x1000, 0x1000000


class DumpLook(NamedTuple):
    arch: str
    modules: list[tuple[int, str]]        # base and name
    doubt: str            # why that list cannot be complete; "" if it may be


def look_into(path: Path) -> DumpLook:
    try:
        with path.open("rb") as file:
            streams = _streams(file)
            if streams is None:
                raise ClrError("bad_arg", f"{quoted(path.name)} is not a dump of a process")
            size, at = streams.get(_SYSTEM_INFO, (0, 0))
            if size < 2:
                raise ClrError("bad_arg", f"{quoted(path.name)} does not say "
                               "what processor it is from")
            file.seek(at)
            machine = int.from_bytes(file.read(2), "little")
            if machine not in _ARCH:
                raise ClrError("clr_unsupported", f"{quoted(path.name)} is from a processor "
                               f"of type {machine}; only x64 and x86 are supported")
            return DumpLook(_ARCH[machine], *_modules(file, *streams.get(_MODULES, (0, 0))))
    except OSError as exc:
        raise unopenable(path, exc) from None


def unopenable(path: Path, exc: OSError) -> ClrError:
    return ClrError("file_not_found", f"cannot open {quoted(path.name)}: {exc.strerror or exc}")


def doubt_about(modules: list[tuple[int, str]]) -> str:
    """Why this list of modules, base and name of each, cannot be all of them;
    "" if it may be."""
    if not modules:
        return "its module list is empty"
    unknown = sum(not base or not name.strip("\0 ") for base, name in modules)
    if unknown:
        return f"{unknown} of its modules have no readable name or place"
    if not any(name.lower() == "ntdll.dll" for _, name in modules):
        return "its module list lacks ntdll.dll, which every process has"
    return ""


class DumpMemory:
    """The memory in a dump that was taken with all of it."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.images: list[Image] = []     # empty when the dump does not tell
        self._runs: list[tuple[int, int, int]] = []         # start, size, place in the file
        with path.open("rb") as file:
            streams = _streams(file) or {}
            self._runs = sorted(_runs(file, *streams.get(_MEMORY, (0, 0))))
            if self._runs:
                self.images = _images(file, *streams.get(_REGIONS, (0, 0)))

    def read(self, spans: list[tuple[int, int]]) -> list[bytes]:
        """One part per span: as much of it as lies in one piece in the dump."""
        parts = []
        with self.path.open("rb") as file:
            for address, size in spans:
                run = bisect.bisect_right(self._runs, address, key=lambda run: run[0]) - 1
                start, length, at = self._runs[run] if run >= 0 else (0, 0, 0)
                file.seek(at + address - start if address < start + length else 0)
                parts.append(file.read(max(0, min(size, start + length - address))))
        return parts


def _streams(file: BinaryIO) -> dict[int, tuple[int, int]] | None:
    """Size and place of each stream; None if this is no dump of a process."""
    head = file.read(16)
    if len(head) < 16 or head[:4] != b"MDMP":
        return None
    count, at = struct.unpack_from("<II", head, 8)
    file.seek(at)
    table = file.read(min(count, _MAX_STREAMS) * 12)
    return {kind: (size, place) for kind, size, place in           # the first of a kind
            reversed([*struct.iter_unpack("<III", table[:len(table) // 12 * 12])])}


def _modules(file: BinaryIO, size: int, at: int) -> tuple[list[tuple[int, str]], str]:
    """The ModuleListStream, and what is wrong with it."""
    if size < 4:
        return [], NO_MODULES
    file.seek(at)
    count = int.from_bytes(file.read(4), "little")
    if count > _MAX_MODULES:
        return [], f"its module list claims to have {count} entries"
    records = file.read(count * _MODULE_SIZE)
    found = [*struct.iter_unpack("<Q12xI84x",
                                 records[:len(records) // _MODULE_SIZE * _MODULE_SIZE])]
    end = file.seek(0, 2)
    modules = [(base, PureWindowsPath(_read_mdmp_string(file, name, end)).name)
               for base, name in found]
    if count and size - 4 - count * _MODULE_SIZE > 8:           # 4 of these may be padding
        return modules, "its module list is longer than it says"
    if len(modules) < count:
        return modules, "its module list is cut off"
    return modules, doubt_about(modules)


def _runs(file: BinaryIO, size: int, at: int) -> Iterator[tuple[int, int, int]]:
    """The Memory64ListStream: ranges that lie in the file one after the other."""
    if size < 16:
        return
    end = file.seek(0, 2)
    file.seek(at)
    count, place = struct.unpack("<QQ", file.read(16).ljust(16, b"\0"))
    table = file.read(min(count, _MAX_RUNS) * 16)
    for start, length in struct.iter_unpack("<QQ", table[:len(table) // 16 * 16]):
        if place + length > end:
            break
        yield start, length, place
        place += length


def _images(file: BinaryIO, size: int, at: int) -> list[Image]:
    """What the MemoryInfoListStream has of program files in which code can run.
    It has no names."""
    if size < 16:
        return []
    file.seek(at)
    head, each, count = struct.unpack("<IIQ", file.read(16).ljust(16, b"\0"))
    if each != 48:
        return []
    file.seek(at + head)
    table = file.read(min(count, _MAX_RUNS) * each)
    ends: dict[int, int] = {}
    alive: set[int] = set()
    for base, allocation, created, length, state, now, kind in struct.iter_unpack(
            "<QQI4xQIII4x", table[:len(table) // each * each]):
        if (state, kind) == (_COMMITTED, _IMAGE):
            ends[allocation] = max(ends.get(allocation, 0), base + length)
            if can_run(created, now):
                alive.add(allocation)
    return [Image(base, end - base, "") for base, end in ends.items() if base in alive]
