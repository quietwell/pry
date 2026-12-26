"""A .NET runtime that the list of modules does not show.

A program keeps that list itself, so it can rename an entry or take it out.
But Windows knows which files are mapped into its memory, and a DLL says in its
own header what it was called when it was built. Both are looked at only when
the list shows no runtime, so that nobody else has to wait for it."""
from __future__ import annotations

import struct
from collections.abc import Awaitable, Callable, Iterable
from pathlib import PureWindowsPath
from typing import Any, NamedTuple

_FILES = frozenset({"clr.dll", "coreclr.dll", "mscorwks.dll", "mscorsvr.dll"})

# only a program that runs .NET has these
_SIGNS = ("clrjit.dll", "mscorjit.dll", "mscorlib.dll", "mscorlib.ni.dll",
          "system.private.corelib.dll")
# and these are there before the runtime is, or without it
_LOADERS = ("mscoree.dll", "mscoreei.dll", "hostfxr.dll", "hostpolicy.dll")
# what a program exports that has the runtime inside: single-file, NativeAOT
_INSIDE = (b"DotNetRuntimeInfo", b"DotNetRuntimeDebugHeader")

_LARGE = 2 << 20          # the smallest runtime has 3.5 MB
_MOST = 256               # images to look into; a large program has 50
_HEAD = 0x1000
_EXPORTS = 64 << 10       # of their names; a program has few
_NAME = 64

_MEM_IMAGE, _VAD_IMAGE = 0x1000000, 2
_READONLY, _EXECUTABLE = 0x2, 0xF0        # PAGE_READONLY; every PAGE_EXECUTE*

Read = Callable[[list[tuple[int, int]]], Awaitable[list[bytes]]]


class Image(NamedTuple):
    """A program file in the memory of a process."""

    base: int
    size: int
    file: str             # where it is on the target, as Windows says; "" if unknown

    @property
    def name(self) -> str:
        return PureWindowsPath(self.file).name


class Found(NamedTuple):
    base: int
    size: int
    name: str             # for the helper, which knows a runtime by it
    shown: str            # for everybody else
    file: str


def images_of(regions: Iterable[dict[str, Any]]) -> list[Image]:
    """The images among the rows of ``query_regions`` in which code can run. The
    driver's rows, which come when the agent may not open the process, have no
    file names."""
    ends: dict[int, int] = {}
    files: dict[int, str] = {}
    alive: set[int] = set()
    for row in regions:
        if row.get("type") == _MEM_IMAGE or row.get("vad_type") == _VAD_IMAGE:
            base = int(row["allocation_base"])
            ends[base] = max(ends.get(base, base), int(row["base"]) + int(row["size"]))
            files[base] = files.get(base) or str(row.get("mapped_file") or "")
            if can_run(row.get("allocation_protect") or 0, row.get("protect") or 0):
                alive.add(base)
    # Win32 opens this form of a name, too
    return [Image(base, end - base, files[base] and "\\\\?\\GLOBALROOT" + files[base])
            for base, end in ends.items() if base in alive]


def can_run(created: int, now: int) -> bool:
    """Whether code can run in this part of an image, or its file is only there
    for its resources, as LOAD_LIBRARY_AS_IMAGE_RESOURCE maps it. Such an image is
    ``created`` as read-only, and then Windows lets nobody make a page of it
    executable. One in which code can run is created as executable, and stays that
    whatever the program does to the protection its pages have ``now``. So this
    is nothing that a program could use to hide its runtime."""
    return created != _READONLY or bool(now & _EXECUTABLE)


async def find(images: list[Image], listed: dict[int, str],
               read: Read) -> tuple[list[Found], int]:
    """The runtimes among ``images`` that are not in the list by that name, and
    how many images could be one for all that is known. ``listed``: the names in
    the list, by base."""
    named = [Found(*image[:2], image.name, image.name, image.file) for image in images
             if image.name.lower() in _FILES and not _is_listed(image.base, image.name, listed)]
    if named:
        return named, 0
    # A file with a runtime in it can have another name, too, or none that we know.
    chosen = sorted((image for image in images if image.size >= _LARGE or _is_program(image)),
                    key=lambda image: -image.size)
    looked = chosen[:_MOST]
    unknown = len(chosen) - len(looked)
    heads = await read([(image.base, _HEAD) for image in looked])
    exports = []
    for image, head in zip(looked, heads):
        where = _exports(head)
        if where is None:
            unknown += 1
        elif where[1]:
            exports.append((image, *where))
    tables = await read([(image.base + at, 40) for image, at, _ in exports])
    names = await read([(image.base + int.from_bytes(table[12:16], "little"), _NAME)
                        for (image, _, _), table in zip(exports, tables)])
    programs = [(image, at, size) for image, at, size in exports
                if _is_program(image) or not image.name]
    inside = await read([(image.base + at, min(size, _EXPORTS)) for image, at, size in programs])
    unknown += sum(len(table) < 40 or not name for table, name in zip(tables, names))
    found = {}
    for (image, _, _), name in zip(exports, names):
        own = name.partition(b"\0")[0].decode("latin-1")
        if own.lower() in _FILES:
            found[image.base] = Found(*image[:2], own, own, image.file)
    for (image, _, _), text in zip(programs, inside):
        if any(b"\0" + symbol + b"\0" in text for symbol in _INSIDE):
            shown = image.name or "program.exe"
            own = shown if shown.lower().endswith(".exe") else shown + ".exe"
            found.setdefault(image.base, Found(*image[:2], own, shown, image.file))
    return [it for it in found.values() if not _is_listed(it.base, it.name, listed)], unknown


def sign_of_net(names: Iterable[str]) -> str:
    """A module that is there only because .NET runs in the program; or ""."""
    there = {name.lower() for name in names}
    return next((sign for sign in _SIGNS if sign in there), "")


def loader_of_net(names: Iterable[str]) -> str:
    """A module that starts .NET, which may not have happened; or ""."""
    there = {name.lower() for name in names}
    return next((sign for sign in _LOADERS if sign in there), "")


def _is_listed(base: int, name: str, listed: dict[int, str]) -> bool:
    return listed.get(base, "").lower() == name.lower()


def _is_program(image: Image) -> bool:
    """Not a DLL: an .exe, or a program with another ending."""
    return bool(image.name) and not image.name.lower().endswith((".dll", ".winmd", ".mui"))


def _exports(head: bytes) -> tuple[int, int] | None:
    """Place and size of the export table, 0 for none; None if this is no
    header, or not a whole one."""
    try:
        start, = struct.unpack_from("<I", head, 0x3C)
        magic, = struct.unpack_from("<H", head, start + 24)
        if head[:2] != b"MZ" or head[start:start + 4] != b"PE\0\0" \
                or magic not in (0x10B, 0x20B):
            return None
        at, size = struct.unpack_from("<II", head, start + 24 + (112 if magic == 0x20B else 96))
    except struct.error:
        return None
    return (at, size) if at else (0, 0)
