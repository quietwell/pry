"""Debugging DLLs ("DAC") on this PC: the target's own copy of one, and the cache.

The target is the last source, for when neither the cache nor Microsoft's symbol
server has a good DLL. Nothing is checked or loaded here: the helper does both,
and it refuses a DLL that Microsoft did not sign. Until it has accepted a copy,
that is just a file that a stranger wrote, so it stays out of the cache, in a
folder of its own that goes away with the open it was fetched for."""
from __future__ import annotations

import asyncio
import contextlib
import hashlib
import logging
import os
import re
import shutil
import time
import uuid
from collections.abc import AsyncIterator, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import grpc

from ..agent_client._errors import AgentRpcError
from .host import detached, to_the_end

log = logging.getLogger(__name__)

# of the target's copies, for one open; real ones have about 1.5 MB
MAX_BYTES = 16 << 20
MAX_COPIES = 4

# of the cache. The helper looks at the first 1000 folders only.
MAX_CACHED = 200
MAX_CACHED_BYTES = 512 << 20
_TIDY_S = 2.0             # for one open; the next one goes on

_FORGOTTEN_S = 3600.0     # after this nobody is still working on an unfinished file
_STRAGGLERS_S = (0.0, 0.05, 0.2)      # a thread of a cancelled download may still write
_LET_GO_S = (0.5, 1.0)                # or hold its file for a while

# the name goes into a path on the target and one here
_NAME = re.compile(r"mscordac(core|wks)[A-Za-z0-9_.]{0,80}\.dll", re.IGNORECASE)
_HASH = re.compile(r"[0-9a-f]{64}", re.IGNORECASE)
_USUAL = {"core": "mscordaccore.dll", "framework": "mscordacwks.dll"}
_LINK_LOST = (grpc.StatusCode.UNAVAILABLE, grpc.StatusCode.DEADLINE_EXCEEDED)

_in_use: set[Path] = set()            # folders of the fetches of this process


def is_name(name: Any) -> bool:
    """Whether a DLL of this name may go into the cache."""
    return isinstance(name, str) and _NAME.fullmatch(name) is not None


def draft_in(cache: Path) -> Path:
    """For a file on its way into the cache; :func:`tidy` knows what is left of one."""
    return cache / f"{uuid.uuid4().hex}.partial"


@dataclass
class Allowance:
    """How many bytes the target may still send in one open, of use or not."""

    left: int


@dataclass(frozen=True)
class Copy:
    """A file of the target that nobody has checked yet."""

    path: Path
    sha256: str

    def keep(self, cache: Path) -> None:
        """Move it into the cache. Only for one that the helper has accepted."""
        place = cache / self.sha256
        with contextlib.suppress(OSError):      # then it is fetched again next time
            place.mkdir(parents=True, exist_ok=True)
            os.replace(self.path, place / self.path.name)


def names(runtime: dict[str, Any]) -> list[str]:
    """What the DLL of this runtime may be called, the likeliest name first."""
    wanted = runtime.get("dac")
    named = str(wanted.get("name") or "") if isinstance(wanted, dict) else ""
    found = [named] if is_name(named) else []
    usual = _USUAL.get(str(runtime.get("flavor")))
    if usual and usual != named.lower():
        found.append(usual)
    return found


@contextlib.asynccontextmanager
async def fetched(client: Any, folder: str, wanted: list[str], room: Path,
                  allowance: Allowance) -> AsyncIterator[Copy | None]:
    """The first of ``wanted`` that ``folder`` on the target has, if that is not
    too large. It lies in ``room`` and is gone at the end, whatever happens,
    unless it was kept."""
    place = room / f"{os.getpid()}-{uuid.uuid4().hex}"
    _in_use.add(place)
    making = detached(asyncio.to_thread(place.mkdir, parents=True))
    pauses: tuple[float, ...] = _STRAGGLERS_S
    try:
        await asyncio.shield(making)
        yield await _fetch(client, folder, wanted, place, allowance)
        pauses = (0.0,)
    finally:
        await to_the_end(_clean(place, making, pauses))


async def _clean(place: Path, making: asyncio.Task[None], pauses: tuple[float, ...]) -> None:
    await asyncio.wait({making})
    _in_use.discard(place)
    await asyncio.to_thread(_remove, place, pauses)


async def _fetch(client: Any, folder: str, wanted: list[str], place: Path,
                 allowance: Allowance) -> Copy | None:
    for name in wanted:
        path, most = place / name, allowance.left
        if most <= 0:
            break
        try:
            await client.file_download(f"{folder}\\{name}", str(path), length=most + 1)
            size = path.stat().st_size
            allowance.left -= size
            if size <= most:
                return Copy(path, await asyncio.to_thread(_sha256, path))
            log.info("clr: %s of the target is too large", name)
            path.unlink()
        except AgentRpcError as exc:
            if exc.code in _LINK_LOST:
                raise
            log.info("clr: no %s from the target: %s", name, exc)
        except (RuntimeError, OSError) as exc:
            log.info("clr: no %s from the target: %s", name, exc)
    return None


def _remove(place: Path, pauses: tuple[float, ...]) -> None:
    """The folder, once after each of the pauses, and then as long as it is there."""
    for number, pause in enumerate((*pauses, *_LET_GO_S)):
        if number >= len(pauses) and not place.exists():
            return
        time.sleep(pause)
        shutil.rmtree(place, ignore_errors=True)


def _is_forgotten(path: Path) -> bool:
    try:
        return time.time() - path.stat().st_mtime > _FORGOTTEN_S
    except OSError:
        return False


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


# ----------------------------------------------------------------- the cache ----

@dataclass(frozen=True)
class _Entry:
    path: Path
    size: int
    used: float

    def is_program(self) -> bool:
        try:
            with self.path.open("rb") as file:
                return file.read(2) == b"MZ"
        except OSError:
            return False


def tidy(cache: Path, room: Path) -> None:
    """Keep the cache within its bounds, so that the helper gets to see all of
    it. What was not used for longest goes first, and before that what cannot be
    a DLL at all. Other files that somebody put there are left alone. In ``room``
    nothing stays that no fetch is at work on."""
    with contextlib.suppress(OSError):
        for old in room.iterdir():
            mine = old.name.startswith(f"{os.getpid()}-") and old not in _in_use
            if mine or _is_forgotten(old):
                shutil.rmtree(old, ignore_errors=True)
    with contextlib.suppress(OSError):
        cache.mkdir(parents=True, exist_ok=True)
        for part in cache.glob("*.partial"):
            if _is_forgotten(part):
                part.unlink(missing_ok=True)
        entries = list(_entries(cache))
        size = sum(entry.size for entry in entries)
        if len(entries) <= MAX_CACHED and size <= MAX_CACHED_BYTES:
            return
        end = time.monotonic() + _TIDY_S
        entries.sort(key=lambda entry: (entry.is_program(), entry.used))
        for gone, entry in enumerate(entries):
            if len(entries) - gone <= MAX_CACHED and size <= MAX_CACHED_BYTES \
                    or time.monotonic() > end:
                break
            shutil.rmtree(entry.path.parent, ignore_errors=True)
            size -= entry.size


def _entries(cache: Path) -> Iterator[_Entry]:
    """The folders that are named like a hash, with the file in each."""
    for folder in os.scandir(cache):
        if not _HASH.fullmatch(folder.name) or not folder.is_dir(follow_symlinks=False):
            continue
        with contextlib.suppress(OSError):
            files = [(file.stat(), Path(file.path)) for file in os.scandir(folder)]
            if files:
                found, path = max(files, key=lambda file: file[0].st_mtime)
                yield _Entry(path, sum(each.st_size for each, _ in files), found.st_mtime)
            elif _is_forgotten(Path(folder.path)):
                os.rmdir(folder)


def used(cache: Path, sha256: str) -> None:
    """Note that this one was of use just now."""
    if _HASH.fullmatch(sha256):
        with contextlib.suppress(OSError):
            for file in os.scandir(cache / sha256):
                os.utime(file)
