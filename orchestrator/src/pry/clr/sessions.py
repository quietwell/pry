"""One helper per inspected process or dump, kept for the next call."""
from __future__ import annotations

import asyncio
import contextlib
import itertools
import os
import struct
import time
from collections.abc import AsyncIterator, Callable, Iterator
from dataclasses import dataclass
from pathlib import Path, PureWindowsPath
from typing import Any, NamedTuple

from ..config import PryConfig, _project_root
from ..heap.reader import MAX_BYTES
from . import dac
from .errors import ClrError
from .host import KERNEL_HINT, ClrHost, cut_short, forget, unsure
from .memory import MemoryService

# Of the time a call has left: reads end first, so that the helper can still
# answer, and the helper is cancelled early enough to hand over what it has.
_READING = 0.85
_WORKING = 0.92
_CHECKING = 0.8           # for the second look at the threads

_RUNTIMES = ("clr.dll", "coreclr.dll")

_MAX_STREAMS = 4096       # of a dump
_ARCH_OF_DUMP = {0: "x86", 9: "x64"}


@dataclass(frozen=True)
class _Settings:
    enabled: bool
    helper_dir: Path
    max_helpers: int
    idle_close_s: float
    dac_path: str
    allow_download: bool
    servers: list[str]
    dac_cache: Path

    @classmethod
    def of(cls, cfg: PryConfig, artifacts_dir: Path) -> _Settings:
        clr = getattr(cfg, "clr", None)
        dac_path = getattr(clr, "dac_path", "")
        return cls(
            enabled=getattr(clr, "enabled", True),
            helper_dir=_project_root() / (getattr(clr, "helper_dir", "") or "build/clrhost"),
            max_helpers=max(1, getattr(clr, "max_helpers", 4)),
            idle_close_s=getattr(clr, "idle_close_s", 600),
            dac_path=str(_project_root() / dac_path) if dac_path else "",
            allow_download=cfg.symbols.allow_download,
            servers=list(cfg.symbols.servers),
            dac_cache=artifacts_dir.absolute() / "clr" / "dac")


class _Module(NamedTuple):
    base: int
    size: int
    name: str             # the leaf only
    path: str             # on the target; the helper never sees it


@contextlib.asynccontextmanager
async def _until(end: float, what: str) -> AsyncIterator[None]:
    try:
        async with asyncio.timeout(end - time.monotonic()):
            yield
    except TimeoutError:
        raise ClrError("deadline_exceeded", f"{what}: out of time",
                       "raise timeout_s; calls on one target wait for each other") from None


def _left(end: float, share: float) -> float:
    return max(0.0, end - time.monotonic()) * share


class ClrSession:
    """An inspected process or dump. Its calls run one after the other.

    Of a process, ``AgentRpcError`` and the ``RuntimeError`` of a refused module
    or thread list come through as the agent client raised them."""

    def __init__(self, settings: _Settings, on_idle: Callable[[ClrSession], None], *,
                 key: tuple[Any, ...], view: str = "", pid: int = 0,
                 path: Path | None = None) -> None:
        self.key, self.view, self.pid, self.path = key, view, pid, path
        self.source = "live" if path is None else "dump"
        self.runtimes: list[dict[str, Any]] = []
        self.opened: dict[str, Any] = {}      # the RESULT the runtimes are from
        self.client: Any = None               # of the view, as of the last live()
        self.lock = asyncio.Lock()
        self.closed = False
        self.users = 0
        self.last_used = time.monotonic()
        self.timer: asyncio.TimerHandle | None = None
        self._settings = settings
        self._on_idle = on_idle
        self._host: ClrHost | None = None
        self._starting: asyncio.Task[None] | None = None
        self._loaded: set[tuple[int, str]] = set()    # the runtimes' modules at the open
        self._refused: set[tuple[Any, Any]] = set()   # runtimes whose own DAC is untrusted

    async def call(self, op: str, args: dict[str, Any], *, timeout_s: float,
                   threads: bool = False, max_bytes: int = MAX_BYTES) -> dict[str, Any]:
        """The RESULT of ``op`` on the target as it is now; ClrError when refused.

        ``runtime`` in ``args`` is an index into :attr:`runtimes` as they are now.
        A runtime that came or went since makes the helper open the target again;
        the call still goes to the one that was meant, or fails if that is gone.

        With ``threads`` the helper gets every thread's registers, and each row
        that has a ``tid`` says in ``stable`` whether that thread stood still
        meanwhile. ``max_bytes`` bounds what is read from a process."""
        end = time.monotonic() + timeout_s
        meant = self.runtimes
        with self.in_use():
            async with _until(end, op), self.lock:
                modules = await self.ready(end, max_bytes)
                assert self._host is not None
                args = self._renumbered(args, meant)
                if self.path is not None:
                    result = await self._host.call(op, args, memory=None,
                                                   timeout_s=_left(end, _WORKING))
                    if threads:
                        _mark_stable(result, None, {})
                    return result
                memory = self._memory(end, max_bytes)
                before, complete = await self._threads() if threads else ([], True)
                fresh = await self._host.call(
                    "refresh", {"modules": _for_helper(modules), "threads": before},
                    memory=memory, timeout_s=_left(end, _WORKING))
                if fresh["stop"]:
                    raise cut_short(fresh["stop"], op, memory.error)
                result = await self._host.call(op, args, memory=memory,
                                               timeout_s=_left(end, _WORKING))
                if threads:
                    _mark_stable(result, before, await self._threads_again(end))
                # what stays missing for good is counted in both
                result["holes"] = max(result["holes"], fresh["holes"])
                if not complete:
                    result["holes"] += 1
                return result

    # ------------------------------------------------- for ClrSessions only ----

    @contextlib.contextmanager
    def in_use(self) -> Iterator[None]:
        self.users += 1
        if self.timer is not None:
            self.timer.cancel()
            self.timer = None
        try:
            yield
        finally:
            self.users -= 1
            self.last_used = time.monotonic()
            if not self.users:
                self._on_idle(self)

    async def ready(self, end: float, max_bytes: int, *, retry: bool = False) -> list[_Module]:
        """Have a helper that has the target open, with the runtimes it has now.
        Needs the lock; returns the modules of a process. ``retry``: open it again
        if the last time left something out that may be there now."""
        if self.closed:
            raise _closed()
        usable = self._host is not None and bool(self.opened) and await self._host.settled()
        modules = await self._modules() if self.path is None else []
        # ClrMD never looks at the module list again, so a refresh would not do
        if usable and not (retry and self._is_provisional()) \
                and _runtime_modules(modules, self.runtimes) == self._loaded:
            return modules
        self.opened = {}
        await self._open(modules, end, max_bytes)
        return modules

    async def close(self, *, patient: bool = False) -> None:
        """End the helper, and with it a call in hand; no other will start.
        ``patient``: let a cancelled call finish first."""
        self.closed = True
        if self.timer is not None:
            self.timer.cancel()
        if self._starting is not None:
            self._starting.cancel()
            await asyncio.wait({self._starting})
        if self._host is not None:
            try:
                if patient:
                    await self._host.settled()
            finally:
                await self._host.close()

    # -------------------------------------------------------------- opening ----

    def _is_provisional(self) -> bool:
        return bool(self.opened.get("stop")) or not any(
            row.get("status") in ("ready", "unsupported") for row in self.runtimes)

    def _renumbered(self, args: dict[str, Any], meant: list[dict[str, Any]]) -> dict[str, Any]:
        """``args`` with the index that the runtime has now, when the caller took
        it from an earlier list."""
        if meant is self.runtimes or "runtime" not in args:
            return args
        old = next((row for row in meant if row.get("index") == args["runtime"]), None)
        if old is None:
            return args
        name, known = _leaf(old.get("module")), {row.get("base") for row in meant}
        now = [row for row in self.runtimes if _leaf(row.get("module")) == name]
        # the same place, or else the only one that is new: it has moved
        found = [row for row in now if row.get("base") == old.get("base")] \
            or [row for row in now if row.get("base") not in known]
        if len(found) != 1:
            raise ClrError("module_not_found", f"the .NET runtime {name} at {old.get('base')} "
                           "is no longer loaded", "action='runtimes' lists those that are")
        return {**args, "runtime": found[0].get("index")}

    async def _open(self, modules: list[_Module], end: float, max_bytes: int) -> None:
        what = f"pid {self.pid}" if self.path is None else self.path.name
        copies: list[dac.Copy] = []
        if self.path is not None:
            arch = await asyncio.to_thread(_dump_arch, self.path)
            target: dict[str, Any] = {"source": "dump", "path": str(self.path)}
            result = await self._open_with(arch, target, self._settings.dac_path, end, max_bytes)
        else:
            arch = "x86" if _is_wow64(modules) else "x64"
            target = {"source": "live", "pid": self.pid, "arch": arch,
                      "modules": _for_helper(modules), "threads": []}
            result = await self._open_with(arch, target, self._settings.dac_path, end, max_bytes)
            copies = await self._dacs_from_target(modules, result)
            if copies:
                try:
                    result = await self._open_with(arch, target, str(copies[0].path),
                                                   end, max_bytes)
                except BaseException:
                    for copy in copies:
                        copy.discard()
                    raise
                self._refused |= {_which(row) for row in result["data"]["runtimes"]
                                  if row.get("status") == "dac_untrusted"}
        runtimes = result["data"]["runtimes"]
        for copy in copies:
            if not _claim(copy, runtimes):
                await asyncio.to_thread(copy.discard)
        if not runtimes:
            if result["stop"]:
                raise cut_short(result["stop"], f"{what}: no .NET runtime was found yet")
            if result["holes"]:
                raise unsure(what, result["holes"], KERNEL_HINT if self.path is None else
                             "the dump lacks memory: take a full one")
            self.runtimes = []
            raise ClrError("no_clr", f"{what} has no .NET runtime loaded")
        self.opened, self.runtimes = result, runtimes
        self._loaded = _runtime_modules(modules, runtimes)

    async def _open_with(self, arch: str, target: dict[str, Any], dac_path: str, end: float,
                         max_bytes: int) -> dict[str, Any]:
        """What ``open`` says in a new helper."""
        if self._host is not None:
            await self._host.close()
        host = await self._start(arch)
        cfg = self._settings
        await asyncio.to_thread(cfg.dac_cache.mkdir, parents=True, exist_ok=True)
        args = {**target, "dac": {"path": dac_path, "allow_download": cfg.allow_download,
                                  "servers": cfg.servers, "cache_dir": str(cfg.dac_cache)}}
        memory = self._memory(end, max_bytes) if self.path is None else None
        result = await host.call("open", args, memory=memory, timeout_s=_left(end, _WORKING))
        rows = result["data"].get("runtimes")
        if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
            raise ClrError("clr_helper_failed", "the .NET helper opened the target "
                           "without a list of runtimes")
        return result

    async def _start(self, arch: str) -> ClrHost:
        """A new helper, unless :meth:`close` comes first."""
        async def start() -> None:
            self._host = await ClrHost.start(
                self._settings.helper_dir / f"win-{arch}" / "pry-clrhost.exe")

        if self.closed:
            raise _closed()
        self._host = None
        starting = self._starting = asyncio.create_task(start())
        starting.add_done_callback(forget)
        try:
            await asyncio.wait({starting})
        except asyncio.CancelledError:
            starting.cancel()
            raise
        if self.closed or starting.cancelled():
            raise _closed()
        starting.result()
        assert self._host is not None
        return self._host

    async def _dacs_from_target(self, modules: list[_Module],
                                result: dict[str, Any]) -> list[dac.Copy]:
        """The target's own debugging DLLs for the runtimes that lack one, or have
        only one that was refused. The helper checks them just as strictly."""
        copies = []
        paths = {module.base: module.path for module in modules}
        for row in result["data"]["runtimes"]:
            status = row.get("status")
            if status != "dac_missing" and (status != "dac_untrusted"
                                            or _which(row) in self._refused):
                continue
            folder = str(PureWindowsPath(paths.get(_int(row.get("base")), "")).parent)
            if folder != ".":
                copy = await dac.from_target(self.client, folder, dac.names(row),
                                             self._settings.dac_cache)
                if copy is not None:
                    copies.append(copy)
        return copies

    # ----------------------------------------------------- the live process ----

    def _memory(self, end: float, max_bytes: int) -> MemoryService:
        client, pid = self.client, self.pid

        async def read(address: int, size: int, left: float) -> bytes:
            return await client.mem_read(pid, address, size, "user", timeout=left)

        return MemoryService(read, timeout_s=_left(end, _READING), max_bytes=max_bytes)

    async def _modules(self) -> list[_Module]:
        rows = await self.client.mem_modules(self.pid)
        return [_Module(_int(row.get("base")), _int(row.get("size")), _leaf(row.get("name")),
                        str(row.get("path") or "")) for row in rows]

    async def _threads(self) -> tuple[list[dict[str, Any]], bool]:
        """The threads with their registers, and whether that is all of them."""
        listed = await self.client.thread_list(pid=self.pid, with_context=True)
        if not listed.get("ok", True):
            raise RuntimeError(str(listed.get("error") or "the thread list failed"))
        return [{"tid": int(row["tid"]), "teb": hex(_int(row.get("teb"))),
                 "regs": dict(row.get("context_regs") or {})}
                for row in listed.get("threads") or ()], not listed.get("truncated")

    async def _threads_again(self, end: float) -> dict[int, tuple[Any, Any]]:
        """Where each thread is now; nothing if that cannot be had any more."""
        try:
            async with asyncio.timeout(_left(end, _CHECKING)):
                return _places((await self._threads())[0])
        except (RuntimeError, TimeoutError):
            return {}


class ClrSessions:
    """The sessions of this orchestrator, at most ``max_helpers`` at a time.

    A process is known by its view, pid and start time: Windows uses pids
    again. ``live`` and ``dump`` return an open session with a runtime in it,
    or raise what keeps them from it."""

    def __init__(self, cfg: PryConfig, artifacts_dir: Path) -> None:
        self._settings = _Settings.of(cfg, artifacts_dir)
        self._sessions: dict[tuple[Any, ...], ClrSession] = {}
        self._closing = 0                 # helpers on their way out
        self._freed = asyncio.Event()     # a session was closed or is idle now
        self._tasks: set[asyncio.Task[None]] = set()
        self._unknown = itertools.count(1)

    async def live(self, c: Any, *, view: str, pid: int, timeout_s: float,
                   max_bytes: int = MAX_BYTES) -> ClrSession:
        """The session of a process; ``c`` is the agent client of ``view``."""
        end = time.monotonic() + timeout_s
        async with _until(end, f"opening pid {pid}"):
            rows = await c.mem_processes()
            row = next((row for row in rows if _int(row.get("pid")) == pid), None)
            started = _int(row.get("create_time_100ns")) if row is not None else 0
            # without a start time there is no telling: such a session is not shared
            key = (view, pid, started, 0 if started else next(self._unknown))
            for old in list(self._sessions.values()):
                if (old.view, old.pid) == (view, pid) and old.key != key and not old.users:
                    await self._drop(old)
            if row is None:
                raise ClrError("process_gone", f"pid {pid} is not running",
                               "process_manage(action='list') shows what is")

            def new() -> ClrSession:
                return ClrSession(self._settings, self._idle, key=key, view=view, pid=pid)

            return await self._get(key, new, end, max_bytes, c)

    async def dump(self, path: Path, *, timeout_s: float) -> ClrSession:
        """The session of a process dump on this PC."""
        end = time.monotonic() + timeout_s
        async with _until(end, f"opening {path.name}"):
            try:
                path = await asyncio.to_thread(path.resolve, strict=True)
                stat = await asyncio.to_thread(path.stat)
            except OSError as exc:
                raise _unopenable(path, exc) from None
            key = ("dump", str(path), stat.st_mtime_ns, stat.st_size)

            def new() -> ClrSession:
                return ClrSession(self._settings, self._idle, key=key, path=path)

            return await self._get(key, new, end, MAX_BYTES, None)

    async def close(self, *, view: str = "", pid: int = 0, path: Path | None = None) -> int:
        """Close what matches, calls in hand included; everything without
        arguments. How many that were. ``path``: the dump there, and nothing else;
        no helper has the file open any more afterwards."""
        if path is None:
            chosen = [session for session in self._sessions.values()
                      if view in ("", session.view) and pid in (0, session.pid)]
            return sum(await asyncio.gather(*map(self._drop, chosen)))
        file = os.path.normcase(await asyncio.to_thread(path.resolve))
        closed = sum(await asyncio.gather(*[
            self._drop(session) for session in list(self._sessions.values())
            if session.path is not None and os.path.normcase(session.path) == file]))
        # one that failed to open, or was idle for too long, may still be ending
        if self._tasks:
            await asyncio.wait(set(self._tasks))
        return closed

    async def close_all(self) -> None:
        await self.close()
        while self._tasks:
            await asyncio.wait(set(self._tasks))

    async def _get(self, key: tuple[Any, ...], new: Callable[[], ClrSession], end: float,
                   max_bytes: int, client: Any) -> ClrSession:
        if not self._settings.enabled:
            raise ClrError("feature_disabled", ".NET inspection is off",
                           "set clr.enabled in the config")
        while True:
            session = self._sessions.get(key)
            if session is None:
                if len(self._sessions) + self._closing >= self._settings.max_helpers:
                    await self._make_room()
                    continue
                session = self._sessions[key] = new()
            with session.in_use():
                async with session.lock:
                    if session.closed:        # while we waited: start over
                        continue
                    session.client = client
                    try:
                        await session.ready(end, max_bytes, retry=True)
                    except BaseException:
                        if not session.opened and self._remove(session):
                            self._spawn_close(session)
                        raise
                    return session

    async def _make_room(self) -> None:
        """Close the session unused for longest, or wait for one to be idle."""
        idle = [session for session in self._sessions.values() if not session.users]
        if idle and not self._closing:
            await self._drop(min(idle, key=lambda session: session.last_used))
        else:
            self._freed.clear()
            await self._freed.wait()

    def _idle(self, session: ClrSession) -> None:
        self._freed.set()
        if not session.closed:
            session.timer = asyncio.get_running_loop().call_later(
                self._settings.idle_close_s, self._expire, session)

    def _expire(self, session: ClrSession) -> None:
        if not session.users and self._remove(session):
            self._spawn_close(session)

    def _remove(self, session: ClrSession) -> bool:
        """Take it off the list; whoever does has to :meth:`_finish` it."""
        if self._sessions.get(session.key) is not session:
            return False
        del self._sessions[session.key]
        session.closed = True
        self._closing += 1
        return True

    async def _finish(self, session: ClrSession, patient: bool) -> None:
        try:
            await session.close(patient=patient)
        finally:
            self._closing -= 1
            self._freed.set()

    async def _drop(self, session: ClrSession) -> bool:
        if not self._remove(session):
            return False
        await self._finish(session, False)
        return True

    def _spawn_close(self, session: ClrSession) -> None:
        task = asyncio.create_task(self._finish(session, True))
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)


def _closed() -> ClrError:
    return ClrError("clr_helper_failed", "the session was closed meanwhile", "call again")


def _unopenable(path: Path, exc: OSError) -> ClrError:
    return ClrError("file_not_found", f"cannot open {path.name}: {exc.strerror or exc}")


def _int(value: Any) -> int:
    """A number that may come as text, ``"0x7ff8..."`` too; 0 if it is none."""
    try:
        return int(str(value), 0)
    except ValueError:
        return 0


def _which(runtime: dict[str, Any]) -> tuple[Any, Any]:
    """What tells a runtime from another one that is loaded in its place later."""
    return runtime.get("base"), runtime.get("version")


def _leaf(name: Any) -> str:
    return PureWindowsPath(str(name or "")).name


def _runtime_modules(modules: list[_Module],
                     runtimes: list[dict[str, Any]]) -> set[tuple[int, str]]:
    """Base and name of the modules that hold a runtime: by name, or as the helper
    found them. In a single-file app that is the program itself."""
    names = {*_RUNTIMES, *(_leaf(row.get("module")).lower() for row in runtimes)}
    bases = {_int(row.get("base")) for row in runtimes}
    return {(module.base, module.name.lower()) for module in modules
            if module.name.lower() in names or module.base in bases}


def _is_wow64(modules: list[_Module]) -> bool:
    return any(module.name.lower() == "wow64.dll" or "\\syswow64\\" in module.path.lower()
               for module in modules)


def _for_helper(modules: list[_Module]) -> list[dict[str, Any]]:
    return [{"base": hex(module.base), "size": module.size, "name": module.name}
            for module in modules]


def _claim(copy: dac.Copy, runtimes: list[dict[str, Any]]) -> bool:
    """Whether a runtime uses this copy; it is told where the copy is from."""
    used = False
    for row in runtimes:
        found = row.get("dac")
        if row.get("status") == "ready" and isinstance(found, dict) \
                and str(found.get("sha256") or "").lower() == copy.sha256:
            found["origin"] = "target"
            used = True
    return used


def _places(threads: list[dict[str, Any]]) -> dict[int, tuple[Any, Any]]:
    """Instruction and stack pointer by thread id, where they are known."""
    found = {}
    for thread in threads:
        regs = thread["regs"]
        ip, sp = regs.get("rip", regs.get("eip")), regs.get("rsp", regs.get("esp"))
        if ip is not None and sp is not None:
            found[thread["tid"]] = (ip, sp)
    return found


def _mark_stable(result: dict[str, Any], before: list[dict[str, Any]] | None,
                 after: dict[int, tuple[Any, Any]]) -> None:
    """Say of each thread's rows whether it was in one place before and after;
    in a dump (no ``before``) it always was."""
    was = _places(before or [])
    for row in result["data"].get("rows") or ():
        if isinstance(row, dict) and "tid" in row:
            tid = row["tid"]
            row["stable"] = before is None or (tid in was and was[tid] == after.get(tid))


def _dump_arch(path: Path) -> str:
    """The bitness of a dump, from its SystemInfoStream."""
    try:
        with path.open("rb") as file:
            head = file.read(16)
            if len(head) < 16 or head[:4] != b"MDMP":
                raise ClrError("bad_arg", f"{path.name} is not a dump of a process")
            count, at = struct.unpack_from("<II", head, 8)
            file.seek(at)
            table = file.read(min(count, _MAX_STREAMS) * 12)
            for kind, size, rva in struct.iter_unpack("<III", table[:len(table) // 12 * 12]):
                if kind == 7 and size >= 2:
                    file.seek(rva)
                    machine = int.from_bytes(file.read(2), "little")
                    if machine not in _ARCH_OF_DUMP:
                        raise ClrError("clr_unsupported", f"{path.name} is from a processor "
                                       f"of type {machine}; only x64 and x86 are supported")
                    return _ARCH_OF_DUMP[machine]
    except OSError as exc:
        raise _unopenable(path, exc) from None
    raise ClrError("bad_arg", f"{path.name} does not say what processor it is from")
