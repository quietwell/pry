"""One helper per inspected process or dump, kept for the next call."""
from __future__ import annotations

import asyncio
import contextlib
import itertools
import logging
import os
import time
from collections.abc import AsyncIterator, Callable, Iterator
from dataclasses import dataclass
from pathlib import Path, PureWindowsPath
from typing import Any, NamedTuple

from ..config import PryConfig, _project_root
from ..agent_client._errors import AgentRpcError, is_unimplemented
from ..heap.reader import MAX_BYTES
from . import dac, files, hidden
from .dumpfile import NO_MODULES, DumpMemory, doubt_about, look_into, unopenable
from .errors import ClrError, quoted
from .host import (CLOSED_HINT, KERNEL_HINT, LACKS_HINT, REFUSED, REPORT_HINT, ClrHost, cut_short,
                   detached, lost_in, set_gaps, unsure)
from .memory import MemoryService

# Of the time a call has left: reads end first, so that the helper can still
# answer, and the helper is cancelled early enough to hand over what it has.
_READING = 0.85
_WORKING = 0.92
_CHECKING = 0.8           # for the second look at the threads

_RUNTIMES = ("clr.dll", "coreclr.dll")

# a status that only the bridge gives: part of the runtime's own module cannot be read
_UNREADABLE = "unreadable"

# the reason of a runtime that can be inspected, but in which there is nothing to see
NOT_STARTED = "nothing has started in it yet: it has no application domain, no thread and no heap"
NOT_SEEN = "nothing is seen running in it, but not all that could show it was readable"

_UNSEEN_HINT = ("a program can change its module list, and which files are in its memory could not "
                "be seen; the other view may show it")
_SMALL_HINT = ("a program can change its module list, and this dump does not hold what else was in "
               "its memory; a full one does")
_BY_HAND_HINT = ("a program can load its runtime by hand, which leaves no trace in Windows: "
                 "memory_manage(action='regions') shows large private memory with code in it")

log = logging.getLogger(__name__)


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
    dac_room: Path        # for copies of the target that nobody has checked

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
            dac_cache=artifacts_dir.absolute() / "clr" / "dac",
            dac_room=artifacts_dir.absolute() / "clr" / "incoming")


class _Bounds(NamedTuple):
    end: float
    max_bytes: int


class _Hidden(NamedTuple):
    module: _Module       # as the helper gets it
    shown: str            # what the file is called
    listed_as: str        # what the module list calls it; "" if it is not in there


class _Closer(NamedTuple):
    """What a look at the memory shows that the module list does not."""

    found: list[hidden.Found]
    unknown: int          # program files there that nobody could tell anything of
    names: list[str]      # of the modules in the list, and of the files in memory
    is_whole: bool        # it was known which files are in memory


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
        self._opening: asyncio.Task[None] | None = None
        self._loaded: set[tuple[int, str]] = set()    # the runtimes' modules at the open
        # by base: what is a runtime although the module list does not say so
        self._hidden: dict[int, _Hidden] = {}
        # runtimes of which the target's own DLL was tried and refused: status and reason
        self._refused: dict[tuple[Any, Any], tuple[str, str]] = {}

    async def call(self, op: str, args: dict[str, Any], *, timeout_s: float,
                   threads: bool = False, max_bytes: int = MAX_BYTES,
                   save_to: Path | None = None) -> dict[str, Any]:
        """The RESULT of ``op`` on the target as it is now; ClrError when refused.
        Its ``gaps`` count what is missing by reason, and ``holes`` is their sum;
        ``lost`` tells whether the same metadata is missing as in another one.

        ``runtime`` in ``args`` is an index into :attr:`runtimes` as they are now.
        A runtime that came or went since makes the helper open the target again;
        the call still goes to the one that was meant, or fails if that is gone.

        With ``threads`` the helper gets every thread's registers, and each row
        that has a ``tid`` says in ``stable`` whether that thread stood still
        meanwhile. ``max_bytes`` bounds what is read from a process. The file that
        comes with the answer goes into the folder ``save_to``."""
        end = time.monotonic() + timeout_s
        meant = self.runtimes
        with self.in_use():
            async with _until(end, op), self.lock:
                modules = await self.ready(end, max_bytes)
                assert self._host is not None
                args = self._renumbered(args, meant)
                if self.path is not None:
                    result = await self._ask(op, args, None, end, save_to)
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
                result = await self._ask(op, args, memory, end, save_to)
                if threads:
                    _mark_stable(result, before, await self._threads_again(end))
                result["lost"] = lost_in(fresh, result)
                # what stays missing for good is counted in both
                gaps = {reason: max(result["gaps"].get(reason, 0), fresh["gaps"].get(reason, 0))
                        for reason in result["gaps"] | fresh["gaps"]}
                if not complete:             # threads without registers, as good as refused
                    gaps[REFUSED] = gaps.get(REFUSED, 0) + 1
                set_gaps(result, gaps)
                return result

    async def _ask(self, op: str, args: dict[str, Any], memory: MemoryService | None,
                   end: float, save_to: Path | None) -> dict[str, Any]:
        assert self._host is not None
        try:
            result = await self._host.call(op, args, memory=memory,
                                           timeout_s=_left(end, _WORKING))
            if save_to is not None and isinstance(made := result["data"].get("row"), dict):
                await _save(self._host, made, result["data"].pop("bytes", None), save_to, end)
            return result
        except ClrError as exc:
            row = next((row for row in self.runtimes if row.get("index") == args.get("runtime")),
                       None)
            status = row.get("status") if row is not None else ""
            if exc.kind not in ("dac_missing", "dac_untrusted") or status == exc.kind \
                    or row is None or status not in ("dac_untrusted", _UNREADABLE):
                raise
            # this helper knows only what it saw itself; the row is right
            what, why = quoted(row.get("module")), row.get("reason")
            if status == "dac_untrusted":
                raise ClrError("dac_untrusted",
                               f"the debugging DLL for {what} was refused: {why}") from None
            raise ClrError("read_failed", f"{what} cannot be inspected: {why}",
                           LACKS_HINT if self.path is not None else CLOSED_HINT) from None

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
        await self._opening_is_over()
        if self.closed:
            raise _closed()
        usable = self._host is not None and bool(self.opened) and await self._host.settled()
        modules = await self._modules() if self.path is None else []
        # ClrMD never looks at the module list again, so a refresh would not do
        if usable and not (retry and self._is_provisional()) \
                and _runtime_modules(modules, self.runtimes) == self._loaded:
            return modules
        if self.closed:
            raise _closed()
        self.opened = {}
        opening = self._opening = detached(self._open(modules, end, max_bytes))
        try:
            await asyncio.shield(opening)
        except asyncio.CancelledError:
            caller = asyncio.current_task()
            if opening.cancelled() and caller is not None and not caller.cancelling():
                raise _closed() from None         # by close(), not by our caller
            if not opening.cancelling():
                opening.cancel()
            raise
        return self._with_hidden(modules)

    async def close(self, *, patient: bool = False) -> None:
        """End the helper, and with it a call in hand; no other will start.
        ``patient``: let a cancelled call finish first. Only for a task of its own:
        what a cancellation leaves out here, nobody does."""
        self.closed = True
        if self.timer is not None:
            self.timer.cancel()
        try:
            await self._opening_is_over(cancel=True)
            if patient and self._host is not None:
                await self._host.settled()
        finally:
            if self._host is not None:
                await self._host.close()

    # -------------------------------------------------------------- opening ----

    def _is_provisional(self) -> bool:
        return bool(self.opened.get("stop")) or not any(
            row.get("status") in ("ready", "unsupported") for row in self.runtimes) \
            or any(row.get("reason") in (NOT_STARTED, NOT_SEEN) for row in self.runtimes)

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
            raise ClrError("module_not_found", f"the .NET runtime {quoted(name)} at "
                           f"{hex(_int(old.get('base')))} is no longer loaded",
                           "action='runtimes' lists those that are")
        return {**args, "runtime": found[0].get("index")}

    async def _opening_is_over(self, *, cancel: bool = False) -> None:
        """Wait for an open that its caller left: it still has to clean up."""
        opening = self._opening
        if opening is None or opening.done():
            return
        if cancel and not opening.cancelling():      # twice would cut the cleaning short
            opening.cancel()
        await asyncio.wait({opening})

    async def _open(self, modules: list[_Module], end: float, max_bytes: int) -> None:
        """Find the runtimes, in a new helper. It runs in a task of its own, which
        is cancelled once at most, so each ``finally`` in it gets to its end."""
        cfg = self._settings
        await asyncio.to_thread(dac.tidy, cfg.dac_cache, cfg.dac_room)
        bounds = _Bounds(end, max_bytes)
        if self.path is not None:
            arch, listed, doubt = await asyncio.to_thread(look_into, self.path)
            result = await self._open_with(arch, modules, bounds)
            if _is_empty(result):
                raise self._nothing(result, doubt, await self._look_closer(listed, bounds))
        else:
            listed = [(module.base, module.name) for module in modules]
            doubt = doubt_about(listed)
            arch, result = await self._open_as(modules, bounds)
            if _is_empty(result):
                closer = await self._look_closer(listed, bounds)
                if closer.found:
                    self._hidden = {
                        it.base: _Hidden(_Module(it.base, it.size, it.name, it.file), it.shown,
                                         dict(listed).get(it.base, "")) for it in closer.found}
                    modules = self._with_hidden(modules)
                    arch, result = await self._open_as(modules, bounds)
                if _is_empty(result):
                    raise self._nothing(result, doubt, closer)
            result = await self._open_with_own_dacs(arch, modules, result, bounds)
        runtimes = result["data"]["runtimes"]
        if not runtimes:
            raise cut_short(result["stop"], f"{self._what}: no .NET runtime was found yet")
        if doubt not in ("", NO_MODULES) and not result["holes"]:
            set_gaps(result, {REFUSED: 1})         # there may be another one
        for row in runtimes:
            if row.get("status") == "ready":
                await asyncio.to_thread(dac.used, cfg.dac_cache, _sha256_of(row))
            if (it := self._hidden.get(_int(row.get("base")))) is not None:
                row["module"] = it.shown
                if it.listed_as.lower() != it.shown.lower():
                    row["listed_as"] = it.listed_as
        result["data"]["runtimes"] = runtimes = self._that_run(runtimes)
        self.opened, self.runtimes = result, runtimes
        self._loaded = _runtime_modules(modules, runtimes)

    def _that_run(self, rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """``rows`` without files that a program has only mapped: a runtime that the
        module list does not show, and in which nothing was ever started. Where that is
        not certain, or where the program may start the runtime that it has loaded, the
        ``reason`` says what is not seen."""
        only_files = [row for row in rows if "listed_as" in row and row.get("started", True) is False]
        if only_files and len(only_files) == len(rows):
            self._hidden = {}
            names = ", ".join(quoted(row.get("module")) for row in only_files[:3])
            raise ClrError("no_clr", f"{self._what} has no .NET runtime that runs: {names} is mapped "
                           "into its memory, but nothing was ever started in it (no application "
                           "domain, no thread and no heap)",
                           "programs map such a file to look into it, as scanners and viewers do. "
                           "If this one starts .NET later, call again")
        for row in rows:
            if "started" in row:
                row["reason"] = NOT_STARTED if row.pop("started") is False else NOT_SEEN
        return [row for row in rows if row not in only_files]

    @property
    def _what(self) -> str:
        return f"pid {self.pid}" if self.path is None else quoted(self.path.name)

    async def _look_closer(self, listed: list[tuple[int, str]], bounds: _Bounds) -> _Closer:
        """Look for a runtime that the module list, base and name of each, does
        not show. Only for when there is none in it: this takes some reads."""
        names = [name for _, name in listed]
        if self.path is not None:
            dump = await asyncio.to_thread(DumpMemory, self.path)
            images = dump.images

            async def read(spans: list[tuple[int, int]]) -> list[bytes]:
                return await asyncio.to_thread(dump.read, spans)
        else:
            memory, images = self._memory(bounds.end, bounds.max_bytes), await self._images()

            async def read(spans: list[tuple[int, int]]) -> list[bytes]:
                _, parts = await memory.serve(spans)
                if memory.stop:
                    raise cut_short(memory.stop, f"{self._what}: no .NET runtime was found yet",
                                    memory.error)
                return parts
        found, unknown = await hidden.find(images, dict(listed), read)
        return _Closer(found, unknown, names + [image.name for image in images], bool(images))

    async def _images(self) -> list[hidden.Image]:
        """The program files in the memory of the process; none if nobody can tell."""
        try:
            return hidden.images_of(
                (await self.client.query_regions(self.pid, want_names=True))["regions"])
        except AgentRpcError as exc:
            if not is_unimplemented(exc):         # an older agent
                raise
        except RuntimeError:
            pass
        return []

    def _nothing(self, result: dict[str, Any], doubt: str, closer: _Closer) -> ClrError:
        """The error for an open that found no runtime. That there is none is said
        only if nothing speaks for one, and never on the word of the module list
        alone: that belongs to the program."""
        is_live = self.path is None
        hint = _BY_HAND_HINT if closer.is_whole else _UNSEEN_HINT if is_live else _SMALL_HINT
        maybe = f"{self._what}: no .NET runtime was found, but "
        if closer.found:
            it = closer.found[0]
            return ClrError("read_failed", f"{self._what}: {quoted(it.shown)} is in its memory at "
                            f"{hex(it.base)}, which its module list does not show, and could "
                            "not be opened",
                            CLOSED_HINT if is_live else "a program can change that list; inspect "
                            "it while it runs (pid=), where that does not matter")
        if doubt:                    # every process has modules, and they have names
            return ClrError("read_failed", f"{maybe}{doubt}, so there may be one",
                            "try the other view, or a dump" if is_live else
                            "the dump is damaged: take another one")
        if result["holes"]:
            return unsure(self._what, result["holes"], KERNEL_HINT if is_live else LACKS_HINT)
        sign, loader = hidden.sign_of_net(closer.names), hidden.loader_of_net(closer.names)
        if sign:
            return ClrError("read_failed", f"{maybe}{sign} is loaded, which only a .NET program "
                            "has, so there is one that the program hides, or it has not started "
                            "yet", hint)
        if closer.unknown:
            return ClrError("read_failed", f"{maybe}{closer.unknown} of the program files in its "
                            "memory have no readable header, so one may be the runtime", hint)
        if loader and not closer.is_whole:
            return ClrError("read_failed", f"{maybe}{loader} is loaded, which starts .NET, so "
                            "there may be one that its module list does not show", hint)
        self.runtimes = []
        if closer.is_whole:
            return ClrError("no_clr", f"{self._what} has no .NET runtime loaded: none is in its "
                            "module list or among the program files in its memory",
                            f"{loader} is loaded, which starts .NET, so one may follow"
                            if loader else "")
        return ClrError("no_clr", f"{self._what} has no .NET runtime in its module list", hint)

    async def _open_as(self, modules: list[_Module],
                       bounds: _Bounds) -> tuple[str, dict[str, Any]]:
        """The bitness of the process, and what ``open`` says in a helper of that."""
        arch, is_certain = await self._bitness(modules)
        first = await self._open_with(arch, modules, bounds)
        rows = first["data"]["runtimes"]
        other = "x64" if arch == "x86" else "x86"
        # a runtime says what it is in its own header
        if not (all(row.get("arch") == other for row in rows) if rows else
                arch == "x86" and not is_certain):
            return arch, first
        second = await self._open_with(other, modules, bounds)
        if second["data"]["runtimes"]:
            return other, second
        if rows:                          # then the first helper is the better one
            return arch, await self._open_with(arch, modules, bounds)
        # nothing in both: that is as certain as the less certain of them
        return other, first if first["stop"] or first["holes"] else second

    async def _bitness(self, modules: list[_Module]) -> tuple[str, bool]:
        """``x64`` or ``x86``, and whether that is certain. The names of modules
        only raise the question, since any program can load a wow64.dll; the
        registers of its threads come from Windows and answer it."""
        if not any(module.name.lower() == "wow64.dll" or "\\syswow64\\" in module.path.lower()
                   for module in modules):
            return "x64", False
        try:
            threads, _ = await self._threads()
        except AgentRpcError:
            raise
        except RuntimeError:
            threads = []
        known = {name for thread in threads for name in thread["regs"]}
        if "eip" in known or "rip" in known:
            return "x86" if "eip" in known else "x64", True
        return "x86", False

    async def _open_with_own_dacs(self, arch: str, modules: list[_Module], result: dict[str, Any],
                                  bounds: _Bounds) -> dict[str, Any]:
        """``result``, or that of a new open in which runtimes without a good
        debugging DLL have the target's own. The helper checks those as strictly
        as any other. One is tried at a time, because the helper takes one path;
        those that it accepted before are in the cache by then."""
        cfg = self._settings
        paths = {module.base: module.path for module in modules}
        ready = {_which(row) for row in result["data"]["runtimes"] if row.get("status") == "ready"}
        said: dict[tuple[Any, Any], list[tuple[str, str]]] = {}       # status and reason
        accepted: set[str] = set()
        asked: set[tuple[Any, Any]] = set()
        allowance = dac.Allowance(dac.MAX_BYTES)
        _collect(said, result)
        while len(asked) < dac.MAX_COPIES and allowance.left > 0:
            row = next((row for row in result["data"]["runtimes"]
                        if row.get("status") in ("dac_missing", "dac_untrusted")
                        and _which(row) not in asked | self._refused.keys()), None)
            if row is None:
                break
            asked.add(_which(row))
            folder = str(PureWindowsPath(paths.get(_int(row.get("base")), "")).parent)
            if folder == ".":
                continue
            async with dac.fetched(self.client, folder, dac.names(row), cfg.dac_room,
                                   allowance) as copy:
                if copy is None:
                    continue
                result = await self._open_with(arch, modules, bounds, copy=copy)
                _collect(said, result)
                if any(other.get("status") == "ready" and _sha256_of(other) == copy.sha256
                       for other in result["data"]["runtimes"]):
                    accepted.add(copy.sha256)
                    await asyncio.to_thread(copy.keep, cfg.dac_cache)
                else:
                    status, reason = said[_which(row)][-1]
                    self._refused[_which(row)] = status, "; ".join(
                        part for part in reason.split("; ") if "(target)" in part)
        if ready - {_which(row) for row in result["data"]["runtimes"]
                    if row.get("status") == "ready"}:
            # one that has the DLL of the config was without it in the last open
            result = await self._open_with(arch, modules, bounds)
            _collect(said, result)
        for row in result["data"]["runtimes"]:
            if row.get("status") in ("dac_missing", "dac_untrusted"):
                # all that was tried for it counts, not just what the last helper saw
                told = [*said[_which(row)], *filter(None, [self._refused.get(_which(row))])]
                if any(status == "dac_untrusted" for status, _ in told):
                    row["status"] = "dac_untrusted"
                row["reason"] = _joined(*(reason for _, reason in told)) or row.get("reason")
            elif row.get("status") == "ready" and _sha256_of(row) in accepted:
                row["dac"]["origin"] = "target"
        return result

    async def _open_with(self, arch: str, modules: list[_Module], bounds: _Bounds, *,
                         copy: dac.Copy | None = None) -> dict[str, Any]:
        """What ``open`` says in a new helper of this bitness. ``copy``: the DLL
        to try instead of the configured one."""
        if self._host is not None:
            await self._host.close()
        cfg = self._settings
        dac_path = str(copy.path) if copy is not None else cfg.dac_path
        host = self._host = await ClrHost.start(
            cfg.helper_dir / f"win-{arch}" / "pry-clrhost.exe",
            [path for path in (cfg.dac_cache, dac_path, self.path) if path])
        args: dict[str, Any] = {
            "source": "live", "pid": self.pid, "arch": arch, "modules": _for_helper(modules),
            "threads": []} if self.path is None else {"source": "dump", "path": str(self.path)}
        args["dac"] = {"path": dac_path,
                       "allow_download": cfg.allow_download, "servers": cfg.servers,
                       "cache_dir": str(cfg.dac_cache)}
        memory = self._memory(bounds.end, bounds.max_bytes) if self.path is None else None
        result = await host.call("open", args, memory=memory,
                                 timeout_s=_left(bounds.end, _WORKING))
        rows = result["data"].get("runtimes")
        if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
            raise ClrError("clr_helper_failed", "the .NET helper opened the target "
                           "without a list of runtimes", REPORT_HINT)
        for row in rows:
            await self._keep_dac(host, row, bounds.end)
            if row.get("reason"):
                # it does not know that there is a longest call; the tool says what helps
                row["reason"] = str(row["reason"]).replace("; a larger timeout_s helps", "")
            if copy is not None and row.get("reason"):
                # a path is always "config" for the helper
                row["reason"] = row["reason"].replace("(config)", "(target)")
            if row.get("status") in ("dac_missing", "dac_untrusted") and not row.get("version") \
                    and result["holes"]:
                # nobody was asked for a DLL, because nothing tells which one it is
                row["status"] = _UNREADABLE
        return result

    async def _keep_dac(self, host: ClrHost, row: dict[str, Any], end: float) -> None:
        """Put the DLL that the helper has downloaded into the cache. Without that
        it is downloaded again next time."""
        found, cache = row.get("dac"), self._settings.dac_cache
        if not isinstance(found, dict) or found.get("origin") != "symbol_server":
            return
        name, sha256 = found.get("name"), found.get("sha256")
        if not files.is_hash(sha256) or not dac.is_name(name):
            return
        try:
            await files.save(host, sha256, cache / sha256 / name, draft=dac.draft_in(cache),
                             timeout_s=_left(end, _WORKING))
        except (ClrError, OSError) as exc:
            log.info("clr: %s is not kept in the cache: %s", name, exc)

    # ----------------------------------------------------- the live process ----

    def _memory(self, end: float, max_bytes: int) -> MemoryService:
        client, pid = self.client, self.pid

        async def read(address: int, size: int, left: float) -> bytes:
            return await client.mem_read(pid, address, size, "user", timeout=left)

        return MemoryService(read, timeout_s=_left(end, _READING), max_bytes=max_bytes)

    async def _modules(self) -> list[_Module]:
        rows = await self.client.mem_modules(self.pid)
        return self._with_hidden([
            _Module(_int(row.get("base")), _int(row.get("size")), _leaf(row.get("name")),
                    str(row.get("path") or "")) for row in rows])

    def _with_hidden(self, modules: list[_Module]) -> list[_Module]:
        if not self._hidden:
            return modules
        return [module for module in modules if module.base not in self._hidden] \
            + [it.module for it in self._hidden.values()]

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
        async with _until(end, f"opening {quoted(path.name)}"):
            try:
                path = await asyncio.to_thread(path.resolve, strict=True)
                stat = await asyncio.to_thread(path.stat)
            except OSError as exc:
                raise unopenable(path, exc) from None
            key = ("dump", str(path), stat.st_mtime_ns, stat.st_size)

            def new() -> ClrSession:
                return ClrSession(self._settings, self._idle, key=key, path=path)

            return await self._get(key, new, end, MAX_BYTES, None)

    async def close(self, *, view: str = "", pid: int = 0, path: Path | None = None) -> int:
        """Close what matches, calls in hand included; everything without
        arguments. How many that were. ``path``: the dump there, and nothing else;
        no helper has the file open any more afterwards."""
        file = os.path.normcase(path.resolve()) if path is not None else ""
        chosen = [session for session in self._sessions.values()
                  if (view in ("", session.view) and pid in (0, session.pid) if path is None else
                      session.path is not None and os.path.normcase(session.path) == file)]
        # all of them before the first wait, so that a cancellation finds nothing left to do
        closing = [task for session in chosen if (task := self._end(session)) is not None]
        # one that failed to open, or was idle for too long, may still be ending
        waiting = {*closing, *self._tasks} if path is not None else {*closing}
        if waiting:
            await asyncio.wait(waiting)
        return len(closing)

    async def close_all(self) -> None:
        """Close everything, and wait for what was on its way out already."""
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
                        if not session.opened:
                            self._end(session, patient=True)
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
        if not session.users:
            self._end(session, patient=True)

    def _end(self, session: ClrSession, *, patient: bool = False) -> asyncio.Task[None] | None:
        """Take it off the list and close it, in a task that no caller can cancel.
        None if somebody else did so before."""
        if self._sessions.get(session.key) is not session:
            return None
        del self._sessions[session.key]
        session.closed = True
        self._closing += 1

        async def finish() -> None:
            try:
                await session.close(patient=patient)
            finally:
                self._closing -= 1
                self._freed.set()

        task = detached(finish())
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)
        return task

    async def _drop(self, session: ClrSession) -> bool:
        task = self._end(session)
        if task is None:
            return False
        await asyncio.shield(task)
        return True


def _closed() -> ClrError:
    return ClrError("clr_helper_lost", "the session was closed meanwhile", "call again")


def _int(value: Any) -> int:
    """A number that may come as text, ``"0x7ff8..."`` too; 0 if it is none."""
    try:
        return int(str(value), 0)
    except ValueError:
        return 0


def _which(runtime: dict[str, Any]) -> tuple[Any, Any]:
    """What tells a runtime from another one that is loaded in its place later."""
    return runtime.get("base"), runtime.get("version")


def _joined(*reasons: Any) -> str:
    """The helper's reasons of two opens as one text, each part once."""
    return "; ".join(dict.fromkeys(part for reason in reasons
                                   for part in str(reason or "").split("; ") if part))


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


def _is_empty(result: dict[str, Any]) -> bool:
    """No runtime, and that is all that will come."""
    return not result["data"]["runtimes"] and not result["stop"]


def _for_helper(modules: list[_Module]) -> list[dict[str, Any]]:
    return [{"base": hex(module.base), "size": module.size, "name": module.name}
            for module in modules]


async def _save(host: ClrHost, made: dict[str, Any], first: Any, folder: Path,
                end: float) -> None:
    """The assembly that the helper describes in ``made``, into ``folder``."""
    path = folder / files.name_of(made)
    try:
        await files.save(host, made["sha256"], path, draft=files.draft_of(path), first=first,
                         size=made.get("size", 0), timeout_s=_left(end, _WORKING))
    except OSError as exc:
        raise ClrError("write_failed", f"cannot save the assembly: {exc.strerror or exc}") from None


def _sha256_of(runtime: dict[str, Any]) -> str:
    """Of the debugging DLL that this runtime has."""
    found = runtime.get("dac")
    return str(found.get("sha256") or "").lower() if isinstance(found, dict) else ""


def _collect(said: dict[tuple[Any, Any], list[tuple[str, str]]], result: dict[str, Any]) -> None:
    for row in result["data"]["runtimes"]:
        said.setdefault(_which(row), []).append(
            (str(row.get("status")), str(row.get("reason") or "")))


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
