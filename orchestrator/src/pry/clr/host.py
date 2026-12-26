"""One helper process: start it, talk to it, and be sure it goes away."""
from __future__ import annotations

import asyncio
import contextlib
import ctypes
import json
import logging
import os
import shutil
import subprocess
from collections.abc import Coroutine, Iterable
from pathlib import Path
from typing import Any, TypeVar

from ..mitm.proxy import JobObject
from .errors import ClrError, is_control
from .frames import Frame, FrameError, FrameType, decode_read, encode, encode_data, read_frame
from .memory import MemoryService

log = logging.getLogger(__name__)

PROTOCOL = 1
HELLO_S = 20.0            # to start; a virus scanner may look at it first
CANCEL_S = 5.0            # to answer a CANCEL
CLOSE_S = 2.0             # to leave by itself
_KILLED_S = 5.0           # for Windows to end a process that was killed
_LAST_WORDS_S = 1.0       # for the exit code and the end of stderr
_STDERR_KEEP = 64 << 10
_STDERR_TOLD = 1000       # characters of it in an error
_PIPE_LIMIT = 1 << 20

BUILD_HINT = "build it with scripts/build_clrhost.ps1"
REPORT_HINT = ("the next call starts a new helper, but the same call on the same data ends the "
               "same way: report this text. On a running process another moment may do")
# How Windows and .NET end a program that has lost its way. With the helper that was
# always Microsoft's debugging DLL, which does not check all that it reads.
_CRASHES = {
    0xC0000409: "Windows or .NET ended it: its memory was overwritten, or used after it was freed",
    0xC0000374: "Windows ended it: its heap was damaged",
    0xC0000005: "it used memory that is not there",
    0x80000003: "it met a state that cannot be"}
CRASH_HINT = ("mostly data of the target that is damaged, or in the middle of a change, leads "
              "Microsoft's debugging DLL there. The next call starts a new helper, but the same data "
              "ends it again: ask about something else, or, on a running process, at another moment")
CLOSED_HINT = ("the user view cannot read what the program has closed, and the kernel view not what "
               "is paged out: try the other view, or a dump")
LACKS_HINT = "the dump lacks memory: take a full one"
KERNEL_HINT = "a protected process is closed to the user view: use the kernel view"

_STOPS = ("", "read_budget", "timeout", "channel", "cancelled", "helper_memory")
REFUSED = "refused"       # the gap for memory that the target does not give
# The last one is for the debugging DLLs, which the helper downloads itself. No PATH: it
# starts no program, and a DLL that Windows looks for there is one that somebody planted.
_PASSED_ON = ("SystemRoot", "TEMP", "TMP", "HTTPS_PROXY")
# .NET reads it as hex, "0x" or not. The 32-bit one ignores it and ends near 1.2 GiB.
_HEAP_LIMIT = {"x64": 2 << 30, "x86": 1 << 30}
# of job objects
_KILL_ON_CLOSE, _ACTIVE_PROCESSES = 0x2000, 0x8
_EXTENDED_LIMITS, _UI_LIMITS = 9, 4
_ALL_UI_LIMITS = 0xFF     # clipboard, windows of others, desktops, settings, atoms, logging off

T = TypeVar("T")
_detached: set[asyncio.Task[Any]] = set()      # asyncio itself does not keep its tasks


def detached(work: Coroutine[Any, Any, T]) -> asyncio.Task[T]:
    """A task that goes on when whoever waits for it is cancelled. Wait for it
    with ``asyncio.shield``, and nobody has to hold it or look at its error."""
    task = asyncio.create_task(work)
    _detached.add(task)
    task.add_done_callback(_detached.discard)
    task.add_done_callback(forget)
    return task


async def to_the_end(work: Coroutine[Any, Any, T]) -> T:
    """The result of ``work``, which has to be done before anything else, like
    cleaning up: a cancellation meanwhile takes effect after it. Only a second
    one does not wait, and then ``work`` still goes on."""
    task = detached(work)
    try:
        return await asyncio.shield(task)
    except asyncio.CancelledError:
        await asyncio.wait({task})
        raise


class _Job(JobObject):
    """Ends the helper with pry, whatever happens, like the one it is made from. This
    one also keeps it to one process and away from the clipboard and the windows of
    others. ``lacks`` names what of that Windows did not allow."""

    def __init__(self) -> None:
        super().__init__()
        self.lacks: list[str] = []
        if self.available:
            limits = self._api.ExtendedLimit()
            limits.BasicLimitInformation.LimitFlags = _KILL_ON_CLOSE | _ACTIVE_PROCESSES
            limits.BasicLimitInformation.ActiveProcessLimit = 1
            if not self._set(_EXTENDED_LIMITS, limits):
                self.lacks.append("one_process")

    def _set(self, kind: int, limits: Any) -> bool:
        return bool(self._api.kernel32.SetInformationJobObject(
            self._handle, kind, ctypes.addressof(limits), ctypes.sizeof(limits)))

    def assign(self, pid: int) -> bool:
        if not self.available:
            return super().assign(pid)
        if self._set(_UI_LIMITS, ctypes.c_uint32(_ALL_UI_LIMITS)) and super().assign(pid):
            return True
        # Windows refuses these limits when pry is in a job object itself, as the
        # programs of some terminals and services are. The rest works all the same.
        self.lacks.append("ui_limits")
        self._set(_UI_LIMITS, ctypes.c_uint32(0))
        return super().assign(pid)


_told: set[str] = set()


def _tell_once(lacks: Any) -> None:
    """Note what the helper could not give up; docs/CLR.md has what that is about."""
    if isinstance(lacks, list):
        text = ", ".join(str(name)[:40] for name in lacks[:20])
        text = "".join("?" if is_control(char) else char for char in text)
    else:
        text = f"anything, because this is an old one: {BUILD_HINT}"
    if text and text not in _told:
        _told.add(text)
        log.warning("clr: a hostile target can do more to the .NET helper than it should. "
                    "Not in force: %s", text)


def _command(exe: Path) -> list[str]:
    """How to run the helper; tests put their stand-in here."""
    return [str(exe)]


def _environment(arch: str) -> dict[str, str]:
    env = {name: os.environ[name] for name in _PASSED_ON if name in os.environ}
    env["DOTNET_EnableDiagnostics"] = "0"
    env["DOTNET_GCHeapHardLimit"] = hex(_HEAP_LIMIT[arch])
    return env


def cut_short(stop: str, what: str, detail: str = "") -> ClrError:
    """The error for something that ``stop`` left without an answer."""
    kind, error, hint = {
        "read_budget": ("bad_arg", "the read budget was used up", "raise options.max_read_mb"),
        "channel": ("channel_unavailable", "the connection to the target failed",
                    "check target_manage(action='status')"),
        "helper_memory": ("read_failed", "a part of a module's metadata could not be read, and the "
                          "debugging DLL took too much memory over it", "call again, or use a dump "
                          "with full memory"),
    }.get(stop, ("deadline_exceeded", "out of time", "raise timeout_s"))
    return ClrError(kind, f"{what}: {error}" + (f" ({detail})" if detail else ""), hint)


def unsure(what: str, refused: int, hint: str) -> ClrError:
    """The error for "no .NET here" when part of the memory was not readable."""
    return ClrError("read_failed", f"{what}: no .NET runtime was found, but {refused} reads "
                    "were refused, so there may be one", hint)


class ClrHost:
    """A running helper. It takes one call at a time; others wait their turn."""

    def __init__(self, proc: asyncio.subprocess.Process, job: _Job) -> None:
        self.hello: dict[str, Any] = {}
        self._proc = proc
        self._job = job
        self._lock = asyncio.Lock()
        self._last_id = 0
        self._why = ""            # set when it is of no more use, and the reason
        self._is_lost = False     # that reason is no fault of the helper
        self._stderr = bytearray()
        self._drain = detached(self._drain_stderr())
        self._reading: asyncio.Task[Frame] | None = None
        self._winding_up: asyncio.Task[Any] | None = None      # the call being cancelled
        self._ending: asyncio.Task[None] | None = None

    # ------------------------------------------------------- start and end ----

    @classmethod
    async def start(cls, exe: Path, needed: Iterable[Path | str] = ()) -> ClrHost:
        """Run the helper and wait for its HELLO. When that fails or is cancelled,
        the helper is gone before this returns; a caller that is cancelled again
        and again does not have to wait for that, and the helper still goes.

        ``needed``: the files and folders that it will be asked to read. If one is
        on another PC, it has to keep some of its rights to get there."""
        arch = "x86" if exe.parent.name == "win-x86" else "x64"
        if not exe.is_file():
            raise ClrError("clr_helper_missing", f"no {arch} .NET helper at {exe}", BUILD_HINT)
        running = detached(cls._run(exe, arch, [str(path) for path in needed]))
        try:
            host = await asyncio.shield(running)
        except OSError as exc:
            raise ClrError("clr_helper_failed", f"the .NET helper did not start: {exc}",
                           BUILD_HINT) from None
        except asyncio.CancelledError:
            async def unwanted() -> None:
                await (await running).close()

            await to_the_end(unwanted())
            raise
        try:
            async with asyncio.timeout(HELLO_S):
                await host._greet(arch)
        except BaseException as exc:
            silent = isinstance(exc, TimeoutError)

            async def give_up() -> ClrError | None:
                # a busy PC, or a virus scanner that looks at the file first
                error = await host._failed(f"said nothing for {HELLO_S:g} s",
                                           lost=True) if silent else None
                await host.close()
                return error

            error = await to_the_end(give_up())
            if error is not None:
                raise error from None
            raise
        return host

    @classmethod
    async def _run(cls, exe: Path, arch: str, needed: list[str]) -> ClrHost:
        """The process, in a job object. Never cancelled: a process whose number
        nobody has learnt yet could not be ended with all that belongs to it."""
        job = _Job()
        try:
            # Only the three pipes are handed down: asyncio closes all else (close_fds).
            # Without a console there is no conhost.exe either, which would run beside
            # the helper with all of the user's rights.
            proc = await asyncio.create_subprocess_exec(
                *_command(exe), *needed, env=_environment(arch), cwd=str(exe.parent),
                stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE, limit=_PIPE_LIMIT,
                creationflags=getattr(subprocess, "DETACHED_PROCESS", 0)
                | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0))
        except BaseException:
            job.close()
            raise
        if not job.assign(proc.pid):          # it still leaves when its stdin closes
            job.lacks.append("job_object")
        return cls(proc, job)

    async def _greet(self, arch: str) -> None:
        frame = await self._next()
        hello = _json_object(frame.payload)
        if frame.type is not FrameType.HELLO or hello is None:
            raise await self._failed("did not start with a HELLO")
        if hello.get("protocol") != PROTOCOL or hello.get("arch") != arch:
            raise await self._failed(
                f"speaks protocol {hello.get('protocol')!r} for {hello.get('arch')!r}, "
                f"wanted {PROTOCOL} for {arch!r}")
        self.hello = hello
        lacks = hello.get("not_in_force")
        _tell_once([*lacks, *self._job.lacks] if isinstance(lacks, list) else None)

    @property
    def alive(self) -> bool:
        return not self._why and self._proc.returncode is None

    async def settled(self) -> bool:
        """:attr:`alive`, once the call in hand is over, a cancelled one too."""
        async with self._lock:
            return self.alive

    async def close(self) -> None:
        """Have it leave, by force if need be. A call in hand fails. It goes on to
        the end when the caller is cancelled, and whoever calls it again waits for
        the same end."""
        if self._ending is None:
            idle = self.alive and not self._lock.locked()
            self._give_up("was closed", lost=True)
            self._ending = detached(self._end(idle))
        await asyncio.shield(self._ending)

    async def _end(self, politely: bool) -> None:
        try:
            if politely:
                assert self._proc.stdin is not None
                self._proc.stdin.close()
                with contextlib.suppress(TimeoutError):
                    async with asyncio.timeout(CLOSE_S):
                        await self._proc.wait()
        finally:
            self.kill("was closed", lost=True)
        with contextlib.suppress(TimeoutError):
            async with asyncio.timeout(_KILLED_S):
                await self._proc.wait()
                async with self._lock:        # the call in hand has failed by then
                    pass
        await asyncio.to_thread(_remove_folder, self._proc.pid)

    def _give_up(self, why: str, lost: bool) -> None:
        if not self._why:                 # what comes later follows from the first
            self._why, self._is_lost = why, lost

    def kill(self, why: str, *, lost: bool) -> None:
        """End it now. Does not wait, so nothing can interrupt it; :meth:`close`
        has to follow at some time, to clean up. ``lost``: see :meth:`_failed`."""
        self._give_up(why, lost)
        if self._proc.returncode is None:
            with contextlib.suppress(OSError):
                self._proc.kill()
        self._job.close()
        if self._proc.stdin is not None:
            self._proc.stdin.close()

    async def _last_words(self) -> None:
        """Wait a moment for the exit code and the rest of stderr."""
        with contextlib.suppress(TimeoutError):
            async with asyncio.timeout(_LAST_WORDS_S):
                await self._proc.wait()
                await asyncio.wait({self._drain})

    async def _failed(self, what: str, *, lost: bool = False) -> ClrError:
        """It is of no more use: end it and say why. ``lost``: it only went away,
        so the same call can work with the next one. Otherwise it failed by
        itself, and the next one would do so too."""
        self.kill(what, lost=lost)
        await self._last_words()
        said = " ".join(self._stderr.decode("utf-8", "replace").split())[-_STDERR_TOLD:]
        text = f"the .NET helper {self._why}" + (f"; it wrote: {said}" if said else "")
        if self._is_lost:
            return ClrError("clr_helper_lost", text, "call again: a new helper is started"
                            if self.hello else
                            f"call again; if that happens every time, {BUILD_HINT}")
        hint = CRASH_HINT if (self._proc.returncode or 0) & 0xFFFFFFFF in _CRASHES else REPORT_HINT
        return ClrError("clr_helper_failed", text, hint if self.hello else BUILD_HINT)

    async def _exited(self, code: int) -> ClrError:
        # A program that crashes ends with a code from 0x80000000 on, and ours
        # returns 0. A small one is from whoever ended it, like the Task Manager;
        # but before the HELLO it is from Windows or .NET, which could not run it.
        crash = _CRASHES.get(code & 0xFFFFFFFF)
        return await self._failed(f"exited with code {code}" + (
                                      f" (0x{code & 0xFFFFFFFF:X}): {crash}" if crash else ""),
                                  lost=bool(self.hello) and 0 < code < 1 << 31)

    async def _drain_stderr(self) -> None:
        assert self._proc.stderr is not None
        with contextlib.suppress(OSError):
            while chunk := await self._proc.stderr.read(4096):
                self._stderr += chunk
                del self._stderr[:-_STDERR_KEEP]

    # --------------------------------------------------------------- calls ----

    async def call(self, op: str, args: dict[str, Any], *, memory: MemoryService | None,
                   timeout_s: float) -> dict[str, Any]:
        """The RESULT of ``op``; ClrError when it is a refusal.

        After ``timeout_s`` the call is cancelled, and what the helper has by
        then is the result, with ``stop`` "timeout". The same happens, without
        a result, when the caller is cancelled. A helper that does not answer
        that within CANCEL_S is killed."""
        # A task of its own: it must live on to wind the call up, however often
        # the caller is cancelled. The lock is free again when that is done.
        work = detached(self._call(op, args, memory, timeout_s))
        try:
            return await asyncio.shield(work)
        except asyncio.CancelledError:
            if work is not self._winding_up:
                work.cancel()
            raise

    async def _call(self, op: str, args: dict[str, Any], memory: MemoryService | None,
                    timeout_s: float) -> dict[str, Any]:
        async with self._lock:
            if not self.alive:
                raise await self._exited(self._proc.returncode or 0)
            self._last_id = call_id = self._last_id % 0xFFFF_FFFF + 1
            try:
                request = encode(FrameType.CALL, call_id,
                                 json.dumps({"op": op, "args": args}).encode())
            except FrameError as exc:
                raise ClrError("bad_arg", f"{op}: {exc}") from None
            late = False
            try:
                async with asyncio.timeout(timeout_s):
                    result = await self._converse(call_id, request, memory)
            except ClrError:
                raise
            except TimeoutError:
                late = True
                result = await self._cancel(call_id)
            except BaseException:      # the caller is gone, or a read went wrong here
                with contextlib.suppress(ClrError):
                    await self._cancel(call_id)
                raise
            return _checked(result, op, late, memory)

    async def _converse(self, call_id: int, request: bytes,
                        memory: MemoryService | None) -> dict[str, Any]:
        await self._send(request)
        while True:
            frame = await self._next()
            if frame.type is FrameType.RESULT:
                return await self._result(frame, call_id)
            if frame.type is not FrameType.READ:
                raise await self._failed(f"sent a {frame.type.name} frame during a call")
            try:
                asker, spans = decode_read(frame.payload)
            except FrameError as exc:
                raise await self._failed(f"broke the protocol: {exc}") from None
            if asker != call_id or memory is None:
                raise await self._failed("asked for memory outside a call that has any")
            status, parts = await memory.serve(spans)
            await self._send(encode(FrameType.DATA, frame.id, encode_data(status, parts)))

    async def _cancel(self, call_id: int) -> dict[str, Any]:
        """Have the helper give up the call, and take what it has."""
        self._winding_up = asyncio.current_task()
        try:
            async with asyncio.timeout(CANCEL_S):
                await self._send(encode(FrameType.CANCEL, call_id))
                while True:
                    frame = await self._next()
                    if frame.type is FrameType.RESULT:
                        return await self._result(frame, call_id)
                    # a READ sent before the CANCEL got there: nobody waits for it
        except TimeoutError:
            raise await self._failed(
                f"did not stop within {CANCEL_S:g} s: as a rule Microsoft's debugging DLL goes "
                "round in circles then, in data that is damaged or was changed while it was read"
            ) from None
        except BaseException:
            self.kill("was stopped in the middle of a call", lost=True)
            raise
        finally:
            self._winding_up = None

    async def _result(self, frame: Frame, call_id: int) -> dict[str, Any]:
        if frame.id != call_id:
            raise await self._failed(f"answered call {frame.id} instead of {call_id}")
        result = _json_object(frame.payload)
        if result is None or not _well_formed(result):
            raise await self._failed("sent a malformed RESULT")
        return result

    # --------------------------------------------------------------- pipes ----

    async def _send(self, frame: bytes) -> None:
        assert self._proc.stdin is not None
        with contextlib.suppress(ConnectionError):      # the reading side tells more
            self._proc.stdin.write(frame)               # whole, or not at all
            await self._proc.stdin.drain()

    async def _next(self) -> Frame:
        """The next frame. The read goes on when the wait for it is cancelled,
        so that no frame is ever lost half-way."""
        if self._reading is None:
            assert self._proc.stdout is not None
            self._reading = detached(read_frame(self._proc.stdout))
        await asyncio.wait({self._reading})
        reading, self._reading = self._reading, None
        try:
            return reading.result()
        except FrameError as exc:
            raise await self._failed(f"broke the protocol: {exc}") from None
        except EOFError:
            await self._last_words()          # it may be on its way out by itself
            code = self._proc.returncode
            raise await (self._failed("closed its output") if code is None
                         else self._exited(code)) from None


def _remove_folder(pid: int) -> None:
    """The temporary folder of a helper that has ended. It removes that itself,
    but not when it was killed. (After a killed pry the next helper does it.)"""
    for place in {os.environ.get("TMP"), os.environ.get("TEMP")} - {None, ""}:
        for folder in Path(str(place)).glob(f"pry-clrhost-{pid}-*"):
            shutil.rmtree(folder, ignore_errors=True)


def forget(task: asyncio.Task[Any]) -> None:
    """Keep asyncio from reporting an error that nobody waits for any more."""
    if not task.cancelled():
        task.exception()


def _json_object(payload: bytes) -> dict[str, Any] | None:
    try:
        value = json.loads(payload)
    except (ValueError, RecursionError):
        return None
    return value if isinstance(value, dict) else None


def _well_formed(result: dict[str, Any]) -> bool:
    if result.get("ok") is True:
        gaps = result.get("gaps", {})
        return (isinstance(result.get("data"), dict) and result.get("stop") in _STOPS
                and type(result.get("holes")) is int and isinstance(gaps, dict)
                and isinstance(result.get("lost"), str | None)
                and all(type(count) is int and count >= 0 for count in gaps.values()))
    return result.get("ok") is False and isinstance(result.get("kind"), str)


def set_gaps(result: dict[str, Any], gaps: dict[str, int], *, at_least: int = 0) -> None:
    """Put the reasons for what is missing into a RESULT, and ``holes``, their sum."""
    result["gaps"] = {reason: count for reason, count in gaps.items() if count}
    untold = at_least - sum(result["gaps"].values())
    if untold > 0:
        result["gaps"][REFUSED] = result["gaps"].get(REFUSED, 0) + untold
    result["holes"] = sum(result["gaps"].values())


def lost_in(*results: dict[str, Any]) -> str | None:
    """What of the metadata is missing in one of these RESULTs, as a word that is the
    same when the same is missing. None when nothing is, or nobody can say what: an
    older helper never can."""
    words = [result.get("lost") or "" for result in results if result["gaps"].get("metadata")]
    return "+".join(words) if words and all(words) else None


def _checked(result: dict[str, Any], op: str, late: bool,
             memory: MemoryService | None) -> dict[str, Any]:
    """The result, with what is known on this side about how complete it is."""
    stop = memory.stop if memory is not None else ""
    if result["ok"]:
        # what no reason is given for, as by an older helper, was refused
        set_gaps(result, result.get("gaps", {}), at_least=result["holes"])
        # the helper cannot tell why it was cancelled: only being late does that
        result["stop"] = stop or ("timeout" if result["stop"] == "cancelled" else result["stop"])
        return result
    kind = result["kind"]
    if kind == "no_clr":                # a claim that takes a complete look
        if stop or late:
            raise cut_short(stop or "timeout", f"{op}: no .NET runtime was found yet",
                            memory.error if memory is not None else "")
        if memory is not None and memory.refused:
            raise unsure(op, memory.refused, KERNEL_HINT)
    raise ClrError(kind, str(result.get("error") or kind), REPORT_HINT
                   if kind == "clr_helper_failed" else str(result.get("hint") or ""))
