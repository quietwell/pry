"""One helper process: start it, talk to it, and be sure it goes away."""
from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import os
import subprocess
from pathlib import Path
from typing import Any

from ..mitm.proxy import JobObject
from .errors import ClrError
from .frames import Frame, FrameError, FrameType, decode_read, encode, encode_data, read_frame
from .memory import MemoryService

log = logging.getLogger(__name__)

PROTOCOL = 1
HELLO_S = 20.0            # to start; a virus scanner may look at it first
CANCEL_S = 5.0            # to answer a CANCEL
CLOSE_S = 2.0             # to leave by itself
_LAST_WORDS_S = 1.0       # for the exit code and the end of stderr
_STDERR_KEEP = 64 << 10
_STDERR_TOLD = 1000       # characters of it in an error
_PIPE_LIMIT = 1 << 20

BUILD_HINT = "build it with scripts/build_clrhost.ps1"
KERNEL_HINT = "a protected process is closed to the user view: use the kernel view"

_STOPS = ("", "read_budget", "timeout", "channel", "cancelled")
_PASSED_ON = ("SystemRoot", "TEMP", "TMP", "PATH", "LOCALAPPDATA", "HTTPS_PROXY")
# .NET reads it as hex, "0x" or not. The 32-bit one ignores it and ends near 1.2 GiB.
_HEAP_LIMIT = {"x64": 2 << 30, "x86": 1 << 30}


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
    }.get(stop, ("deadline_exceeded", "out of time", "raise timeout_s"))
    return ClrError(kind, f"{what}: {error}" + (f" ({detail})" if detail else ""), hint)


def unsure(what: str, refused: int, hint: str) -> ClrError:
    """The error for "no .NET here" when part of the memory was not readable."""
    return ClrError("read_failed", f"{what}: no .NET runtime was found, but {refused} reads "
                    "were refused, so there may be one", hint)


class ClrHost:
    """A running helper. It takes one call at a time; others wait their turn."""

    def __init__(self, proc: asyncio.subprocess.Process, job: JobObject) -> None:
        self.hello: dict[str, Any] = {}
        self._proc = proc
        self._job = job
        self._lock = asyncio.Lock()
        self._last_id = 0
        self._why = ""            # set when we ended it, and the reason
        self._stderr = bytearray()
        self._drain = asyncio.create_task(self._drain_stderr())
        self._reading: asyncio.Task[Frame] | None = None
        self._winding_up: asyncio.Task[Any] | None = None      # the call being cancelled

    # ------------------------------------------------------- start and end ----

    @classmethod
    async def start(cls, exe: Path) -> ClrHost:
        """Run the helper and wait for its HELLO."""
        arch = "x86" if exe.parent.name == "win-x86" else "x64"
        if not exe.is_file():
            raise ClrError("clr_helper_missing", f"no {arch} .NET helper at {exe}", BUILD_HINT)
        job = JobObject()
        try:
            proc = await asyncio.create_subprocess_exec(
                *_command(exe), env=_environment(arch), cwd=str(exe.parent),
                stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE, limit=_PIPE_LIMIT,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)
                | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0))
        except OSError as exc:
            job.close()
            raise ClrError("clr_helper_failed", f"the .NET helper did not start: {exc}",
                           BUILD_HINT) from None
        except BaseException:
            job.close()
            raise
        host = cls(proc, job)
        try:
            if not job.assign(proc.pid):      # it still leaves when its stdin closes
                log.warning("clr: helper %d is in no job object", proc.pid)
            async with asyncio.timeout(HELLO_S):
                await host._greet(arch)
        except TimeoutError:
            raise await host._failed(f"said nothing for {HELLO_S:g} s") from None
        except BaseException:
            host.kill("did not start")
            await host._last_words()
            raise
        return host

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

    @property
    def alive(self) -> bool:
        return not self._why and self._proc.returncode is None

    async def settled(self) -> bool:
        """:attr:`alive`, once the call in hand is over, a cancelled one too."""
        async with self._lock:
            return self.alive

    async def close(self) -> None:
        """Have it leave, by force if need be. A call in hand fails."""
        idle = self.alive and not self._lock.locked()
        self._why = self._why or "was closed"
        try:
            if idle:
                assert self._proc.stdin is not None
                self._proc.stdin.close()
                with contextlib.suppress(TimeoutError):
                    async with asyncio.timeout(CLOSE_S):
                        await self._proc.wait()
        finally:
            self.kill("was closed")
        await self._last_words()

    def kill(self, why: str) -> None:
        """End it now. Does not wait, so nothing can interrupt it."""
        self._why = self._why or why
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

    async def _failed(self, what: str) -> ClrError:
        """It is of no more use: end it and say why."""
        self.kill(what)
        await self._last_words()
        said = " ".join(self._stderr.decode("utf-8", "replace").split())[-_STDERR_TOLD:]
        return ClrError("clr_helper_failed",
                        f"the .NET helper {self._why}" + (f"; it wrote: {said}" if said else ""),
                        "call again: a new helper is started")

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
        work = asyncio.create_task(self._call(op, args, memory, timeout_s))
        try:
            return await asyncio.shield(work)
        except asyncio.CancelledError:
            work.add_done_callback(forget)
            if work is not self._winding_up:
                work.cancel()
            raise

    async def _call(self, op: str, args: dict[str, Any], memory: MemoryService | None,
                    timeout_s: float) -> dict[str, Any]:
        async with self._lock:
            if not self.alive:
                raise await self._failed(f"exited with code {self._proc.returncode}")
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
            raise await self._failed(f"did not stop within {CANCEL_S:g} s") from None
        except BaseException:
            self.kill("was stopped in the middle of a call")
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
            self._reading = asyncio.create_task(read_frame(self._proc.stdout))
            self._reading.add_done_callback(forget)
        await asyncio.wait({self._reading})
        reading, self._reading = self._reading, None
        try:
            return reading.result()
        except FrameError as exc:
            raise await self._failed(f"broke the protocol: {exc}") from None
        except EOFError:
            await self._last_words()          # it may be on its way out by itself
            code = self._proc.returncode
            raise await self._failed("closed its output" if code is None
                                     else f"exited with code {code}") from None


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
        return (isinstance(result.get("data"), dict) and result.get("stop") in _STOPS
                and type(result.get("holes")) is int)
    return result.get("ok") is False and isinstance(result.get("kind"), str)


def _checked(result: dict[str, Any], op: str, late: bool,
             memory: MemoryService | None) -> dict[str, Any]:
    """The result, with what is known on this side about how complete it is."""
    stop = memory.stop if memory is not None else ""
    if result["ok"]:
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
    raise ClrError(kind, str(result.get("error") or kind), str(result.get("hint") or ""))
