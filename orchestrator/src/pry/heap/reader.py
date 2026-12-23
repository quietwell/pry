"""Reads of the target's memory for one call."""
from __future__ import annotations

import asyncio
import copy
import time
from collections.abc import Awaitable, Callable

import grpc

from ..agent_client._errors import AgentRpcError

PAGE = 0x1000
MAX_BYTES = 256 << 20     # of target memory, per call
_CHUNK = 0x10000          # one read call at most
_IN_FLIGHT = 8            # reads at once; the client allows 16 for all callers
_PAUSE_EVERY = 256        # cached reads between two turns for the other callers
_RESERVE = 10             # one tenth of bytes and time is kept for reading back


class Unreadable(Exception):
    """The target refused the bytes."""


class OutOfBudget(Exception):
    """The call has read all it may."""


class OutOfTime(Exception):
    """The call's time is up."""


class _Spent:
    bytes = 0
    gets = 0


class Reader:
    """Page cache over ``read(address, size, timeout)``, which raises
    RuntimeError for a range the target refuses.

    Byte budget, deadline and the in-flight limit are shared with every
    :meth:`fresh` view. A part of both is held back from all but the
    ``checking`` view, so that a walk that runs out can still confirm what it
    found."""

    def __init__(self, read: Callable[[int, int, float], Awaitable[bytes]], *,
                 timeout_s: float, max_bytes: int = MAX_BYTES) -> None:
        self._read = read
        self._pages: dict[int, bytes | None] = {}
        self._sem = asyncio.Semaphore(_IN_FLIGHT)
        self._spent = _Spent()
        self._max_bytes = max_bytes
        self.deadline = time.monotonic() + timeout_s
        self._held = (max_bytes // _RESERVE, timeout_s / _RESERVE)
        self.error = ""          # text of the last refusal

    def fresh(self, *, checking: bool = False) -> Reader:
        """The same target with an empty cache: what is there now."""
        view = copy.copy(self)
        view._pages = {}
        if checking:
            view._held = (0, 0.0)
        return view

    def forget(self, address: int, size: int) -> None:
        """Have the pages of the span read again when they are next wanted."""
        for page in range(address & ~(PAGE - 1), address + size, PAGE):
            self._pages.pop(page, None)

    async def load(self, *spans: tuple[int, int]) -> None:
        """Bring the pages of the ``(address, size)`` spans into the cache."""
        wanted = sorted({page for address, size in spans
                         for page in range(address & ~(PAGE - 1), address + size, PAGE)
                         if page not in self._pages})
        runs: list[list[int]] = []
        for page in wanted:
            if runs and page == runs[-1][0] + runs[-1][1] and runs[-1][1] < _CHUNK:
                runs[-1][1] += PAGE
            else:
                runs.append([page, PAGE])
        await asyncio.gather(*(self._fill(start, size) for start, size in runs))

    async def get(self, address: int, size: int) -> bytes:
        self._spent.gets += 1
        if not self._spent.gets % _PAUSE_EVERY:
            await asyncio.sleep(0)
        at = address % PAGE
        page = self._pages.get(address - at)
        if page is not None and at + size <= PAGE:      # the usual case, kept cheap
            return page[at:at + size]
        await self.load((address, size))
        out = bytearray()
        end = address + size
        while address < end:
            page = self._pages[address & ~(PAGE - 1)]
            if page is None:
                raise Unreadable(hex(address))
            piece = page[address % PAGE:address % PAGE + end - address]
            out += piece
            address += len(piece)
        return bytes(out)

    async def _fill(self, start: int, size: int) -> None:
        data = await self._call(start, size)
        got = len(data) // PAGE * PAGE
        for at in range(0, got, PAGE):
            self._pages[start + at] = data[at:at + PAGE]
        if size > PAGE:     # a guard or unmapped page fails the whole run
            await asyncio.gather(*(self._fill(page, PAGE)
                                   for page in range(start + got, start + size, PAGE)))
        elif not got:
            self._pages[start] = None

    async def _call(self, address: int, size: int) -> bytes:
        async with self._sem:
            held_bytes, held_time = self._held
            left = self.deadline - held_time - time.monotonic()
            if left <= 0:
                raise OutOfTime
            if self._spent.bytes + size > self._max_bytes - held_bytes:
                raise OutOfBudget
            self._spent.bytes += size
            try:
                return await asyncio.wait_for(self._read(address, size, left), left)
            except TimeoutError:
                raise OutOfTime from None
            except AgentRpcError as exc:    # the channel, not the target
                if exc.code == grpc.StatusCode.DEADLINE_EXCEEDED:
                    raise OutOfTime from None
                raise
            except RuntimeError as exc:
                self.error = str(exc)
                return b""
