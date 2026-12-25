"""The target's memory for one call to the helper."""
from __future__ import annotations

from collections.abc import Awaitable, Callable

from ..agent_client._errors import AgentRpcError
from ..heap.reader import MAX_BYTES, PAGE, OutOfBudget, OutOfTime, Reader, Unreadable

SERVED, NO_BUDGET, NO_TIME, NO_CHANNEL = range(4)     # the status of a DATA frame
STOPS = ("", "read_budget", "timeout", "channel")     # the same in a RESULT

_USER_END = 0x7FFF_FFFF_0000      # a process has nothing above it


class MemoryService:
    """Serves the helper's reads through ``read(address, size, timeout)``, which
    raises RuntimeError for a range the target refuses.

    A refused range is an ordinary answer: the part ends where the target said
    no. Used-up budget or time and a lost channel are for good: every later
    read gets the first such status again, and the target is left alone."""

    def __init__(self, read: Callable[[int, int, float], Awaitable[bytes]], *,
                 timeout_s: float, max_bytes: int = MAX_BYTES) -> None:
        self._read = read
        # the checking view: nothing is read twice here, so nothing is held back
        self._reader = Reader(self._count, timeout_s=timeout_s,
                              max_bytes=max_bytes).fresh(checking=True)
        self.bytes_read = 0
        self.refused = 0          # spans of which the target gave nothing
        self.status = SERVED
        self.error = ""           # what the channel said when it failed

    @property
    def stop(self) -> str:
        """Why reading ended early; empty when it did not."""
        return STOPS[self.status]

    async def serve(self, spans: list[tuple[int, int]]) -> tuple[int, list[bytes]]:
        """The status and one part per span; empty parts unless it is SERVED."""
        wanted = [(address, max(0, min(address + size, _USER_END) - address))
                  for address, size in spans]
        try:
            if self.status == SERVED:
                await self._reader.load(*(span for span in wanted if span[1]))
                parts = [await self._prefix(*span) for span in wanted]
                self.refused += sum(not part and size > 0
                                    for part, (_, size) in zip(parts, spans))
                return SERVED, parts
        except OutOfBudget:
            self.status = NO_BUDGET
        except OutOfTime:
            self.status = NO_TIME
        except AgentRpcError as exc:
            self.status = NO_CHANNEL
            self.error = str(exc)
        return self.status, [b""] * len(spans)

    async def _prefix(self, address: int, size: int) -> bytes:
        out = bytearray()
        while size > 0:
            piece = min(size, PAGE - address % PAGE)
            try:
                out += await self._reader.get(address, piece)
            except Unreadable:
                break
            address += piece
            size -= piece
        return bytes(out)

    async def _count(self, address: int, size: int, left: float) -> bytes:
        if self.status != SERVED:     # a read queued behind the one that failed
            raise OutOfTime
        data = await self._read(address, size, left)
        self.bytes_read += len(data)
        return data
