"""Serving the helper's reads: four ways to get no bytes, told apart."""
from __future__ import annotations

import asyncio
import time

import grpc
import pytest

from pry.agent_client._errors import AgentRpcError
from pry.clr.memory import MemoryService

PAGE = 0x1000


class Target:
    """Memory whose bytes tell their page; ``refused`` pages fail a whole read,
    as an agent does it."""

    def __init__(self, refused: tuple[int, ...] = ()) -> None:
        self.refused = set(refused)
        self.reads: list[tuple[int, int]] = []
        self.error: Exception | None = None
        self.delay = 0.0

    async def read(self, address: int, size: int, left: float) -> bytes:
        self.reads.append((address, size))
        await asyncio.sleep(self.delay)
        if self.error is not None:
            raise self.error
        pages = range(address // PAGE, (address + size - 1) // PAGE + 1)
        if self.refused.intersection(pages):
            raise RuntimeError("ReadProcessMemory gle=299")
        return b"".join(_page(page) for page in pages)[address % PAGE:][:size]


def _page(number: int) -> bytes:
    return number.to_bytes(8, "little") * (PAGE // 8)


def _service(target: Target, **kw) -> MemoryService:
    return MemoryService(target.read, **{"timeout_s": 5.0, **kw})


async def test_spans_come_back_in_order():
    mem = _service(Target())
    status, parts = await mem.serve([(0x20FF8, 16), (0x10000, 4), (0x20000, 0)])
    assert status == 0
    assert parts == [_page(0x20)[-8:] + _page(0x21)[:8], _page(0x10)[:4], b""]
    assert mem.bytes_read == 3 * PAGE and mem.refused == 0 and mem.stop == ""


async def test_pages_are_read_once():
    target = Target()
    mem = _service(target)
    await mem.serve([(0x10000, 100)])
    await mem.serve([(0x10040, 100), (0x10800, 0x100)])
    assert len(target.reads) == 1


async def test_a_refused_page_ends_the_part_and_nothing_else():
    mem = _service(Target(refused=(0x12,)))
    status, parts = await mem.serve([(0x10800, 0x4000), (0x12000, 8), (0x13000, 8)])
    assert status == 0
    assert parts[0] == (_page(0x10) + _page(0x11))[0x800:]      # a valid prefix
    assert parts[1] == b""
    assert parts[2] == _page(0x13)[:8]                          # behind the hole
    assert mem.refused == 1                                     # only the empty one
    assert mem.stop == ""


async def test_addresses_no_process_has_are_refused_here():
    target = Target()
    mem = _service(target)
    status, parts = await mem.serve(
        [(2**64 - 8, 64), (0xFFFF_8000_0000_0000, 8), (0x7FFF_FFFE_FFF8, 64)])
    assert status == 0
    assert parts[:2] == [b"", b""] and len(parts[2]) == 8
    assert target.reads == [(0x7FFF_FFFE_F000, PAGE)]


async def test_budget_is_what_was_asked_for_and_final():
    target = Target()
    mem = _service(target, max_bytes=4 * PAGE)
    assert (await mem.serve([(0x10000, 4 * PAGE)]))[0] == 0     # to the last byte
    status, parts = await mem.serve([(0x20000, 8), (0x30000, 8)])
    assert (status, parts) == (1, [b"", b""])
    assert mem.stop == "read_budget"
    reads = len(target.reads)
    assert (await mem.serve([(0x10000, 8)]))[0] == 1            # cached, but it is over
    assert len(target.reads) == reads


async def test_out_of_time():
    target = Target()
    target.delay = 30
    mem = _service(target, timeout_s=0.1)
    began = time.monotonic()
    assert await mem.serve([(0x10000, 8)]) == (2, [b""])
    assert time.monotonic() - began < 5
    assert mem.stop == "timeout"


async def test_the_agents_deadline_is_time_not_a_lost_link():
    target = Target()
    target.error = AgentRpcError("deadline", "slow", code=grpc.StatusCode.DEADLINE_EXCEEDED)
    assert (await _service(target).serve([(0x10000, 8)]))[0] == 2


async def test_a_lost_channel_is_not_a_refusal():
    target = Target()
    target.error = AgentRpcError("unavailable", "gone", code=grpc.StatusCode.UNAVAILABLE)
    mem = _service(target)
    assert await mem.serve([(0x10000, 8)]) == (3, [b""])
    assert mem.stop == "channel" and "gone" in mem.error and mem.refused == 0
    target.error = None                 # back again: this call has a gap all the same
    assert (await mem.serve([(0x20000, 8)]))[0] == 3


async def test_no_new_reads_after_the_channel_is_lost():
    target = Target()
    target.error = AgentRpcError("unavailable", "gone", code=grpc.StatusCode.UNAVAILABLE)
    target.delay = 0.01
    mem = _service(target)
    await mem.serve([(0x100000 * i, 8) for i in range(1, 65)])
    await asyncio.sleep(0.2)
    assert len(target.reads) <= 16      # those under way, not all 64


async def test_eight_at_once():
    target = Target()
    target.delay = 0.05
    mem = _service(target)
    began = time.monotonic()
    status, parts = await mem.serve([(0x100000 * i, 0x10000) for i in range(1, 65)])
    assert status == 0 and all(len(part) == 0x10000 for part in parts)
    assert time.monotonic() - began < 1.5            # one after the other takes 3.2


async def test_other_errors_are_not_hidden():
    target = Target()
    target.error = ValueError("a bug")
    with pytest.raises(ValueError):
        await _service(target).serve([(0x10000, 8)])
