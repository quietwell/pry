"""``memory_manage(action='heap_info')`` over synthetic target memory: what each
level answers, and what it says when a heap cannot be read whole.

The memory is that of ``mem/test_heap_attrib.py``: one hand-built NT heap.
``mem/test_heap_info_real.py`` lists real heaps.
"""
from __future__ import annotations

import asyncio
import json

import pytest

from mem.test_heap_attrib import (
    A,
    B,
    BUSY,
    D,
    E,
    HEAP,
    PAGE,
    UNCOMMITTED,
    VIRTUAL,
    Client,
    Ctx,
    entry,
    heap_list,
    mem,  # noqa: F401  (fixture)
    refusal,
    rows,
)
from mem.test_review_memory import env  # noqa: F401  (fixture: a real dispatcher)
from pry.mcp.tools.mem import heap_info, heap_open

TEB, PEB = 0x50000000, 0x50010000
OTHER = 0x60000000          # listed as a heap, but nothing a heap starts with


class Process(Client):
    """A view that also lists threads, the way to the PEB."""

    def __init__(self, mem, teb: int = 0, **kw) -> None:  # noqa: F811
        super().__init__(mem, **kw)
        self.teb = teb

    async def thread_list(self, pid=0, **_kw):
        return {"threads": [{"tid": 1, "teb": self.teb}] if self.teb else []}


def ask(client, ctx=None, **kw) -> dict:
    return json.loads(asyncio.run(heap_info.handle_heap_info(
        ctx or Ctx(), client, pid=kw.pop("pid", 4321), **kw)))


def test_a_row_per_heap(mem) -> None:  # noqa: F811
    mem.put(HEAP + 0x50, "I", 1)                       # one uncommitted page
    mem.put(HEAP + 0x238 + 0x68, "Q", 0x800)           # given back inside a free block
    mem.write(TEB, bytes(PAGE))
    mem.put(TEB + 0x60, "Q", PEB)
    mem.write(PEB, bytes(PAGE))
    mem.put(PEB + 0x30, "Q", HEAP)
    body = ask(Process(mem, teb=TEB))
    assert rows(body) == [{
        "heap": hex(HEAP), "heap_type": "nt", "default": True, "executable": False,
        "segments": 1, "large_blocks": 1,
        "committed": 3 * PAGE + 0x1000 - 0x800, "reserved": 4 * PAGE + 0x2000}]
    assert body["coverage"]["status"] == "complete"
    (row,) = rows(ask(Process(mem)))
    assert "default" not in row                        # not known is not False


def test_the_memory_of_each_heap(mem) -> None:  # noqa: F811
    assert rows(ask(Process(mem), level="segments")) == [
        {"heap": hex(HEAP), "heap_type": "nt", "kind": "segment", "base": hex(HEAP),
         "size": 4 * PAGE},
        {"heap": hex(HEAP), "heap_type": "nt", "kind": "virtual", "base": hex(VIRTUAL),
         "size": 0x2000}]


def test_every_block_is_listed_once(mem) -> None:  # noqa: F811
    body = ask(Process(mem), level="blocks")
    got = [(r["state"], r["via"], int(r["block"], 0), r["block_size"],
            int(r.get("user_base", "0"), 0), r.get("user_size")) for r in rows(body)]
    assert got == [                     # and not C, the heap manager's own block
        ("busy", "backend", A, 0x40, A + 16, 0x30),
        ("free", "backend", B, 0x40, 0, None),
        ("busy", "backend", D, UNCOMMITTED - D, D + 16, UNCOMMITTED - D - 0x10),
        ("busy", "backend", E, 0x100, E + 16, 0xE0),
        ("busy", "virtual", VIRTUAL, 0x1000, VIRTUAL + 0x40, 0xF00)]
    assert body["data"]["totals"] == {
        "busy": 4, "busy_bytes": 0x30 + UNCOMMITTED - D - 0x10 + 0xE0 + 0xF00,
        "free": 1, "free_bytes": 0x40}


def test_blocks_counted_by_size(mem) -> None:  # noqa: F811
    entry(mem, B, 0x40, BUSY, unused=0x10)              # a second one like A
    body = ask(Process(mem), level="sizes")
    counted = [(r["state"], r["size"], r["count"], r["bytes"]) for r in rows(body)]
    assert ("busy", 0x30, 2, 0x60) in counted
    assert [r[3] for r in counted] == sorted((r[3] for r in counted), reverse=True)


def test_the_mark_at_the_end_of_committed_memory_is_no_block(mem) -> None:  # noqa: F811
    """Windows closes each committed run with a busy entry of 0x40 bytes, 3 of
    them unused. A program's block always has its header, 8 bytes, unused."""
    entry(mem, D, UNCOMMITTED - D - 0x40, BUSY, unused=0x10)
    entry(mem, UNCOMMITTED - 0x40, 0x40, BUSY, unused=3)
    blocks = {int(r["block"], 0) for r in rows(ask(Process(mem), level="blocks"))}
    assert blocks == {A, B, D, E, VIRTUAL}


def test_one_heap(mem) -> None:  # noqa: F811
    mem.write(OTHER, bytes(PAGE))
    heap_list(mem, [HEAP, OTHER])
    body = ask(Process(mem), base=HEAP)
    assert [r["heap"] for r in rows(body)] == [hex(HEAP)]
    assert body["coverage"]["status"] == "complete"     # the other was not asked about
    body = refusal(ask(Process(mem), base=HEAP + 0x40), "heap_not_found")
    assert hex(HEAP) in body["hint"] and "heap_attrib" in body["hint"]


def test_a_heap_that_cannot_be_read(mem) -> None:  # noqa: F811
    mem.write(OTHER, bytes(PAGE))
    heap_list(mem, [HEAP, OTHER])
    body = ask(Process(mem))
    good, bad = rows(body)
    assert "problem" not in good
    assert (bad["heap_type"], bad["problem"]) == ("unknown", "unknown_heap_type")
    assert body["coverage"] == {"scope": "heap-info", "status": "partial",
                                "limits": ["unknown_heap_type"]}


def test_a_walk_that_breaks_off_keeps_what_it_reached(mem) -> None:  # noqa: F811
    mem.put(D + 8, "Q", 0x1234567890ABCDEF)             # no header of this heap
    body = ask(Process(mem), level="blocks")
    assert [int(r["block"], 0) for r in rows(body)] == [A, B, VIRTUAL]
    assert body["coverage"]["status"] == "partial"
    assert body["coverage"]["limits"] == ["heap_changing"]
    assert "call again" in body["data"]["hint"]


def test_blocks_that_change_during_the_walk_are_read_again(mem) -> None:  # noqa: F811
    """The header of D is caught half-written once: only that stretch is read
    again, and nothing is listed twice."""

    class Torn(Process):
        seen = 0

        async def mem_read(self, pid, address, size, space="user", timeout=None):
            data = await super().mem_read(pid, address, size, space, timeout)
            at = D + 8 - address
            if 0 <= at < size:
                self.seen += 1
                if self.seen == 2:      # the first look finds the heap, this one walks it
                    data = data[:at] + bytes(8) + data[at + 8:]
            return data

    client = Torn(mem)
    body = ask(client, level="blocks")
    assert client.seen == 3 and body["coverage"]["status"] == "complete"
    assert [int(r["block"], 0) for r in rows(body)] == [A, B, D, E, VIRTUAL]


def test_a_block_that_moved_between_two_reads(mem, monkeypatch) -> None:  # noqa: F811
    """The stretch before the bad header is the one that is out of date: a
    block there grew over the place where the walk looks for the next one."""
    from pry.heap import inventory, nt
    monkeypatch.setattr(nt, "_AHEAD", 0x800)               # a new stretch at the page end
    monkeypatch.setattr(inventory, "_TRIES", 1)            # no second walk of it all
    first = HEAP + 0x800
    entry(mem, first, 0x800, BUSY, unused=0x10)            # up to the page's end
    mem.write(HEAP + PAGE, bytes(PAGE))                    # no header there any more

    class Moved(Process):
        reads = 0

        async def mem_read(self, pid, address, size, space="user", timeout=None):
            data = await super().mem_read(pid, address, size, space, timeout)
            if address <= first < address + size:
                self.looks = getattr(self, "looks", 0) + 1
                if self.looks == 2:       # after this read the block has grown
                    entry(mem, first, 0x1800, BUSY, unused=0x10)
            return data

    body = ask(Moved(mem), level="blocks")
    assert body["coverage"]["status"] == "complete", body["coverage"]
    assert [(int(r["block"], 0), r["block_size"]) for r in rows(body)] == [
        (first, 0x1800), (E, 0x100), (VIRTUAL, 0x1000)]


def test_out_of_reading(mem, monkeypatch) -> None:  # noqa: F811
    monkeypatch.setattr(heap_open, "MAX_BYTES", 3 * PAGE)
    body = ask(Process(mem), level="blocks")
    assert body["ok"] is True and body["coverage"]["status"] != "complete"
    assert "read_budget" in body["coverage"]["limits"]
    assert "base=" in body["data"]["hint"]


@pytest.mark.parametrize("kw", [{"pid": 0}, {"level": "everything"}])
def test_calls_that_make_no_sense(mem, kw) -> None:  # noqa: F811
    client = Process(mem)
    refusal(ask(client, **kw), "bad_arg")
    assert client.reads == 0


def test_a_32_bit_process(mem) -> None:  # noqa: F811
    client = Process(mem)
    client.modules = [*client.modules, {"name": "wow64.dll", "path": "", "base": 1}]
    refusal(ask(client), "wow64_unsupported")


async def test_the_call_as_a_client_makes_it(env, mem) -> None:  # noqa: F811
    fake = Process(mem)
    env.c.mem_modules, env.c.mem_read = fake.mem_modules, fake.mem_read
    env.c.thread_list = fake.thread_list
    body = await env.mem("heap_info", pid=4, base=hex(HEAP), options={"level": "blocks"},
                         filter={"user_size": 0x30}, fields=["block", "user_size"])
    assert rows(body) == [{"block": hex(A), "user_size": 0x30}]
    assert not body.get("warnings"), body
    (line,) = rows(await env.mem("heap_info", pid=4))
    assert f"heap={HEAP:#x} heap_type=nt" in line
    body = await env.mem("heap_info", pid=4, space="kernel")
    assert body["error"]["kind"] == "bad_arg", body
