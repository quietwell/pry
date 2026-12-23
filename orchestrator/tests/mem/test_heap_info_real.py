"""heap_info against real NT and segment heaps of a helper process, whose every
allocation is known. Needs what ``test_heap_attrib_real.py`` needs."""
from __future__ import annotations

import asyncio
import ctypes
import json
from collections import Counter
from ctypes import wintypes

import pytest

from mem.test_heap_attrib_real import (
    Target,
    ctx,  # noqa: F401  (fixture)
    pytestmark,  # noqa: F401  (x64 Windows only)
    target,  # noqa: F401  (fixture)
)
from pry.mcp.tools.mem import heap_info

PRIVATE = ("nt", "segment", "nt_exec", "segment_exec")   # nothing else allocates there


def _ask(target, **kw) -> dict:  # noqa: F811
    body = json.loads(asyncio.run(heap_info.handle_heap_info(
        target.ctx, target.client, pid=target.client.pid, **kw)))
    assert body["ok"] is True, body
    return body


def _rows(target, **kw) -> list[dict]:  # noqa: F811
    """All of them, however many pages that is."""
    out: list[dict] = []
    while True:
        body = _ask(target, limit=100_000, offset=len(out), **kw)
        assert body["coverage"]["status"] == "complete", body["coverage"]
        out += body["data"]["items"]
        if not body["summary"].get("next_cursor"):
            return out


def _live(target, kind: str) -> Counter:  # noqa: F811
    return Counter((p, size) for k, p, size, freed in target.blocks if k == kind and not freed)


@pytest.fixture(scope="module", autouse=True)
def whole_answers(ctx):  # noqa: F811
    ctx.cfg.mcp_max_items = lambda: 100_000


@pytest.mark.parametrize("kind", PRIVATE)
def test_the_busy_blocks_are_the_live_allocations(target, kind) -> None:  # noqa: F811
    rows = _rows(target, level="blocks", base=target.heaps[kind])
    busy = Counter((int(r["user_base"], 0), r["user_size"]) for r in rows
                   if r["state"] == "busy")
    assert busy == _live(target, kind)
    assert {r["heap"] for r in rows} == {hex(target.heaps[kind])}
    spans = sorted((int(r["block"], 0), r["block_size"]) for r in rows)
    assert all(at + size <= after for (at, size), (after, _) in zip(spans, spans[1:]))


def test_the_sizes_add_up(target) -> None:  # noqa: F811
    for kind in PRIVATE:
        rows = _rows(target, level="sizes", base=target.heaps[kind])
        want: Counter = Counter()
        for (_, size), count in _live(target, kind).items():
            want[size] += count
        assert {r["size"]: r["count"] for r in rows if r["state"] == "busy"} == want


class _Region(ctypes.Structure):
    _fields_ = [("base", ctypes.c_void_p), ("allocation", ctypes.c_void_p),
                ("allocation_protect", wintypes.DWORD), ("partition", wintypes.DWORD),
                ("size", ctypes.c_size_t), ("state", wintypes.DWORD),
                ("protect", wintypes.DWORD), ("type", wintypes.DWORD)]


def _committed(target, low: int, high: int) -> int:  # noqa: F811
    query = ctypes.WinDLL("kernel32").VirtualQueryEx
    query.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]
    total, at = 0, low
    while at < high:
        region = _Region()
        assert query(target.client._handle, at, ctypes.byref(region), ctypes.sizeof(region))
        end = min(region.base + region.size, high)
        total += end - at if region.state == 0x1000 else 0        # MEM_COMMIT
        at = end
    return total


def test_the_heaps_and_the_memory_they_hold(target) -> None:  # noqa: F811
    heaps = {int(r["heap"], 0): r for r in _rows(target)}
    assert [h for h, r in heaps.items() if r["default"]] == [target.heaps["default"]]
    for kind in PRIVATE:
        row = heaps[target.heaps[kind]]
        assert row["heap_type"] == kind.split("_")[0]
        assert row["executable"] == kind.endswith("_exec")
        areas = _rows(target, level="segments", base=target.heaps[kind])
        assert row["segments"] == sum(a["kind"] == "segment" for a in areas)
        assert row["reserved"] == sum(a["size"] for a in areas)
        for _ in range(5):          # a heap gives free memory back a second later
            before = _ask(target, base=target.heaps[kind])["data"]["items"][0]
            held = sum(_committed(target, int(a["base"], 0), int(a["base"], 0) + a["size"])
                       for a in areas)
            if before == _ask(target, base=target.heaps[kind])["data"]["items"][0]:
                break
        assert before["committed"] == held, kind


def test_while_a_thread_allocates(ctx) -> None:  # noqa: F811
    churning = Target(500, "c")
    churning.ctx = ctx
    try:
        for _ in range(3):
            for kind in ("nt", "segment"):
                body = _ask(churning, level="blocks", base=churning.heaps[kind],
                            limit=100_000)
                busy = Counter((int(r["user_base"], 0), r["user_size"])
                               for r in body["data"]["items"] if r["state"] == "busy")
                lost = _live(churning, kind) - busy
                assert not lost or body["coverage"]["status"] == "partial", lost
                assert lost.total() < 0.05 * _live(churning, kind).total()
    finally:
        churning.close()
