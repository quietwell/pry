"""heap_attrib against real NT and segment heaps of a helper process.

``_heap_target.py`` fills private heaps with known blocks; the handler reads it
with ReadProcessMemory. Needs x64 Windows and an ntdll PDB that is already in a
local symbol cache (PRY_SYMBOL_CACHE, _NT_SYMBOL_PATH, C:\\Symbols or the
repo's artifacts/symbols); nothing is downloaded.
"""
from __future__ import annotations

import asyncio
import json
import os
import struct
import subprocess
import sys
import time
from pathlib import Path

import pytest

from pry.heap import inventory, offsets
from pry.mcp.tools.mem import heap_attrib as ha
from pry.mcp.tools.mem import heap_open

HERE = Path(__file__).resolve().parent
pytestmark = pytest.mark.skipif(
    sys.platform != "win32" or struct.calcsize("P") != 8, reason="x64 Windows only")


def _symbol_caches() -> list[str]:
    found = [os.environ.get("PRY_SYMBOL_CACHE", "")]
    for part in os.environ.get("_NT_SYMBOL_PATH", "").split(";"):
        fields = part.split("*")
        if fields[0].lower() in ("srv", "cache") and len(fields) > 1:
            found.append(fields[1])
    found += [r"C:\Symbols", str(HERE.parents[2] / "artifacts" / "symbols")]
    return [f for f in found if f and Path(f, "ntdll.pdb").is_dir()]


class _Ctx:
    def __init__(self, cache: str) -> None:
        class Symbols:
            allow_download = False
            servers: list[str] = []

        class Cfg:
            symbols = Symbols()

            def pdb_cache_dir(self):
                return cache

            def mcp_max_items(self):
                return ha.MAX_VAS          # whole answers, not pages

        class Session:
            def view_kind_of(self, name):
                return "user"

        self.cfg, self.session = Cfg(), Session()


def _ask(ctx, client, vas, **kw) -> dict:
    return json.loads(asyncio.run(ha.handle_heap_attrib(
        ctx, client, pid=client.pid, vas=vas, **kw)))


class Target:
    def __init__(self, nsmall: int, flags: str = "") -> None:
        from mem._heap_target import RpmClient
        self.proc = subprocess.Popen(
            [sys.executable, str(HERE / "_heap_target.py"), str(nsmall), flags],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        info = json.loads(self.proc.stdout.readline())
        self.heaps, self.plain = info["heaps"], info["plain"]
        self.blocks = info["blocks"]        # [kind, pointer, size, freed]
        self.client = RpmClient(info["pid"])
        self.ctx = None

    def close(self) -> None:
        self.client.close()
        self.proc.communicate("\n", timeout=30)

    def rows(self, vas: list[int], **kw) -> list[dict]:
        out = []
        for at in range(0, len(vas), ha.MAX_VAS):
            body = _ask(self.ctx, self.client, vas[at:at + ha.MAX_VAS], **kw)
            assert body["ok"] is True, body
            out += body["data"]["items"]
        return out


def _wrong(blocks: list[list], heaps: dict, rows: list[dict]) -> list[tuple]:
    """Live blocks whose row does not name exactly them."""
    return [(block, row) for block, row in zip(blocks, rows)
            if (row["verdict"], row.get("user_base_int"), row.get("user_size"),
                row.get("heap_int")) != ("busy", block[1], block[2], heaps[block[0]])]


@pytest.fixture(scope="module")
def ctx():
    for cache in _symbol_caches():
        context = _Ctx(cache)
        from mem._heap_target import RpmClient
        me = RpmClient(os.getpid())
        try:
            body = _ask(context, me, [0x1000])
        finally:
            me.close()
        if body["ok"]:
            return context
    pytest.skip("no local ntdll PDB for this build")


@pytest.fixture(scope="module")
def target(ctx):
    made = Target(2000)
    made.ctx = ctx
    yield made
    made.close()


@pytest.fixture(scope="module")
def live(target):
    blocks = [b for b in target.blocks if not b[3]]
    started = time.monotonic()
    rows = target.rows([b[1] for b in blocks])
    return blocks, rows, time.monotonic() - started


def test_every_live_block_is_exact(target, live) -> None:
    blocks, rows, took = live
    assert len(blocks) > 4000
    wrong = _wrong(blocks, target.heaps, rows)
    assert not wrong, (len(wrong), len(blocks), wrong[:5])
    assert took < 20


def test_every_allocator_answered(target, live) -> None:
    blocks, rows, _ = live
    seen = {(r["heap_type"], r["via"]) for r in rows}
    assert seen >= {("nt", "lfh"), ("nt", "backend"), ("nt", "virtual"),
                    ("segment", "lfh"), ("segment", "vs"), ("segment", "backend"),
                    ("segment", "large")}, seen
    executable = {b[0]: r["executable"] for b, r in zip(blocks, rows)}
    assert executable == {"nt": False, "segment": False, "nt_exec": True,
                          "segment_exec": True}
    over_1mb = [r["user_size"] for r in rows if r["user_size"] > 1 << 20]
    assert len(over_1mb) >= 4, over_1mb


def test_an_address_inside_a_block(target) -> None:
    blocks = [b for b in target.blocks if not b[3] and b[2] > 1][::7]
    rows = target.rows([b[1] + b[2] - 1 for b in blocks])
    for block, row in zip(blocks, rows):
        assert (row["verdict"], row.get("user_base_int"), row.get("offset")) == \
            ("busy", block[1], block[2] - 1), (block, row)


def test_freed_blocks_are_not_busy(target) -> None:
    blocks = [b for b in target.blocks if b[3]]
    rows = target.rows([b[1] for b in blocks])
    assert not [(b, r) for b, r in zip(blocks, rows)
                if r["verdict"] in ("busy", "unknown")]
    verdicts = [r["verdict"] for r in rows]
    assert verdicts.count("free") > 0.9 * len(rows)


def test_what_is_not_heap_memory(target) -> None:
    names = list(target.plain)
    body = _ask(target.ctx, target.client, [target.plain[n] for n in names])
    got = {n: r["verdict"] for n, r in zip(names, body["data"]["items"])}
    assert got == dict.fromkeys(names, "not_in_heap")
    assert body["coverage"]["status"] == "complete" and body["data"]["note"]


def test_the_peb_array_way_to_the_heaps(target, monkeypatch) -> None:
    """What builds without RtlpProcessHeaps take. Forced here, where the array
    holds the default heap only: it shows the TEB and PEB fields are right."""
    monkeypatch.setattr(offsets, "SYMBOLS", ("RtlpLFHKey", "RtlpHpHeapGlobals"))
    monkeypatch.setattr(inventory, "_FIRST_LISTING_BUILD", 1 << 30)
    default = target.heaps["default"]
    (row,) = target.rows([default])
    assert (row["verdict"], row.get("heap_int")) == ("heap_internal", default), row


def test_one_address_reads_little(target) -> None:
    block = next(b for b in target.blocks if b[0] == "segment" and not b[3])
    before = target.client.bytes
    (row,) = target.rows([block[1]])
    assert row["verdict"] == "busy"
    assert target.client.bytes - before < 1 << 20


def test_a_read_budget_that_runs_out(target, monkeypatch) -> None:
    blocks = [b for b in target.blocks if not b[3]][::3]
    monkeypatch.setattr(heap_open, "MAX_BYTES", 1 << 19)
    body = _ask(target.ctx, target.client, [b[1] for b in blocks])
    rows = body["data"]["items"]
    cut = [r for r in rows if r.get("reason") == "read_budget"]
    assert cut and body["coverage"]["status"] in ("partial", "unknown")
    wrong = [(b, r) for b, r in _wrong(blocks, target.heaps, rows)
             if r.get("reason") != "read_budget"]
    assert not wrong, wrong[:5]


def test_while_a_thread_allocates(ctx) -> None:
    churning = Target(500, "c")
    churning.ctx = ctx
    try:
        blocks = [b for b in churning.blocks if not b[3]]
        for _ in range(3):
            rows = churning.rows([b[1] for b in blocks])
            wrong = _wrong(blocks, churning.heaps, rows)
            # never a wrong block: at worst it says it could not tell
            assert not [(b, r) for b, r in wrong if r["verdict"] != "unknown"], wrong[:5]
            assert {r["reason"] for _, r in wrong} <= {"heap_changing"}, wrong[:5]
            assert len(wrong) < 0.05 * len(blocks), len(wrong)
    finally:
        churning.close()
