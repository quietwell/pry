"""memory_manage / module_manage review fixes.

One section per bug: kernel-space alloc/free/protect, the value_scan cap,
``base=``, matches next to unreadable pages, leak_scan / resolve_range
size caps, ``module_manage get``, the help examples and data-less writes.

Everything runs through the real server against a sparse-memory fake
agent. No target contact.
"""
from __future__ import annotations

import array
import ast
import asyncio
import json
import re
import struct
import time
from typing import Any

import pytest

from pry.caller import CLIENT_ID
from pry.clients import ClientRegistry
from pry.config import PryConfig, TargetConfig
from pry.findings import FindingsLedger
from pry.ida_bridge import IdaBridge, IdaConfigLite
from pry.leases import LeaseManager
from pry.mcp.tools import Context, build_server
from pry.mcp.tools.mem import pointer as P
from pry.mcp.tools.mem import pointer_map as PM
from pry.mcp.tools.mem import scan as S
from pry.mcp.tools.mem import value_scan as V
from pry.mcp.tools.mem._action_help import _MEMORY_ACTION_HELP
from pry.mcp.tools.module import _MODULE_ACTION_HELP
from pry.ownership import OwnershipRegistry
from pry.session import Session

PAGE = 0x1000


class _Fake:
    """Sparse memory: ``regions`` is {base: bytes}. A read that runs off a
    region raises like the driver does, unless ``partial`` (kernel walk),
    which returns the readable prefix."""

    def __init__(self, *a: Any, **k: Any) -> None:
        self.last_op_ts = 0.0
        self.regions: dict[int, bytearray] = {}
        self.calls: list[tuple] = []
        self.reads: list[tuple[int, int]] = []
        self.kmods: list[dict] = []
        self.umods: list[dict] = []
        self.procs: list[dict] = []
        self.heaps: dict[int, list[dict]] = {}
        self.proc_regions: dict[int, dict[int, bytearray]] = {}
        self.scan_service = object()
        self.scan_state: dict[str, Any] = {}
        # how an on-target scan goes: status / hits / skipped / error /
        # running_polls (status calls that still answer "running")
        self.scan_plan: dict[str, Any] = {}
        self.scan_lost = False

    async def connect(self) -> None:
        return None

    async def close(self) -> None:
        return None

    async def status(self) -> dict:
        return {"ok": True, "driver_state": "DRIVER_SERVICE",
                "driver_loaded": True, "driver_present": True}

    def _find(self, pid: int, a: int):
        maps = self.proc_regions.get(pid, self.regions)
        for base, data in maps.items():
            if base <= a < base + len(data):
                return base, data
        return None

    async def mem_read(self, pid, address, size, space="user",
                       allow_fault=False, partial=False, timeout=None,
                       want_meta=False, **kw):
        self.reads.append((address, size))
        out = bytearray()
        a = address
        while len(out) < size:
            hit = self._find(pid, a)
            if not hit:
                break
            base, data = hit
            take = data[a - base:a - base + size - len(out)]
            out += take
            a += len(take)
        if len(out) < size and not partial:
            raise RuntimeError("driver: gle=299 STATUS_PARTIAL_COPY")
        got = bytes(out)
        if want_meta:
            return got, {"read_bytes": len(got),
                         "first_bad_offset": len(got)
                         if len(got) < size else 0}
        return got

    async def mem_write(self, pid, address, data, space="user", **kw):
        self.calls.append(("write", pid, address, data, space))
        return len(data)

    async def mem_alloc(self, pid, size, protect=4, kernel=False):
        self.calls.append(("alloc", pid, size, protect, kernel))
        return 0x10000

    async def mem_free(self, pid, address, kernel=False):
        self.calls.append(("free", pid, address, kernel))
        return {"ok": True}

    async def mem_protect(self, pid, address, size, protect):
        self.calls.append(("protect", pid, address, size, protect))
        return {"ok": True, "old_protect": 4}

    async def mem_modules(self, pid, kernel=False, **kw):
        self.calls.append(("modules", pid, kernel))
        return [dict(m) for m in (self.kmods if kernel else self.umods)]

    async def mem_processes(self, **kw):
        return [dict(p) for p in self.procs]

    async def mem_heaps(self, pid):
        return [dict(h) for h in self.heaps.get(pid, [])]

    async def vad_list(self, pid, **kw):
        return []

    async def pool_scan(self, **kw):
        return {"entries": [], "next_cursor": 0}

    async def phys_ranges(self):
        return [{"base": 0x1000, "size": 0x9F000, "kind": "ram"}]

    async def mem_exports(self, pid, module, kernel=False, **kw):
        return [{"name": n, "address": 0x10100, "rva": 0x100, "ordinal": i,
                 "forwarder": ""}
                for i, n in enumerate(("PsLoadedModuleList", "NtClose"))]

    async def mem_imports(self, pid, module, kernel=False, **kw):
        return []

    async def dissect(self, **kw):
        self.calls.append(("dissect", kw))
        return {"ok": True, "slots": [], "total_rows": 0, "truncated": False}

    async def dissect_compare(self, **kw):
        return {"ok": True, "rows": [], "compared_entries": 0,
                "truncated": False}

    async def mem_va_translate(self, va, space="kernel", pid=0, **kw):
        return {"pa": 0x1000, "present": True, "page_size_shift": 12,
                "cr3": 0x1000, "flags_valid": False, "writable": None,
                "nx": None, "leaf_entry": 0}

    async def mem_coherency(self, *a, **kw):
        return {"ok": True, "sections": [], "mismatches": []}

    async def pointer_map_status(self, **kw):
        return {"ok": True, "status": "done"}

    async def pointer_map_list(self):
        return {"ok": True, "entries": []}

    async def pointer_map_cancel(self, **kw):
        return {"ok": True}

    pointer_map_save = pointer_map_load = pointer_map_cancel
    pointer_map_destroy = pointer_map_cancel

    async def pointer_scan(self, **kw):
        return {"ok": True, "chains": []}

    async def pointer_map_diff(self, **kw):
        return {"ok": True, "rows": []}

    async def pointer_map_create(self, **kw):
        self.calls.append(("pointer_map_create", kw))
        return {"ok": True, "map_id": "pm1", "status": "running"}

    # -- on-target (v16) scan service --------------------------------
    def _progress(self) -> dict:
        st = self.scan_state
        return {"hits_so_far": st["hits"], "chunks_skipped": st["skipped"],
                "bytes_total": 0x1000, "bytes_scanned": 0x800,
                "chunks_read": 1, "reads_failed": 0}

    async def scan_create(self, **kw):
        self.calls.append(("scan_create", kw))
        plan = self.scan_plan
        self.scan_state = {"cap": kw["max_results"], "status": "running",
                           "hits": plan.get("hits", kw["max_results"]),
                           "gen": 0, "skipped": plan.get("skipped", 0),
                           "reads_failed": 0, "polls": 0}
        return {"ok": True, "scan_id": kw["scan_id"], "status": "running",
                "generation": 0, "progress": {}}

    async def scan_status(self, scan_id):
        self.calls.append(("scan_status", scan_id))
        if self.scan_lost:      # what the real client makes of unknown_scan
            return {"ok": False, "scan_id": scan_id, "status": "",
                    "generation": 0, "hit_count": 0, "progress": {},
                    "error": ""}
        st = self.scan_state
        st["polls"] += 1
        if st["status"] == "running" \
                and st["polls"] > self.scan_plan.get("running_polls", 0):
            st["status"] = self.scan_plan.get("status", "done")
        return {"ok": True, "scan_id": scan_id, "status": st["status"],
                "generation": st["gen"], "hit_count": st["hits"],
                "progress": self._progress(),
                "error": self.scan_plan.get("error", "")
                if st["status"] == "error" else ""}

    async def scan_fetch(self, *, scan_id, generation, limit=0, offset=0):
        self.calls.append(("scan_fetch", scan_id))
        if self.scan_lost:
            yield {"ok": False, "error": "unknown_scan", "rows": [],
                   "eof": True}
            return
        rows = [{"va": 0x100000 + 4 * i, "raw": b"\x07\0\0\0"}
                for i in range(self.scan_state["hits"])]
        if rows:                # the agent sends no chunk for no rows
            yield {"ok": True, "rows": rows, "eof": True}

    async def scan_refine(self, *, scan_id, **kw):
        self.calls.append(("scan_refine", kw))
        if self.scan_lost:
            return {"ok": False, "error": "unknown_scan", "scan_id": scan_id}
        st = self.scan_state
        st["gen"] += 1
        st["hits"] = 3
        return {"ok": True, "scan_id": scan_id, "generation": st["gen"],
                "hit_count": 3, "dropped": st["cap"] - 3,
                "reads_failed": st["reads_failed"], "status": st["status"]}

    async def scan_undo(self, scan_id):
        self.calls.append(("scan_undo", scan_id))
        if self.scan_lost:
            return {"ok": False, "error": "unknown_scan", "scan_id": scan_id}
        st = self.scan_state
        st["gen"] -= 1
        st["hits"] = st["cap"]
        return {"ok": True, "scan_id": scan_id, "generation": st["gen"],
                "hit_count": st["hits"]}

    async def scan_cancel(self, scan_id):
        self.calls.append(("scan_cancel", scan_id))
        if self.scan_lost:
            return {"ok": False, "error": "unknown_scan", "scan_id": scan_id}
        self.scan_state["status"] = "cancelled"
        return {"ok": True, "scan_id": scan_id, "status": "cancelled"}

    async def scan_destroy(self, scan_id):
        self.calls.append(("scan_destroy", scan_id))
        if self.scan_lost:
            return {"ok": False, "error": "unknown_or_busy",
                    "scan_id": scan_id}
        return {"ok": True, "scan_id": scan_id, "disk_bytes_freed": 0,
                "ram_bytes_freed": 64}


class _Env:
    def __init__(self, ctx, server) -> None:
        self.ctx = ctx
        self.server = server

    @property
    def c(self) -> _Fake:
        return self.ctx.session.require_client()

    async def raw(self, tool: str, args: dict) -> dict:
        token = CLIENT_ID.set("peer-review")
        try:
            res = await self.server.call_tool(tool, args)
        finally:
            CLIENT_ID.reset(token)
        body = getattr(res, "structured_content", None)
        if body is None:
            body = json.loads(res.content[0].text)
        return body

    async def mem(self, action: str, **kw: Any) -> dict:
        return await self.raw("memory_manage", {"action": action, **kw})

    async def mod(self, action: str, **kw: Any) -> dict:
        return await self.raw("module_manage", {"action": action, **kw})


@pytest.fixture
async def env(tmp_path, monkeypatch):
    monkeypatch.setattr("pry.session.AgentClient", _Fake)
    monkeypatch.setattr("pry.mcp.tools.AgentClient", _Fake)

    async def _noop_probe(host: str, port: int, timeout_s: float = 3.0):
        return None

    monkeypatch.setattr("pry.session._probe_tcp", _noop_probe)
    cfg = PryConfig()
    cfg.security.authorized_targets = ["127.0.0.0/8"]
    cfg.target = TargetConfig(host="127.0.0.1", port=1)
    cfg.targets["user"] = TargetConfig(host="127.0.0.1", port=2)
    cfg.artifacts.dir = str(tmp_path / "artifacts")
    (tmp_path / "artifacts").mkdir(parents=True, exist_ok=True)
    session = Session(cfg)
    clients_reg = ClientRegistry()
    ctx = Context(
        cfg=cfg, session=session,
        ledger=FindingsLedger(":memory:"),
        bridge=IdaBridge(IdaConfigLite.from_config(cfg.ida),
                         tmp_path / "artifacts"),
        clients=clients_reg,
        leases=LeaseManager(publish_event=lambda ev: asyncio.create_task(
            clients_reg.publish(ev))),
        ownership=OwnershipRegistry())
    e = _Env(ctx, build_server(ctx))
    S._SCANS.clear()
    body = await e.raw("target_manage", {"action": "connect"})
    assert body["ok"] is True, body
    yield e
    S._SCANS.clear()


def _data(body: dict) -> dict:
    assert body["ok"] is True, body
    return body["data"]


def _err(body: dict) -> dict:
    assert body["ok"] is False, body
    return body["error"]


def _mutations(fake: _Fake) -> list[tuple]:
    return [c for c in fake.calls if c[0] in ("alloc", "free", "protect",
                                              "write")]


# --------------------------------------------------------------------- 1 --

async def test_kernel_alloc_and_free_stay_in_kernel(env) -> None:
    _data(await env.mem("alloc", size=0x1000, space="kernel"))
    _data(await env.mem("free", address="0xffffa00000001000", space="kernel"))
    assert _mutations(env.c) == [
        ("alloc", 0, 0x1000, 4, True),
        ("free", 0, 0xFFFFA00000001000, True)]


@pytest.mark.parametrize("how", [{"space": "kernel"}, {"space": "physical"}])
async def test_protect_has_no_kernel_or_physical_path(env, how) -> None:
    err = _err(await env.mem("protect", pid=4, address="0xffffa00000001000",
                             size=0x1000, protect=2, **how))
    assert err["kind"] == "bad_arg"
    assert _mutations(env.c) == []


@pytest.mark.parametrize("action", ["alloc", "free"])
async def test_alloc_free_refuse_physical(env, action) -> None:
    err = _err(await env.mem(action, space="physical", address="0x1000"))
    assert err["kind"] == "bad_arg"
    assert _mutations(env.c) == []


@pytest.mark.parametrize("action", ["alloc", "free", "protect"])
async def test_user_allocator_needs_a_pid(env, action) -> None:
    env.c.calls.clear()
    err = _err(await env.mem(action, address="0x10000", size=0x1000,
                             protect=4))
    assert err["kind"] == "bad_arg"
    assert "pid" in err["error"]
    assert env.c.calls == []          # refused before any RPC


# --------------------------------------------------------------------- 2 --

def _ints(n: int, value: int = 7) -> bytearray:
    return bytearray(struct.pack("<i", value) * n)


async def _scan(env, base: int, size: int, value: int = 7, **kw) -> dict:
    return await env.mem("value_scan", pid=4, value_type="int32", op="eq",
                         value=value, address=hex(base), size=size, **kw)


async def test_value_scan_default_cap_is_its_own(env) -> None:
    env.c.regions = {0x100000: _ints(1024)}
    d = _data(await _scan(env, 0x100000, PAGE))
    assert d["hit_count"] == 1024
    assert d["status"] == "done"
    assert d["coverage"]["status"] == "complete"


async def test_value_scan_at_default_cap_says_so(env) -> None:
    env.c.regions = {0x100000: _ints(5000)}
    body = await _scan(env, 0x100000, 5000 * 4)
    d = _data(body)
    assert d["hit_count"] == 4096
    assert d["status"] == "capped"
    assert d["coverage"]["status"] == "partial"
    assert "max_results_reached" in d["coverage"]["reasons"]
    assert "max_results_reached" in body["coverage"]["limits"]
    assert any("next_scan" in w and "max_results" in w
               for w in body["warnings"])


@pytest.mark.parametrize("tail,capped", [
    (b"", False),                       # exactly cap hits, nothing left
    (bytes(0x100000), True),            # unexamined memory left
    (struct.pack("<i", 7), True)],      # a further match
    ids=["exact_fit", "memory_left", "further_match"])
async def test_value_scan_capped_only_with_work_left(env, tail,
                                                     capped) -> None:
    data = _ints(10) + tail
    env.c.regions = {0x100000: data}
    body = await _scan(env, 0x100000, len(data), max_results=10)
    d = _data(body)
    assert d["hit_count"] == 10
    assert d["status"] == ("capped" if capped else "done")
    assert d["coverage"]["status"] == ("partial" if capped else "complete")
    assert ("coverage" in body) is capped


async def test_value_scan_holes_reach_the_envelope(env) -> None:
    env.c.regions = {0x300000: _page_with(7), 0x302000: _page_with(7)}
    body = await _scan(env, 0x300000, 0x3000)
    assert body["coverage"]["limits"] == ["unreadable_pages"]
    d = _data(body)
    assert d["unreadable_pages"] == 1
    result = await env.mem("scan_result", scan_id=d["scan_id"])
    assert result["coverage"]["limits"] == ["unreadable_pages"]
    status = await env.mem("scan_status", scan_id=d["scan_id"])
    assert status["coverage"]["limits"] == ["unreadable_pages"]


async def test_value_scan_capped_is_usable_afterwards(env) -> None:
    env.c.regions = {0x100000: _ints(100)}
    d = _data(await _scan(env, 0x100000, 400, max_results=10))
    assert (d["hit_count"], d["status"]) == (10, "capped")
    sid = d["scan_id"]
    status = _data(await env.mem("scan_status", scan_id=sid))
    assert status["status"] == "capped"
    result = _data(await env.mem("scan_result", scan_id=sid))
    assert result["coverage"]["status"] == "partial"
    refined = await env.mem("next_scan", scan_id=sid, op="unchanged")
    assert _data(refined)["hit_count"] == 10
    assert "max_results_reached" in refined["coverage"]["reasons"]
    assert any("next_scan" in w for w in refined["warnings"])
    undone = await env.mem("scan_undo", scan_id=sid)
    assert _data(undone)["hit_count"] == 10
    assert "max_results_reached" in undone["coverage"]["reasons"]
    _data(await env.mem("scan_destroy", scan_id=sid))


async def test_pattern_scan_keeps_its_cap(env) -> None:
    env.c.regions = {0x100000: bytearray(b"\xAB" * PAGE)}
    d = _data(await env.mem("pattern_scan", pid=4, address="0x100000",
                            size=PAGE, pattern="AB AB"))
    assert len(d["items"]) == 64


async def _v16_value_scan(env, plan: dict | None = None, **kw) -> dict:
    """One value_scan on an agent that has the scan service."""
    _advertise(env, scan_service_version=1)
    env.c.scan_plan = dict(plan or {})
    args = {"pid": 4, "value_type": "int32", "op": "eq", "value": 7,
            "address": "0x100000", "size": PAGE, **kw}
    return await env.mem("value_scan", **args)


async def _v16_scan(env, plan: dict | None = None, **kw) -> str:
    return _data(await _v16_value_scan(env, plan, **kw))["scan_id"]


async def test_v16_capped_scan(env) -> None:
    sid = await _v16_scan(env, {"status": "capped"}, max_results=8)
    status = await env.mem("scan_status", scan_id=sid)
    assert _data(status)["status"] == "capped"
    assert status["coverage"]["limits"] == ["max_results_reached"]
    assert any("max_results" in w for w in status["warnings"])
    result = _data(await env.mem("scan_result", scan_id=sid))
    assert (result["status"], result["hit_count"]) == ("capped", 8)
    assert result["coverage"]["status"] == "partial"
    assert "max_results_reached" in result["coverage"]["reasons"]
    refined = await env.mem("next_scan", scan_id=sid, op="unchanged")
    assert (_data(refined)["hit_count"], _data(refined)["status"]) == (
        3, "capped")
    assert refined["coverage"]["reasons"] == ["max_results_reached"]
    undone = await env.mem("scan_undo", scan_id=sid)
    assert _data(undone)["status"] == "capped"
    assert undone["coverage"]["reasons"] == ["max_results_reached"]


async def test_v16_done_at_the_cap_may_be_capped(env) -> None:
    """An older agent says 'done' when it stopped at the cap, and a newer
    one says it for an exact fit: they look the same from here."""
    sid = await _v16_scan(env, max_results=8)
    for verb in ("scan_status", "scan_result"):
        body = await env.mem(verb, scan_id=sid)
        assert _data(body)["status"] == "done"
        assert body["coverage"]["limits"] == ["may_be_capped"]
        assert any("may be capped" in w for w in body["warnings"])
    refined = await env.mem("next_scan", scan_id=sid, op="unchanged")
    assert refined["coverage"]["reasons"] == ["may_be_capped"]
    # the flag outlives the refine that dropped below the cap
    result = await env.mem("scan_result", scan_id=sid)
    assert _data(result)["hit_count"] == 3
    assert result["coverage"]["limits"] == ["may_be_capped"]
    undone = await env.mem("scan_undo", scan_id=sid)
    assert undone["coverage"]["reasons"] == ["may_be_capped"]


async def test_v16_done_below_cap_is_complete(env) -> None:
    sid = await _v16_scan(env, {"hits": 5})
    assert env.c.scan_state["cap"] == 4096
    body = await env.mem("scan_result", scan_id=sid)
    result = _data(body)
    assert result["status"] == "done"
    assert result["coverage"]["status"] == "complete"
    assert "coverage" not in body and not body.get("warnings")


async def test_v16_unreadable_pages_are_partial(env) -> None:
    body = await _v16_value_scan(env, {"hits": 2, "skipped": 3})
    sid = _data(body)["scan_id"]
    bodies = [body] + [await env.mem(v, scan_id=sid)
                       for v in ("scan_status", "scan_result")]
    for b in bodies:
        assert b["coverage"]["status"] == "partial"
        assert b["coverage"]["limits"] == ["unreadable_pages"]
        assert _data(b)["unreadable_pages"] == 3
    assert bodies[-1]["data"]["coverage"] == {
        "status": "partial", "reasons": ["unreadable_pages:3"]}


async def test_v16_refine_reads_failed_is_partial(env) -> None:
    sid = await _v16_scan(env, {"hits": 5})
    env.c.scan_state["reads_failed"] = 2
    refined = await env.mem("next_scan", scan_id=sid, op="unchanged")
    assert refined["coverage"] == {"status": "partial",
                                   "reasons": ["reads_failed:2"]}
    assert any("2 hit(s)" in w and "own read failed" in w
               for w in refined["warnings"])


# ------------------------------------------- on-target by default --

VIEW = "127.0.0.1.kernel"      # the one view of the single-machine tests
HERE, THERE = "lab2.kernel", "lab3.kernel"


def _sent(env, verb: str) -> list:
    return [c for c in env.c.calls if c[0] == verb]


@pytest.mark.parametrize("name", ["", VIEW, "kernel"])
async def test_value_scan_routes_the_same_with_and_without_name(env, name) -> None:
    d = _data(await _v16_value_scan(env, {"hits": 2}, name=name))
    assert (d["agent_abi"], d["status"], d["hit_count"]) == ("v16", "done", 2)
    assert [(r["va"], r["value"]) for r in d["items"]] == [
        ("0x100000", 7), ("0x100004", 7)]
    assert len(_sent(env, "scan_create")) == 1 and not env.c.reads


async def test_value_scan_same_shape_on_both_paths(env) -> None:
    env.c.regions = {0x100000: _ints(2) + bytearray(PAGE - 8)}
    v15 = await env.mem("value_scan", pid=4, value_type="int32", op="eq",
                        value=7, address="0x100000", size=PAGE)
    v16 = await _v16_value_scan(env, {"hits": 2})
    a, b = _data(v15), _data(v16)
    assert (a["agent_abi"], b["agent_abi"]) == ("v15", "v16")
    assert set(a) - {"notes"} == set(b) - {"notes"}
    assert a["items"] == b["items"]
    assert set(v15) == set(v16)


async def test_value_scan_waits_for_a_scan_that_takes_a_moment(env) -> None:
    d = _data(await _v16_value_scan(env, {"hits": 1, "running_polls": 3}))
    assert (d["status"], d["hit_count"]) == ("done", 1)
    assert len(_sent(env, "scan_status")) == 4


async def test_value_scan_slow_scan_is_handed_back(env, monkeypatch) -> None:
    monkeypatch.setattr(V, "V16_WAIT_S", 0.2)
    body = await _v16_value_scan(env, {"hits": 2, "running_polls": 10**6})
    d = _data(body)
    sid = d["scan_id"]
    assert d["status"] == "running" and "items" not in d
    assert body["coverage"]["status"] == "unknown"
    for step, verb in (("poll", "scan_status"), ("result", "scan_result"),
                       ("cancel", "scan_cancel")):
        assert body["next"][step]["args"] == {"action": verb, "scan_id": sid}
    assert _data(await env.mem("scan_status", scan_id=sid))["status"] \
        == "running"
    refused = _err(await env.mem("next_scan", scan_id=sid, op="unchanged"))
    assert refused["kind"] == "not_ready" and not _sent(env, "scan_refine")
    env.c.scan_plan["running_polls"] = 0
    d = _data(await env.mem("scan_result", scan_id=sid))
    assert (d["status"], d["hit_count"]) == ("done", 2)


async def test_next_scan_catches_up_with_a_finished_scan(env, monkeypatch) -> None:
    monkeypatch.setattr(V, "V16_WAIT_S", 0.2)
    sid = await _v16_scan(env, {"running_polls": 10**6}, max_results=8)
    env.c.scan_plan["running_polls"] = 0
    assert _data(await env.mem("next_scan", scan_id=sid,
                               op="unchanged"))["hit_count"] == 3


async def test_v16_scan_that_fails_is_an_error(env) -> None:
    body = await _v16_value_scan(env, {"status": "error", "hits": 0,
                                       "error": "value_scan: boom"})
    err = _err(body)
    assert err["kind"] == "run_failed" and "boom" in err["error"]
    sid = next(iter(S._SCANS))
    for verb, extra in (("scan_result", {}), ("next_scan", {"op": "unchanged"})):
        assert _err(await env.mem(verb, scan_id=sid,
                                  **extra))["kind"] == "run_failed"


async def test_v16_scan_that_is_cancelled_is_an_error(env) -> None:
    body = await _v16_value_scan(env, {"status": "cancelled", "hits": 2})
    assert _err(body)["kind"] == "cancelled"
    result = await env.mem("scan_result", scan_id=next(iter(S._SCANS)))
    assert _data(result)["status"] == "cancelled"
    assert result["coverage"]["limits"] == ["cancelled"]


async def test_v16_no_hits_is_an_empty_success(env) -> None:
    d = _data(await _v16_value_scan(env, {"hits": 0}))
    assert (d["status"], d["hit_count"], d["items"]) == ("done", 0, [])
    d = _data(await env.mem("scan_result", scan_id=d["scan_id"]))
    assert (d["hit_count"], d["items"]) == (0, [])


async def test_v16_refine_and_undo_look_like_the_fallback(env) -> None:
    env.c.regions = {0x100000: _ints(3) + bytearray(PAGE - 12)}
    first = _data(await env.mem("value_scan", pid=4, value_type="int32",
                                op="eq", value=7, address="0x100000",
                                size=PAGE))
    a = await env.mem("next_scan", scan_id=first["scan_id"], op="unchanged")
    b_sid = await _v16_scan(env, {"hits": 3}, max_results=8)
    b = await env.mem("next_scan", scan_id=b_sid, op="unchanged")
    assert set(_data(a)) == set(_data(b))
    assert _data(b)["hits"] == _data(a)["hits"]
    ua = await env.mem("scan_undo", scan_id=first["scan_id"])
    ub = await env.mem("scan_undo", scan_id=b_sid)
    assert set(_data(ua)) == set(_data(ub))


async def test_agent_that_lost_the_scan_is_not_found(env) -> None:
    sid = await _v16_scan(env, {"hits": 2})
    env.c.scan_lost = True
    for verb, extra in (("next_scan", {"op": "unchanged"}), ("scan_undo", {}),
                        ("scan_status", {}), ("scan_result", {}),
                        ("scan_cancel", {}),
                        ("next_scan", {"op": "unchanged"})):
        err = _err(await env.mem(verb, scan_id=sid, **extra))
        assert err["class"] == "not_found", (verb, err)
        assert "value_scan" in err["hint"], (verb, err)
    _data(await env.mem("scan_destroy", scan_id=sid))
    assert sid not in S._SCANS


async def test_scan_the_agent_lost_while_waiting(env, monkeypatch) -> None:
    real = env.c.scan_create

    async def create(**kw):
        reply = await real(**kw)
        env.c.scan_lost = True
        return reply

    monkeypatch.setattr(env.c, "scan_create", create)
    assert _err(await _v16_value_scan(env))["class"] == "not_found"
    assert not env.c.reads          # no silent second scan from here


async def test_scan_create_refused_uses_the_fallback(env, monkeypatch) -> None:
    env.c.regions = {0x100000: _ints(1) + bytearray(PAGE - 4)}

    async def refuse(**kw):
        return {"ok": False, "error": "per-machine scan cap reached"}

    monkeypatch.setattr(env.c, "scan_create", refuse)
    d = _data(await _v16_value_scan(env))
    assert (d["agent_abi"], d["hit_count"]) == ("v15", 1)
    assert any("v16_create_declined" in n for n in d["coverage"]["reasons"])


@pytest.mark.parametrize("kw", [
    {"options": {"endian": "be"}},
    {"value_type": "int16", "op": "between", "value": 1, "value_hi": 9},
    {"value_type": "utf16", "value": "x" * 17},
    {"value_type": "uint32", "value": -1},
], ids=["big_endian", "int16_between", "long_string", "unpackable"])
async def test_what_the_agent_cannot_do_stays_on_the_fallback(env, kw) -> None:
    env.c.regions = {0x100000: bytearray(PAGE)}
    body = await _v16_value_scan(env, **kw)
    assert not _sent(env, "scan_create"), body
    assert _data(body)["agent_abi"] == "v15"


async def test_v16_gets_the_same_values_as_the_fallback(env) -> None:
    await _v16_value_scan(env, value_type="float", value=1.5)
    assert _sent(env, "scan_create")[-1][1]["tolerance_bits"] \
        == V._float_tol_bits(1e-4, "float") != 0
    await _v16_value_scan(env, value=100.0)
    assert _sent(env, "scan_create")[-1][1]["value_le"] == b"d\0\0\0"


@pytest.mark.parametrize("vt,first,refine", [
    ("int32", 7, {"op": "eq", "value": 2**40}),
    ("uint32", 7, {"op": "increased_by", "delta": -1}),
    ("string", "abc", {"op": "eq", "value": "abcd"}),
])
async def test_v16_refine_never_sends_a_short_value(env, vt, first, refine) -> None:
    sid = await _v16_scan(env, {"hits": 2}, value_type=vt, value=first)
    err = _err(await env.mem("next_scan", scan_id=sid, **refine))
    assert err["class"] == "bad_arg" and not _sent(env, "scan_refine")


async def test_value_scan_cancelled_while_waiting(env) -> None:
    scan = asyncio.ensure_future(
        _v16_value_scan(env, {"hits": 2, "running_polls": 10**6}))
    while not _sent(env, "scan_status"):
        await asyncio.sleep(0.02)
    sid = next(iter(S._SCANS))
    _data(await env.mem("scan_cancel", scan_id=sid))
    assert _err(await asyncio.wait_for(scan, 10))["kind"] == "cancelled"


async def test_refine_of_a_big_hit_set_fetches_only_the_preview(env, monkeypatch) -> None:
    sid = await _v16_scan(env, {"hits": 2}, max_results=8)
    monkeypatch.setattr(V, "V16_CACHE_MAX_HITS", 2)     # the refine leaves 3
    body = await env.mem("next_scan", scan_id=sid, op="unchanged")
    assert len(_data(body)["hits"]) == 3
    assert S._SCANS[sid]["_fetch_cached_generation"] == -1
    assert _data(await env.mem("scan_result", scan_id=sid))["hit_count"] == 3


# ----------------------------------------- a scan stays on its view --

async def _two_machines(env) -> tuple[Any, Any]:
    """lab2 (focused) and lab3, both connected. Returns their clients."""
    for machine, host in (("lab2", "127.0.0.2"), ("lab3", "127.0.0.3")):
        await env.raw("target_manage", {"action": "connect",
                                        "machine": machine, "host": host})
    await _use(env, "lab2")
    return (env.ctx.session.require_client(HERE),
            env.ctx.session.require_client(THERE))


async def _use(env, machine: str) -> None:
    body = await env.raw("target_manage", {"action": "use",
                                           "machine": machine})
    assert body["ok"], body


async def _scan7(env, client, **kw) -> str:
    client.regions = {0x100000: _ints(2) + bytearray(PAGE - 8)}
    d = _data(await env.mem("value_scan", pid=4, value_type="int32", op="eq",
                            value=7, address="0x100000", size=PAGE, **kw))
    assert d["hit_count"] == 2
    return d["scan_id"]


@pytest.mark.parametrize("made_on", ["focus", "name"])
async def test_refine_reads_the_machine_the_scan_was_made_on(env, made_on) -> None:
    lab2, lab3 = await _two_machines(env)
    mine, other = (lab2, lab3) if made_on == "focus" else (lab3, lab2)
    view = HERE if made_on == "focus" else THERE
    sid = await _scan7(env, mine, **({} if made_on == "focus"
                                     else {"name": THERE}))
    other.regions = {0x100000: bytearray(PAGE)}     # nothing matches there
    if made_on == "focus":
        await _use(env, "lab3")
    mine.reads.clear()
    other.reads.clear()
    body = await env.mem("next_scan", scan_id=sid, op="unchanged")
    assert _data(body)["hit_count"] == 2
    assert mine.reads and not other.reads
    assert body["target"] == view or made_on == "name"
    for verb in ("scan_status", "scan_result", "scan_undo"):
        _data(await env.mem(verb, scan_id=sid))


async def test_naming_another_view_is_refused(env) -> None:
    lab2, lab3 = await _two_machines(env)
    sid = await _scan7(env, lab2)
    for verb, extra in (("next_scan", {"op": "unchanged"}), ("scan_undo", {}),
                        ("scan_status", {}), ("scan_result", {}),
                        ("scan_cancel", {}), ("scan_destroy", {})):
        err = _err(await env.mem(verb, scan_id=sid, name=THERE, **extra))
        assert err["class"] == "bad_arg", (verb, err)
        assert HERE in err["error"], (verb, err)
    assert not lab3.reads and sid in S._SCANS
    for name in (HERE, "lab2", "kernel"):   # other spellings of its view
        _data(await env.mem("scan_result", scan_id=sid, name=name))


async def test_disconnected_view_leaves_the_snapshot_alone(env) -> None:
    lab2, lab3 = await _two_machines(env)
    sid = await _scan7(env, lab3, name=THERE)
    before = (S._SCANS[sid]["snapshot_vas"].tolist(),
              S._SCANS[sid]["generation"])
    body = await env.raw("target_manage", {"action": "disconnect",
                                           "name": THERE})
    assert body["ok"] and THERE not in env.ctx.session.clients, body
    lab2.reads.clear()
    for verb, extra in (("next_scan", {"op": "unchanged"}), ("scan_undo", {}),
                        ("scan_status", {}), ("scan_result", {}),
                        ("scan_cancel", {}), ("scan_destroy", {})):
        err = _err(await env.mem(verb, scan_id=sid, **extra))
        assert err["class"] == "unavailable", (verb, err)
        assert THERE in err["error"], (verb, err)
    assert not lab2.reads
    assert (S._SCANS[sid]["snapshot_vas"].tolist(),
            S._SCANS[sid]["generation"]) == before


async def test_v16_scan_verbs_follow_their_view(env) -> None:
    lab2, lab3 = await _two_machines(env)
    _advertise(env, scan_service_version=1)
    lab2.scan_plan = {"hits": 2}
    sid = _data(await env.mem("value_scan", pid=4, value_type="int32",
                              op="eq", value=7, address="0x100000",
                              size=PAGE))["scan_id"]
    await _use(env, "lab3")
    for verb, extra in (("next_scan", {"op": "unchanged"}), ("scan_undo", {}),
                        ("scan_status", {}), ("scan_result", {}),
                        ("scan_cancel", {}), ("scan_destroy", {})):
        _data(await env.mem(verb, scan_id=sid, **extra))
    assert not [c for c in lab3.calls if c[0].startswith("scan_")]


@pytest.mark.parametrize("extra,sent", [({}, 0), ({"max_results": 64}, 64),
                                        ({"options": {"max_candidates": 500}},
                                         500)])
async def test_pointer_map_create_cap(env, monkeypatch, extra, sent) -> None:
    monkeypatch.setattr(PM, "_pointer_map_version", lambda ctx, n: 1)
    _data(await env.mem("pointer_map_create", pid=4, address="0x100000",
                        size=PAGE, **extra))
    kw = [c for c in env.c.calls if c[0] == "pointer_map_create"][0][1]
    assert kw["max_candidates"] == sent


# --------------------------------------------------------------------- 3 --

async def test_value_scan_honours_base(env) -> None:
    env.c.regions = {0x200000: _ints(1, 1337) + bytearray(PAGE - 4)}
    d = _data(await env.mem("value_scan", pid=4, value_type="int32",
                            op="eq", value=1337, base="0x200000",
                            size=PAGE))
    assert [r["va"] for r in d["items"]] == ["0x200000"]


@pytest.mark.parametrize("action", ["read", "strings", "iocs", "entropy"])
async def test_range_verbs_honour_base(env, action) -> None:
    env.c.regions = {0x100000: bytearray(b"hello world\0") + bytearray(PAGE)}
    env.c.reads.clear()
    _data(await env.mem(action, space="kernel", base="0x100000", size=64))
    assert env.c.reads == [(0x100000, 64)]


async def test_pointer_map_create_honours_base(env, monkeypatch) -> None:
    monkeypatch.setattr(PM, "_pointer_map_version", lambda ctx, n: 1)
    _data(await env.mem("pointer_map_create", pid=4, base="0x100000",
                        size=PAGE))
    kw = [c for c in env.c.calls if c[0] == "pointer_map_create"][0][1]
    assert kw["spans"] == [(0x100000, PAGE)]


@pytest.mark.parametrize("action", ["read", "strings", "value_scan",
                                    "pointer_map_create"])
async def test_base_and_address_must_agree(env, action) -> None:
    err = _err(await env.mem(action, pid=4, base="0x100000",
                             address="0x200000", size=64,
                             value_type="int32", op="eq", value=1))
    assert err["kind"] == "bad_arg"
    assert "base" in err["error"]


async def test_base_equal_to_address_is_fine(env) -> None:
    env.c.regions = {0x100000: bytearray(PAGE)}
    _data(await env.mem("read", space="kernel", base="0x100000",
                        address="0x100000", size=16))


# --------------------------------------------------------------------- 4 --

def _page_with(value: int, off: int = 0) -> bytearray:
    p = bytearray(PAGE)
    p[off:off + 4] = struct.pack("<i", value)
    return p


async def test_kernel_hole_does_not_drop_the_rest(env) -> None:
    env.c.regions = {0x300000: _page_with(7), 0x302000: _page_with(7)}
    d = _data(await env.mem("value_scan", space="kernel", value_type="int32",
                            op="eq", value=7, address="0x300000",
                            size=0x3000))
    assert [r["va"] for r in d["items"]] == ["0x300000", "0x302000"]
    assert d["coverage"] == {"status": "partial", "reasons": ["reads_failed:1"]}


async def test_leading_kernel_hole(env) -> None:
    env.c.regions = {0x302000: _page_with(7)}
    d = _data(await env.mem("value_scan", space="kernel", value_type="int32",
                            op="eq", value=7, address="0x300000",
                            size=0x3000))
    assert d["hit_count"] == 1
    assert d["coverage"]["status"] == "partial"


async def test_user_data_before_a_hole_is_searched(env) -> None:
    env.c.regions = {0x400000: _page_with(9, 0x10) + bytearray(PAGE)}
    d = _data(await _scan(env, 0x400000, 0x4000, value=9))
    assert [r["va"] for r in d["items"]] == ["0x400010"]
    assert d["coverage"]["status"] == "partial"


@pytest.mark.parametrize("space", ["user", "kernel"])
async def test_value_across_pages_after_a_hole(env, space) -> None:
    """Page 0 unreadable, pages 1 and 2 readable as separate reads, the
    value straddling their boundary."""
    p1, p2 = bytearray(PAGE), bytearray(PAGE)
    p1[-2:] = b"\x78\x56"
    p2[:2] = b"\x34\x12"
    env.c.regions = {0x501000: p1, 0x502000: p2}
    d = _data(await env.mem("value_scan", pid=4, space=space,
                            value_type="int32", op="eq", value=0x12345678,
                            address="0x500000", size=0x3000, options={"align": 2}))
    assert [r["va"] for r in d["items"]] == ["0x501ffe"]


async def test_value_across_a_chunk_boundary(env) -> None:
    data = bytearray(0x200000)
    data[0xFFFFE:0x100002] = struct.pack("<i", 0x12345678)
    env.c.regions = {0x1000000: data}
    d = _data(await env.mem("value_scan", pid=4, value_type="int32",
                            op="eq", value=0x12345678,
                            address="0x1000000", size=0x200000, options={"align": 2}))
    assert [r["va"] for r in d["items"]] == [hex(0x10FFFFE)]
    assert d["coverage"]["status"] == "complete"


async def test_next_scan_keeps_hits_across_a_gap(env) -> None:
    env.c.regions = {0x500000: _page_with(5), 0x510000: _page_with(5)}
    d = _data(await env.mem("value_scan", pid=4, value_type="int32",
                            op="eq", value=5, address="0x500000",
                            size=0x11000))
    assert d["hit_count"] == 2
    refined = await env.mem("next_scan", scan_id=d["scan_id"],
                            op="unchanged")
    assert _data(refined)["hit_count"] == 2
    assert refined["coverage"]["status"] == "complete"


async def test_next_scan_drops_only_the_unreadable_hit(env) -> None:
    env.c.regions = {0x500000: _page_with(5), 0x501000: _page_with(5),
                     0x502000: _page_with(5)}
    d = _data(await env.mem("value_scan", pid=4, value_type="int32",
                            op="eq", value=5, address="0x500000",
                            size=0x3000))
    del env.c.regions[0x501000]
    refined = await env.mem("next_scan", scan_id=d["scan_id"],
                            op="unchanged")
    assert [h["va"] for h in _data(refined)["hits"]] == ["0x500000",
                                                         "0x502000"]
    assert refined["coverage"]["reasons"] == ["reads_failed:1"]


async def test_scan_start_advances_to_the_page_boundary(env) -> None:
    env.c.regions = {0x21000: bytearray(b"\xde\xad\xbe\xef") + bytearray(PAGE)}
    start = _data(await env.mem("scan_start", space="kernel",
                                address="0x20800", size=0x1800,
                                pattern="de ad be ef"))
    for _ in range(100):
        if S._SCANS[start["scan_id"]]["status"] != "running":
            break
        await asyncio.sleep(0.01)
    d = _data(await env.mem("scan_result", scan_id=start["scan_id"]))
    assert d["items"] == ["0x21000"]


# --------------------------------------------------------------------- 5 --

def _module(name: str, base: int, size: int) -> dict:
    return {"name": name, "base": base, "size": size,
            "path": f"C:\\Windows\\System32\\{name}"}


async def _leak(env, **kw) -> dict:
    kw.setdefault("needles", ["SECRET"])
    return _data(await env.mem("leak_scan", **kw))


async def test_leak_scan_reads_past_2_mib(env) -> None:
    data = bytearray(0x300000)
    data[0x280000:0x280006] = b"SECRET"
    data[0xFFFFD:0x100003] = b"SECRET"          # straddles a chunk
    env.c.umods = [_module("big.dll", 0x10000000, len(data))]
    env.c.regions = {0x10000000: data}
    sc = (await _leak(env, pid=4, options={"scopes": ["module_data"]}))["scopes"][
        "module_data"]
    assert [h["va"] for h in sc["hits"]] == [0x100FFFFD, 0x10280000]
    assert sc["coverage"]["status"] == "complete"
    assert "next_cursor" not in sc


async def test_leak_scan_salvages_around_unreadable_pages(env) -> None:
    head, tail = bytearray(PAGE), bytearray(PAGE)
    head[:6] = tail[:6] = b"SECRET"
    env.c.umods = [_module("a.dll", 0x10000000, 3 * PAGE)]
    env.c.regions = {0x10000000: head, 0x10002000: tail}
    sc = (await _leak(env, pid=4, options={"scopes": ["module_data"]}))["scopes"][
        "module_data"]
    assert [h["va"] for h in sc["hits"]] == [0x10000000, 0x10002000]
    assert sc["coverage"]["status"] == "partial"
    assert "unreadable_pages" in sc["coverage"]["limits"]


PRIVATE, MAPPED, IMAGE = 0x20000, 0x40000, 0x1000000


def _regions(env, monkeypatch, per_pid: dict) -> None:
    """The region table of each process: (base, size[, type[, state]])."""
    async def query_regions(pid, **kw):
        rows = [(*r, PRIVATE, 0x1000)[:4] if len(r) == 2 else
                (*r, 0x1000)[:4] for r in per_pid.get(pid, [])]
        return {"source": "virtualquery", "regions": [
            {"base": b, "size": s, "type": t, "state": st,
             "protect": 4 if st == 0x1000 else 0, "allocation_base": b}
            for b, s, t, st in rows]}

    monkeypatch.setattr(env.c, "query_regions", query_regions, raising=False)


def _secret_page() -> bytearray:
    return bytearray(b"SECRET") + bytearray(PAGE - 6)


async def test_leak_scan_reads_all_private_memory_of_a_process(
        env, monkeypatch) -> None:
    """The heap list names a heap's first segment only. Later segments, large
    blocks, .NET heaps and stacks are private regions like any other."""
    env.c.procs = [{"pid": 100, "name": "a.exe"}]
    env.c.heaps = {100: [{"base": 0x20000000, "committed": PAGE}]}
    _regions(env, monkeypatch, {100: [
        (0x20000000, PAGE), (0x30000000, PAGE), (0x40000000, PAGE, MAPPED),
        (0x50000000, PAGE, IMAGE), (0x60000000, PAGE, PRIVATE, 0x2000)]})
    env.c.proc_regions = {100: {
        b: _secret_page() for b in (0x20000000, 0x30000000, 0x40000000,
                                    0x50000000, 0x60000000)}}
    sc = (await _leak(env, options={"scopes": ["per_process"]}))["scopes"][
        "per_process"]
    assert [h["va"] for h in sc["hits"]] == [0x20000000, 0x30000000]
    assert sc["coverage"]["status"] == "complete", sc


async def test_leak_scan_per_process_keeps_to_the_pid_asked_for(
        env, monkeypatch) -> None:
    env.c.procs = [{"pid": p, "name": f"p{p}.exe"} for p in (100, 104, 108)]
    _regions(env, monkeypatch, {p: [(0x20000000, PAGE)]
                                for p in (100, 104, 108)})
    env.c.proc_regions = {p: {0x20000000: _secret_page()}
                          for p in (100, 104, 108)}
    only = {"scopes": ["per_process"]}
    sc = (await _leak(env, pid=104, options=only))["scopes"]["per_process"]
    assert [(h["pid"], h["process"]) for h in sc["hits"]] == [
        (104, "p104.exe")]
    assert sc["process_count_scanned"] == 1

    err = _err(await env.mem("leak_scan", needles=["SECRET"], pid=555,
                             options=only))
    assert err["kind"] == "process_gone"
    err = _err(await env.mem("leak_scan", needles=["SECRET"], pid=104,
                             cursor="leak:per_process:100:0x0"))
    assert err["kind"] == "bad_arg" and "pid=100" in err["error"]


def _protected(env, monkeypatch, vads: list[dict]) -> None:
    """A process only the driver can look into: its ranges are reservations
    with a count of the pages in use, not where those pages are."""
    env.c.procs = [{"pid": 100, "image_name": "lsass.exe"}]

    async def query_regions(pid, **kw):
        return {"source": "vad", "regions": []}

    async def vad_list(pid, **kw):
        return [{"vad_type": 0, "ext_valid": True, "private_memory": True,
                 **v} for v in vads]

    monkeypatch.setattr(env.c, "query_regions", query_regions, raising=False)
    monkeypatch.setattr(env.c, "vad_list", vad_list)


async def test_leak_scan_leaves_a_reservation_once_its_pages_are_read(
        env, monkeypatch) -> None:
    lo, huge = 0x20000000, 0x100000000
    _protected(env, monkeypatch, [
        {"start": lo, "end": lo + huge, "commit_charge": 2},
        {"start": 0x300000000, "end": 0x300000000 + PAGE, "commit_charge": 1},
        {"start": 0x400000000, "end": 0x400000000 + PAGE, "commit_charge": 1,
         "private_memory": False}])
    env.c.proc_regions = {100: {lo: _secret_page() * 2,
                                0x300000000: _secret_page(),
                                0x400000000: _secret_page()}}
    sc = (await _leak(env, options={"scopes": ["per_process"]}))["scopes"][
        "per_process"]
    assert [h["va"] for h in sc["hits"]] == [lo, lo + PAGE, 0x300000000]
    assert {h["process"] for h in sc["hits"]} == {"lsass.exe"}
    assert sc["coverage"]["status"] == "complete", sc


async def test_leak_scan_says_how_many_used_pages_it_did_not_find(
        env, monkeypatch) -> None:
    lo = 0x20000000
    far = P.LEAK_EMPTY_RUN * PAGE + 0x100000
    _protected(env, monkeypatch, [
        {"start": lo, "end": lo + 0x100000000, "commit_charge": 5}])
    env.c.proc_regions = {100: {lo: _secret_page() * 2,
                                lo + 0x10000: _secret_page(),     # after a gap
                                lo + 0x11000 + far: _secret_page()}}
    reads = []
    real = env.c.mem_read

    async def mem_read(pid, addr, size, *a, **kw):
        reads.append(addr)
        return await real(pid, addr, size, *a, **kw)

    monkeypatch.setattr(env.c, "mem_read", mem_read)
    sc = (await _leak(env, options={"scopes": ["per_process"]}))["scopes"][
        "per_process"]
    assert [h["va"] for h in sc["hits"]] == [lo, lo + PAGE, lo + 0x10000]
    assert sc["unreadable_pages"] == 2          # 5 in use, 3 read
    assert "unreadable_pages" in sc["coverage"]["limits"]
    assert len(reads) < P.LEAK_EMPTY_RUN + 600


async def test_leak_scan_leaves_guard_and_noaccess_pages_out(env, monkeypatch
                                                             ) -> None:
    env.c.procs = [{"pid": 100, "name": "a.exe"}]

    async def query_regions(pid, **kw):
        return {"source": "virtualquery", "regions": [
            {"base": 0x20000000 + i * PAGE, "size": PAGE, "type": PRIVATE,
             "state": 0x1000, "protect": p}
            for i, p in enumerate((4, 0x104, 1))]}

    monkeypatch.setattr(env.c, "query_regions", query_regions, raising=False)
    env.c.proc_regions = {100: {0x20000000: _secret_page()}}
    sc = (await _leak(env, options={"scopes": ["per_process"]}))["scopes"][
        "per_process"]
    assert len(sc["hits"]) == 1 and sc["blocked_pages"] == 2
    assert sc["coverage"]["status"] == "complete", sc


async def test_leak_scan_counts_a_process_it_could_not_list(env, monkeypatch
                                                            ) -> None:
    env.c.procs = [{"pid": 100, "name": "a.exe"}]

    async def refused(pid, **kw):
        raise RuntimeError("OpenProcess (5) Access is denied")

    monkeypatch.setattr(env.c, "query_regions", refused, raising=False)
    monkeypatch.setattr(env.c, "vad_list", refused)
    sc = (await _leak(env, options={"scopes": ["per_process"]}))["scopes"][
        "per_process"]
    assert sc["process_read_failures"] == 1
    assert sc["process_count_scanned"] == 0
    assert "process_read_failed" in sc["coverage"]["limits"]


async def test_leak_scan_covers_heaps_past_the_old_caps(env, monkeypatch
                                                        ) -> None:
    data = bytearray(0x300000)
    data[0x280000:0x280006] = b"SECRET"
    env.c.procs = [{"pid": 100 + 4 * i, "name": f"p{i}.exe"}
                   for i in range(70)]
    last = env.c.procs[-1]["pid"]
    _regions(env, monkeypatch, {last: [(0x20000000, len(data))]})
    env.c.proc_regions = {last: {0x20000000: data}}
    sc = (await _leak(env, options={"scopes": ["per_process"]}))["scopes"]["per_process"]
    assert [(h["pid"], h["va"]) for h in sc["hits"]] == [(last, 0x20280000)]
    assert sc["process_count_scanned"] == 70
    assert sc["coverage"]["status"] == "complete"


async def _drain(env, scope: str, **kw) -> tuple[list, int]:
    """Follow next_cursor until the scope is done."""
    hits: list = []
    cursor, rounds = "", 0
    while True:
        rounds += 1
        assert rounds < 64, "leak_scan cursor does not advance"
        sc = (await _leak(env, options={"scopes": [scope]}, cursor=cursor, **kw))[
            "scopes"][scope]
        hits += sc["hits"]
        cursor = sc.get("next_cursor", "")
        if not cursor:
            return hits, rounds
        assert sc["coverage"]["status"] == "partial"


@pytest.mark.parametrize("attr,limit", [
    ("LEAK_BYTE_BUDGET", "byte_budget_reached"),
    ("LEAK_TIME_BUDGET_S", "time_limit_reached")])
async def test_leak_scan_budget_is_named_and_continues(
        env, monkeypatch, attr, limit) -> None:
    monkeypatch.setattr(P, attr, 0)     # one chunk per call
    data = bytearray(0x280000)
    data[0xFFFFD:0x100003] = b"SECRET"          # straddles the stop point
    data[0x200000:0x200006] = b"SECRET"
    env.c.umods = [_module("a.dll", 0x10000000, len(data)),
                   _module("b.dll", 0x20000000, PAGE)]
    env.c.regions = {0x10000000: data,
                     0x20000000: bytearray(b"SECRET") + bytearray(PAGE - 6)}
    first = (await _leak(env, pid=4, options={"scopes": ["module_data"]}))["scopes"][
        "module_data"]
    assert first["coverage"]["limits"] == [limit]
    assert first["next_cursor"]
    hits, rounds = await _drain(env, "module_data", pid=4)
    assert [h["va"] for h in hits] == [0x100FFFFD, 0x10200000, 0x20000000]
    assert rounds == 4


def _short_limits(monkeypatch) -> None:
    monkeypatch.setattr(P, "LEAK_TIME_BUDGET_S", 0.3)
    monkeypatch.setattr(P, "LEAK_HARD_LIMIT_S", 0.6)
    monkeypatch.setattr(P, "LEAK_RPC_FLOOR_S", 0.05)


def test_leak_scan_limits_stay_under_the_host_deadline() -> None:
    assert P.LEAK_TIME_BUDGET_S == 40
    assert P.LEAK_TIME_BUDGET_S < P.LEAK_HARD_LIMIT_S <= 49
    assert P.LEAK_HARD_LIMIT_S + P.LEAK_RPC_FLOOR_S <= 50


async def test_leak_scan_does_not_wait_for_a_hung_read(env, monkeypatch) -> None:
    _short_limits(monkeypatch)
    hung = 0x10002000
    env.c.umods = [_module("a.dll", 0x10000000, 4 * PAGE)]
    data = bytearray(4 * PAGE)
    data[0x3000:0x3006] = b"SECRET"
    env.c.regions = {0x10000000: data}
    real = env.c.mem_read

    async def read(pid, address, size, *a, **kw):
        if address <= hung < address + size:
            await asyncio.sleep(60)
        return await real(pid, address, size, *a, **kw)

    monkeypatch.setattr(env.c, "mem_read", read)
    cursor, hits, limits = "", [], set()
    for _ in range(8):
        started = time.monotonic()
        sc = (await _leak(env, pid=4, options={"scopes": ["module_data"]},
                          cursor=cursor))["scopes"]["module_data"]
        assert time.monotonic() - started < 10
        hits += sc["hits"]
        limits |= set(sc["coverage"].get("limits", []))
        nxt = sc.get("next_cursor", "")
        assert not nxt or nxt != cursor, "cursor did not move"
        cursor = nxt
        if not cursor:
            break
    assert not cursor and [h["va"] for h in hits] == [0x10003000]
    assert {"read_timeout", "unreadable_pages"} <= limits


async def test_leak_scan_does_not_wait_for_hung_region_lists(env, monkeypatch) -> None:
    _short_limits(monkeypatch)
    env.c.procs = [{"pid": 100 + 4 * i, "name": f"p{i}.exe"}
                   for i in range(5)]
    last = env.c.procs[-1]["pid"]
    env.c.proc_regions = {last: {0x20000000:
                                 bytearray(b"SECRET") + bytearray(PAGE - 6)}}

    _regions(env, monkeypatch, {last: [(0x20000000, PAGE)]})
    listed = env.c.query_regions

    async def query_regions(pid, **kw):
        if pid != last:
            await asyncio.sleep(60)
        return await listed(pid, **kw)

    monkeypatch.setattr(env.c, "query_regions", query_regions)
    cursor, hits, skipped, rounds = "", [], [], 0
    while True:
        rounds += 1
        assert rounds < 10, "cursor does not advance"
        started = time.monotonic()
        sc = (await _leak(env, options={"scopes": ["per_process"]}, cursor=cursor))[
            "scopes"]["per_process"]
        assert time.monotonic() - started < 10
        hits += sc["hits"]
        skipped += sc.get("timed_out_pids", [])
        nxt = sc.get("next_cursor", "")
        assert not nxt or nxt != cursor
        cursor = nxt
        if not cursor:
            break
    assert [h["pid"] for h in hits] == [last]
    assert skipped == [100, 104, 108, 112]


async def test_leak_scan_pool_stops_on_time_and_continues(env, monkeypatch) -> None:
    monkeypatch.setattr(P, "LEAK_TIME_BUDGET_S", 0)
    seen = []

    async def pool_scan(*, pattern, cursor, **kw):
        seen.append((pattern, cursor))
        return {"entries": [{"va": 0x1000 * (cursor + 1)}],
                "next_cursor": cursor + 1 if cursor < 1 else 0}

    monkeypatch.setattr(env.c, "pool_scan", pool_scan)
    cursor, rounds = "", 0
    while True:
        rounds += 1
        assert rounds < 10
        sc = (await _leak(env, needles=["AB", "CD"], options={"scopes": ["kernel_pool"]},
                          cursor=cursor))["scopes"]["kernel_pool"]
        cursor = sc.get("next_cursor", "")
        if not cursor:
            assert sc["coverage"]["status"] == "complete"
            break
        assert sc["coverage"]["limits"] == ["time_limit_reached"]
    assert seen == [(b"AB", 0), (b"AB", 1), (b"CD", 0), (b"CD", 1)]
    err = _err(await env.mem("leak_scan", needles=["x"],
                             cursor="leak:kernel_pool:3:0x0"))
    assert err["kind"] == "bad_arg"


async def test_leak_scan_resume_read_failure_still_advances(env, monkeypatch) -> None:
    """The first read after a resume starts below the resume point; when it
    fails, the time budget must not stop the walk before passing it."""
    monkeypatch.setattr(P, "LEAK_TIME_BUDGET_S", 0)
    env.c.umods = [_module("a.dll", 0x10000000, 0x200000)]
    env.c.regions = {0x10000000: bytearray(0x200000)}
    real = env.c.mem_read

    async def read(pid, address, size, *a, **kw):
        if size > PAGE:
            raise RuntimeError("driver: gle=299 STATUS_PARTIAL_COPY")
        return await real(pid, address, size, *a, **kw)

    monkeypatch.setattr(env.c, "mem_read", read)
    sc = (await _leak(env, pid=4, options={"scopes": ["module_data"]},
                      cursor="leak:module_data:4:0x10001000"))["scopes"][
        "module_data"]
    assert int(sc["next_cursor"].rsplit(":", 1)[1], 16) > 0x10001000


async def test_leak_scan_heap_cursor_continues(env, monkeypatch) -> None:
    monkeypatch.setattr(P, "LEAK_BYTE_BUDGET", 0)
    env.c.procs = [{"pid": 100, "name": "a.exe"}, {"pid": 104, "name": "b.exe"}]
    _regions(env, monkeypatch, {
        p: [(0x20000000, PAGE), (0x30000000, PAGE)] for p in (100, 104)})
    page = _secret_page()
    env.c.proc_regions = {p: {0x20000000: page, 0x30000000: page}
                          for p in (100, 104)}
    hits, _ = await _drain(env, "per_process")
    assert [(h["pid"], h["va"]) for h in hits] == [
        (100, 0x20000000), (100, 0x30000000),
        (104, 0x20000000), (104, 0x30000000)]


async def test_leak_scan_hit_cap_continues(env, monkeypatch) -> None:
    monkeypatch.setattr(P, "LEAK_MAX_HITS", 4)
    env.c.umods = [_module("a.dll", 0x10000000, PAGE)]
    env.c.regions = {0x10000000: bytearray(b"SECRET--" * 10)
                     + bytearray(PAGE - 80)}
    first = (await _leak(env, pid=4, options={"scopes": ["module_data"]}))["scopes"][
        "module_data"]
    assert first["coverage"]["limits"] == ["hit_cap_reached"]
    hits, _ = await _drain(env, "module_data", pid=4)
    assert [h["va"] for h in hits] == [0x10000000 + 8 * i for i in range(10)]


async def test_leak_scan_cursor_picks_its_scope(env) -> None:
    env.c.umods = [_module("a.dll", 0x10000000, PAGE)]
    env.c.regions = {0x10000000: bytearray(b"SECRET") + bytearray(PAGE - 6)}
    d = await _leak(env, pid=4, cursor="leak:module_data:4:0x10000000")
    assert list(d["scopes"]) == ["module_data"]
    for cursor in ("leak:bogus", "leak:per_process:4:zz"):
        err = _err(await env.mem("leak_scan", needles=["x"], cursor=cursor))
        assert err["kind"] == "bad_arg"
    err = _err(await env.mem("leak_scan", needles=["x"],
                             options={"scopes": ["kernel_pool"]},
                             cursor="leak:module_data:0:0x1000"))
    assert err["kind"] == "bad_arg"


async def test_leak_scan_refuses_an_empty_needle(env) -> None:
    err = _err(await env.mem("leak_scan", needles=[""]))
    assert err["kind"] == "bad_arg"


# --------------------------------------------------------------------- 6 --

async def test_resolve_range_reports_the_size_cap(env) -> None:
    env.c.regions = {0x10000000: bytearray(0x200000)}
    body = await env.mem("resolve_range", space="kernel",
                         address="0x10000000", size=0x200000)
    d = _data(body)
    assert d["requested"] == 0x200000
    assert d["scanned"] == 0x100000
    assert d["truncated"] is True
    assert d["next_address"] == "0x10100000"
    assert body["coverage"]["status"] == "partial"
    assert body["coverage"]["limits"] == ["size_cap_reached"]


async def test_resolve_range_at_the_cap_is_complete(env) -> None:
    env.c.regions = {0x10000000: bytearray(0x100000)}
    body = await env.mem("resolve_range", space="kernel",
                         address="0x10000000", size=0x100000)
    assert _data(body)["truncated"] is False
    assert "next_address" not in body["data"]
    assert body["coverage"]["status"] == "complete"


# --------------------------------------------------------------------- 7 --

_KMODS = [_module("msfs.sys", 0xFFFFF80000100000, PAGE),
          _module("fs.sys", 0xFFFFF80000200000, PAGE),
          _module("ntoskrnl.exe", 0xFFFFF80000300000, PAGE)]
_UMODS = [_module("ntdll.dll", 0x7FF800000000, PAGE)]


@pytest.mark.parametrize("asked", ["fs.sys", "FS.SYS", "fs", "Fs"])
async def test_module_get_is_exact(env, asked) -> None:
    env.c.kmods = _KMODS
    d = _data(await env.mod("get", kernel=True, module=asked))
    assert [m["name"] for m in d["items"]] == ["fs.sys"]


async def test_module_get_not_found_lists_close_names(env) -> None:
    env.c.kmods = _KMODS
    err = _err(await env.mod("get", kernel=True, module="msf.sys"))
    assert err["kind"] == "not_found"
    assert "msfs.sys" in err["hint"]


@pytest.mark.parametrize("action,extra", [("list", {}),
                                          ("get", {"module": "fs.sys"})])
async def test_module_pid_zero_is_kernel(env, action, extra) -> None:
    env.c.kmods, env.c.umods = _KMODS, _UMODS
    env.c.calls.clear()
    d = _data(await env.mod(action, **extra))
    assert ("modules", 0, True) in env.c.calls
    assert "fs.sys" in [m["name"] for m in d["items"]]


async def test_module_user_pid_stays_user(env) -> None:
    env.c.kmods, env.c.umods = _KMODS, _UMODS
    d = _data(await env.mod("get", pid=4812, module="ntdll"))
    assert [m["name"] for m in d["items"]] == ["ntdll.dll"]


@pytest.mark.parametrize("action,extra", [
    ("list", {}), ("list", {"kernel": True}),
    ("get", {"module": "fs.sys"})])
async def test_module_kernel_on_user_view_is_refused(env, action,
                                                     extra) -> None:
    body = await env.raw("target_manage", {"action": "connect",
                                           "name": "user"})
    assert body["ok"] is True, body
    c = env.ctx.session.require_client("user")
    err = _err(await env.mod(action, name="user", **extra))
    assert err["kind"] == "bad_arg"
    assert ".kernel" in err["hint"]
    assert not [x for x in c.calls if x[0] == "modules"]


# --------------------------------------------------------------------- 8 --

_EXAMPLE_ERRORS = ("bad_arg", "invalid_parameter", "kwarg_collision",
                   "unknown_kwarg", "moved", "unknown_action",
                   "would_exceed", "too_wide")


def _parse_example(text: str) -> tuple[str, dict]:
    """``tool, kwargs`` of an example call; the ``0x...`` / ``…``
    placeholders get stand-in values."""
    call = ast.parse(text, mode="eval").body
    kwargs = {k.arg: ast.literal_eval(k.value) for k in call.keywords}
    for key, value in kwargs.items():
        if isinstance(value, str) and ("..." in value or "…" in value):
            kwargs[key] = ("0" * 64 if key.endswith(("sha", "hash"))
                           else "0x10000")
    return call.func.id, kwargs


async def _example_rows(env) -> list[tuple[str, str]]:
    env.c.kmods = [_module("ntoskrnl.exe", 0x10000, 0x400000)]
    env.c.umods = [_module("ntdll.dll", 0x10000, PAGE),
                   _module("kernel32.dll", 0x20000, PAGE)]
    env.c.regions = {0x10000: bytearray(0x400000)}
    # a current agent, so the on-target verbs take their normal path
    for view in env.ctx.session.clients:
        env.ctx.session._machine_info.setdefault(view, {}).update(
            dissect_version=2, pointer_map_version=1)
    enum = None
    for tool in await env.server.list_tools():
        if tool.name == "memory_manage":
            enum = tool.parameters["properties"]["action"]["enum"]
    rows = [(f"memory_manage.{v}", _MEMORY_ACTION_HELP[v]["example"])
            for v in enum if v in _MEMORY_ACTION_HELP]
    rows += [(f"module_manage.{v}", row["example"])
             for v, row in _MODULE_ACTION_HELP.items()]
    return rows


async def test_every_help_example_is_accepted(env) -> None:
    problems = []
    for label, example in await _example_rows(env):
        tool, kwargs = _parse_example(example)
        body = await env.raw(tool, kwargs)
        err = body.get("error")
        if isinstance(err, dict) and (
                err.get("kind") in _EXAMPLE_ERRORS
                or err.get("class") == "bad_arg"
                or re.search(r"Error:", str(err.get("error")))):
            problems.append(f"{label}: {example} -> {err.get('kind')}: "
                            f"{err.get('error')}")
    assert not problems, "\n" + "\n".join(problems)


@pytest.mark.parametrize("verb,protect", [("alloc", 0x40),
                                          ("protect", 0x20)])
async def test_allocator_examples_send_what_they_mean(env, verb,
                                                      protect) -> None:
    _tool, kwargs = _parse_example(_MEMORY_ACTION_HELP[verb]["example"])
    assert kwargs["protect"] == protect


# --------------------------------------------------------------------- 9 --

@pytest.mark.parametrize("extra", [{}, {"value": "9090"},
                                   {"bytes_hex": "9090"},
                                   {"data_hex": "  "}])
async def test_write_without_data_is_refused(env, extra) -> None:
    err = _err(await env.mem("write", pid=4, address="0x1000", **extra))
    assert err["kind"] == "bad_arg"
    assert "data_hex" in err["error"]
    assert _mutations(env.c) == []


# The version gates resolve the view a call without name= goes to.

def _advertise(env, **versions) -> None:
    for view in env.ctx.session.clients:
        env.ctx.session._machine_info.setdefault(view, {}).update(versions)


async def test_version_gates_without_name(env) -> None:
    _advertise(env, pointer_map_version=1)
    body = await env.mem("pointer_map_list")
    assert body["ok"] is True, body


@pytest.mark.parametrize("version", [0, 2])
async def test_dissect_on_old_and_current_agents(env, version) -> None:
    _advertise(env, dissect_version=version)
    env.c.regions = {0x10000000: bytearray(64)}
    body = await env.mem("dissect", pid=4, address="0x10000000", size=64)
    assert body["ok"] is True, body
    fast = any(c[0] == "dissect" for c in env.c.calls)
    assert fast is (version >= 1), env.c.calls


async def test_compact_row_filter_names_an_unknown_key(env) -> None:
    env.c.regions = {0x10000000: bytearray(64)}
    body = await env.mem("resolve_range", space="kernel", verbosity="compact",
                         address="0x10000000", size=64, filter={"nope": 1})
    assert body["coverage"]["status"] == "unknown", body
    assert any("nope" in w for w in body["warnings"]), body
