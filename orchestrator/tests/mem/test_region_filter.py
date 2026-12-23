"""Unit tests for ``mem.region_filter`` (Wave 1 Phase A).

Pure Python — the agent client is a hand-written mock. No live target
or pry server involvement.
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

_ORCH_DIR = Path(__file__).resolve().parents[2]
if str(_ORCH_DIR) not in sys.path:
    sys.path.insert(0, str(_ORCH_DIR))

from src.pry.mcp.tools.mem.region_filter import (  # noqa: E402
    _any_region_flag_set,
    _coalesce,
    _intersect,
    _mem_types_to_ints,
    _vad_predicate,
    resolve_spans,
)

# PAGE_* flag constants used by the tests (kept local so the test
# doesn't have to track module-private names).
PAGE_NOACCESS = 0x01
PAGE_READONLY = 0x02
PAGE_READWRITE = 0x04
PAGE_WRITECOPY = 0x08
PAGE_EXECUTE = 0x10
PAGE_EXECUTE_READ = 0x20
PAGE_EXECUTE_READWRITE = 0x40
PAGE_EXECUTE_WRITECOPY = 0x80
PAGE_GUARD = 0x100


# ----------------------------------------------------------- mock client ----

class _Fail:
    """Raise when called — used to assert code paths don't touch a
    particular RPC."""
    def __init__(self, label: str):
        self._label = label

    def __call__(self, *_a, **_kw):
        raise AssertionError(f"mock: unexpected call to {self._label}")

    async def __acall__(self, *_a, **_kw):  # pragma: no cover
        raise AssertionError(f"mock: unexpected await on {self._label}")


class MockClient:
    """Agent client stub. Each method is set per-test to control the
    call surface explicitly."""
    def __init__(self, *, vads=None, heaps=None, modules=None,
                 threads=None, reads=None, raises=None):
        self._vads = vads
        self._heaps = heaps
        self._modules = modules
        self._threads = threads or {"threads": []}
        self._reads = reads or {}
        self._raises = raises or {}

    async def vad_list(self, pid, *, limit=0, offset=0):
        if "vad_list" in self._raises:
            raise self._raises["vad_list"]
        if self._vads is None:
            raise AssertionError("mock: vad_list unexpectedly called")
        return list(self._vads)

    async def mem_heaps(self, pid):
        if "mem_heaps" in self._raises:
            raise self._raises["mem_heaps"]
        if self._heaps is None:
            raise AssertionError("mock: mem_heaps unexpectedly called")
        return list(self._heaps)

    async def mem_modules(self, pid, kernel=False, *, limit=0, offset=0):
        if "mem_modules" in self._raises:
            raise self._raises["mem_modules"]
        if self._modules is None:
            raise AssertionError("mock: mem_modules unexpectedly called")
        return list(self._modules)

    async def thread_list(self, pid=0, kernel=False, with_context=False):
        if "thread_list" in self._raises:
            raise self._raises["thread_list"]
        return dict(self._threads)

    async def mem_read(self, pid, address, size, space="user",
                       allow_fault=False, partial=False, timeout=None,
                       want_meta=False, *, max_bytes=0, allow_mmio=False):
        if "mem_read" in self._raises:
            raise self._raises["mem_read"]
        key = (int(address), int(size))
        data = self._reads.get(key)
        if data is None:
            raise AssertionError(
                f"mock: mem_read unexpected (addr=0x{address:x}, size={size})")
        return data


# ----------------------------------------------- pure-function unit tests --

def test_any_region_flag_set_default_false():
    assert _any_region_flag_set(
        writable=False, executable=False, cow=False,
        include_guarded=False, mem_types=None, scope="") is False
    assert _any_region_flag_set(
        writable=False, executable=False, cow=False,
        include_guarded=False, mem_types=None, scope="all") is False


@pytest.mark.parametrize("flag", [
    {"writable": True}, {"executable": True}, {"cow": True},
    {"include_guarded": True}, {"mem_types": ["private"]},
    {"scope": "heap"}, {"scope": "image"}, {"scope": "stack"},
])
def test_any_region_flag_set_true_for_each(flag):
    defaults = {
        "writable": False, "executable": False, "cow": False,
        "include_guarded": False, "mem_types": None, "scope": "",
    }
    defaults.update(flag)
    assert _any_region_flag_set(**defaults) is True


def test_mem_types_to_ints_labels_and_ints():
    notes: list[str] = []
    # "mapped" removed this wave (review H1); "private"/"image" are
    # the short labels, Vad* names + raw ints also accepted.
    out = _mem_types_to_ints(["private", "image", "7", "0x3"], notes)
    assert out == {0, 2, 3, 7}
    assert notes == []


def test_mem_types_to_ints_unknown_labels_land_in_notes():
    notes: list[str] = []
    out = _mem_types_to_ints(["private", "weird_label"], notes)
    assert out == {0}
    assert any(n.startswith("mem_types_unknown:weird_label") for n in notes)


def test_mem_types_to_ints_none_returns_none():
    assert _mem_types_to_ints(None, []) is None
    assert _mem_types_to_ints([], []) is None


def test_vad_predicate_writable_drops_readonly():
    pred = _vad_predicate(writable=True, executable=False, cow=False,
                          include_guarded=False, want_types=None)
    assert pred({"protect": PAGE_READONLY}) is False
    assert pred({"protect": PAGE_READWRITE}) is True
    assert pred({"protect": PAGE_EXECUTE_READWRITE}) is True
    assert pred({"protect": PAGE_WRITECOPY}) is True


def test_vad_predicate_executable_drops_data():
    pred = _vad_predicate(writable=False, executable=True, cow=False,
                          include_guarded=False, want_types=None)
    assert pred({"protect": PAGE_READONLY}) is False
    assert pred({"protect": PAGE_READWRITE}) is False
    assert pred({"protect": PAGE_EXECUTE}) is True
    assert pred({"protect": PAGE_EXECUTE_READ}) is True
    assert pred({"protect": PAGE_EXECUTE_READWRITE}) is True


def test_vad_predicate_cow_drops_non_copy_on_write():
    pred = _vad_predicate(writable=False, executable=False, cow=True,
                          include_guarded=False, want_types=None)
    assert pred({"protect": PAGE_READWRITE}) is False
    assert pred({"protect": PAGE_WRITECOPY}) is True
    assert pred({"protect": PAGE_EXECUTE_WRITECOPY}) is True


def test_vad_predicate_guard_dropped_unless_include_guarded():
    pred_strict = _vad_predicate(writable=True, executable=False, cow=False,
                                 include_guarded=False, want_types=None)
    pred_loose = _vad_predicate(writable=True, executable=False, cow=False,
                                include_guarded=True, want_types=None)
    guarded_rw = {"protect": PAGE_READWRITE | PAGE_GUARD}
    assert pred_strict(guarded_rw) is False
    assert pred_loose(guarded_rw) is True


def test_vad_predicate_mem_types_subset():
    pred = _vad_predicate(writable=False, executable=False, cow=False,
                          include_guarded=False, want_types={2})  # image only
    assert pred({"protect": PAGE_READWRITE, "vad_type": 0}) is False
    assert pred({"protect": PAGE_READWRITE, "vad_type": 2}) is True


def test_coalesce_merges_overlapping():
    out = _coalesce([(0x1000, 0x1000), (0x1500, 0x1000),
                      (0x3000, 0x1000)])
    # [0x1000, 0x2000) + [0x1500, 0x2500) merge to [0x1000, 0x2500)
    assert out == [(0x1000, 0x1500), (0x3000, 0x1000)]


def test_coalesce_drops_zero_and_merges_adjacent():
    out = _coalesce([(0x1000, 0), (0x1000, 0x1000), (0x2000, 0x1000)])
    assert out == [(0x1000, 0x2000)]


def test_intersect_basic():
    a = [(0x1000, 0x2000)]     # [0x1000, 0x3000)
    b = [(0x2000, 0x2000)]     # [0x2000, 0x4000)
    assert _intersect(a, b) == [(0x2000, 0x1000)]  # [0x2000, 0x3000)


def test_intersect_disjoint_is_empty():
    a = [(0x1000, 0x1000)]
    b = [(0x3000, 0x1000)]
    assert _intersect(a, b) == []


def test_intersect_multi_span():
    a = [(0x1000, 0x1000), (0x3000, 0x1000)]
    b = [(0x0500, 0x2000), (0x3500, 0x0500)]
    # Expected: a ∩ b = [0x1000, 0x2000) + [0x3500, 0x3A00)
    assert _intersect(a, b) == [(0x1000, 0x1000), (0x3500, 0x0500)]


# ----------------------------------------------- resolve_spans() tests ----

def _run(coro):
    import asyncio
    return asyncio.new_event_loop().run_until_complete(coro)


def test_resolve_no_flags_no_sections_whole_space():
    """With no region filter and no base range, resolve_spans returns
    empty spans — caller's whole-space fast path applies."""
    c = MockClient()
    spans, info, err = _run(resolve_spans(
        c, pid=1, space="user", kernel_lookup=False))
    assert err is None
    assert spans == []
    assert info["region_filter"]["scope"] == "all"
    assert info["notes"] == []


def test_resolve_address_size_only():
    """address+size alone becomes a one-element base span list."""
    c = MockClient()
    spans, info, err = _run(resolve_spans(
        c, pid=1, space="user", kernel_lookup=False,
        address=0x1000, size=0x4000))
    assert err is None
    assert spans == [(0x1000, 0x4000)]


def test_resolve_writable_filters_vad_rows():
    vads = [
        {"start": 0x10000, "end": 0x11000, "protect": PAGE_READONLY,
         "vad_type": 0},
        {"start": 0x20000, "end": 0x23000, "protect": PAGE_READWRITE,
         "vad_type": 0},
        {"start": 0x30000, "end": 0x31000,
         "protect": PAGE_EXECUTE_READ, "vad_type": 2},
    ]
    c = MockClient(vads=vads)
    spans, info, err = _run(resolve_spans(
        c, pid=1, space="user", kernel_lookup=False, writable=True))
    assert err is None
    assert spans == [(0x20000, 0x3000)]  # only the RW row
    assert info["vad_match_count"] == 1


def test_resolve_executable_filters_vad_rows():
    vads = [
        {"start": 0x10000, "end": 0x11000, "protect": PAGE_READWRITE,
         "vad_type": 0},
        {"start": 0x20000, "end": 0x21000, "protect": PAGE_EXECUTE_READ,
         "vad_type": 2},
    ]
    c = MockClient(vads=vads)
    spans, _info, err = _run(resolve_spans(
        c, pid=1, space="user", kernel_lookup=False, executable=True))
    assert err is None
    assert spans == [(0x20000, 0x1000)]


def test_resolve_mem_types_subsets_by_label():
    vads = [
        {"start": 0x10000, "end": 0x11000, "protect": PAGE_READWRITE,
         "vad_type": 0},  # private
        {"start": 0x20000, "end": 0x21000, "protect": PAGE_READWRITE,
         "vad_type": 2},  # image
    ]
    c = MockClient(vads=vads)
    spans, _info, err = _run(resolve_spans(
        c, pid=1, space="user", kernel_lookup=False, writable=True,
        mem_types=["image"]))
    assert err is None
    assert spans == [(0x20000, 0x1000)]


def test_resolve_guard_dropped_by_default():
    vads = [
        {"start": 0x10000, "end": 0x11000,
         "protect": PAGE_READWRITE | PAGE_GUARD, "vad_type": 0},
        {"start": 0x20000, "end": 0x21000, "protect": PAGE_READWRITE,
         "vad_type": 0},
    ]
    c = MockClient(vads=vads)
    spans, _info, err = _run(resolve_spans(
        c, pid=1, space="user", kernel_lookup=False, writable=True))
    assert err is None
    assert spans == [(0x20000, 0x1000)]


def test_resolve_guard_kept_with_include_guarded():
    vads = [
        {"start": 0x10000, "end": 0x11000,
         "protect": PAGE_READWRITE | PAGE_GUARD, "vad_type": 0},
    ]
    c = MockClient(vads=vads)
    spans, _info, err = _run(resolve_spans(
        c, pid=1, space="user", kernel_lookup=False, writable=True,
        include_guarded=True))
    assert err is None
    assert spans == [(0x10000, 0x1000)]


def test_resolve_scope_image_uses_modules():
    vads = [
        {"start": 0x400000, "end": 0x500000,
         "protect": PAGE_EXECUTE_READ, "vad_type": 2},
        {"start": 0x10000, "end": 0x11000, "protect": PAGE_READWRITE,
         "vad_type": 0},
    ]
    modules = [{"base": 0x400000, "size": 0x100000}]
    c = MockClient(vads=vads, modules=modules)
    spans, _info, err = _run(resolve_spans(
        c, pid=1, space="user", kernel_lookup=False, executable=True,
        scope="image"))
    assert err is None
    assert spans == [(0x400000, 0x100000)]


def test_resolve_scope_stack_walks_tebs():
    vads = [
        {"start": 0x7FFFF0000000, "end": 0x7FFFF0010000,
         "protect": PAGE_READWRITE, "vad_type": 0},
    ]
    threads = {"threads": [
        {"tid": 100, "teb": 0x7FFFF0100000},
    ]}
    # TEB+0x08 = StackBase (high), TEB+0x10 = StackLimit (low)
    teb = 0x7FFFF0100000
    stack_base = 0x7FFFF0008000
    stack_limit = 0x7FFFF0001000
    reads = {(teb + 0x08, 16):
             stack_base.to_bytes(8, "little")
             + stack_limit.to_bytes(8, "little")}
    c = MockClient(vads=vads, threads=threads, reads=reads)
    spans, _info, err = _run(resolve_spans(
        c, pid=1, space="user", kernel_lookup=False, writable=True,
        scope="stack"))
    assert err is None
    # Expected: VAD-writable (0x7FFFF0000000..0x7FFFF0010000) ∩ stack
    # (0x7FFFF0001000..0x7FFFF0008000) = (0x7FFFF0001000, 0x7000)
    assert spans == [(0x7FFFF0001000, 0x7000)]


def test_resolve_kernel_space_degrades_to_noop_with_note():
    """Kernel space has no VAD; the region filter degrades to a
    passthrough with a note."""
    c = MockClient()  # no vad_list / heaps / modules required
    spans, info, err = _run(resolve_spans(
        c, pid=4, space="kernel", kernel_lookup=True, writable=True))
    assert err is None
    assert spans == []  # no base spans given
    assert "kernel_space_filter_degraded" in info["notes"]


def test_resolve_no_match_returns_err():
    vads = [
        {"start": 0x10000, "end": 0x11000, "protect": PAGE_READONLY,
         "vad_type": 0},
    ]
    c = MockClient(vads=vads)
    spans, _info, err = _run(resolve_spans(
        c, pid=1, space="user", kernel_lookup=False, writable=True))
    assert spans == []
    assert err is not None
    assert err["kind"] == "no_match"


def test_resolve_unknown_scope_bad_arg():
    c = MockClient(vads=[])
    _spans, _info, err = _run(resolve_spans(
        c, pid=1, space="user", kernel_lookup=False, scope="weird"))
    assert err is not None
    assert err["kind"] == "bad_arg"
    assert "weird" in err["error"]


def test_resolve_vad_failure_falls_back_with_note():
    """When vad_list raises, resolve_spans should degrade to base
    spans + notes rather than hard-failing."""
    c = MockClient(raises={"vad_list": RuntimeError("fake")})
    spans, info, err = _run(resolve_spans(
        c, pid=1, space="user", kernel_lookup=False, writable=True,
        address=0x1000, size=0x1000))
    assert err is None
    assert spans == [(0x1000, 0x1000)]
    assert any(n.startswith("vad_failed:") for n in info["notes"])


# ------------------------------------- regions RPC vs VAD fallback (new) ----

MEM_COMMIT = 0x1000
MEM_PRIVATE = 0x20000
MEM_MAPPED = 0x40000
MEM_IMAGE = 0x1000000


class RegionsMockClient(MockClient):
    """MockClient that also serves Memory.QueryRegions."""
    def __init__(self, *, regions=None, source="virtualquery",
                 region_exc=None, **kw):
        super().__init__(**kw)
        self._regions = regions
        self._source = source
        self._region_exc = region_exc
        self.region_calls = 0

    async def query_regions(self, pid, **kw):
        self.region_calls += 1
        if self._region_exc is not None:
            raise self._region_exc
        return {"regions": list(self._regions or []), "source": self._source,
                "source_reason": "", "total": len(self._regions or [])}


def _region(base, size, protect, typ, state=MEM_COMMIT):
    return {"base": str(base), "size": str(size), "protect": protect,
            "state": state, "type": typ, "allocation_protect": PAGE_READWRITE}


def test_resolve_executable_uses_current_protection_from_regions():
    """A page allocated RW then VirtualProtect'ed to RX is executable NOW
    but its VAD still says RW: the regions path must see it, the VAD path
    cannot."""
    regions = [
        _region(0x10000, 0x1000, PAGE_EXECUTE_READ, MEM_PRIVATE),  # was RW
        _region(0x20000, 0x1000, PAGE_READWRITE, MEM_PRIVATE),
    ]
    vads = [{"start": 0x10000, "end": 0x11000, "protect": PAGE_READWRITE,
             "vad_type": 0},
            {"start": 0x20000, "end": 0x21000, "protect": PAGE_READWRITE,
             "vad_type": 0}]
    c = RegionsMockClient(regions=regions, vads=vads)
    spans, info, err = _run(resolve_spans(
        c, pid=1, space="user", kernel_lookup=False, executable=True))
    assert err is None
    assert spans == [(0x10000, 0x1000)]
    assert info["region_source"] == "virtualquery"
    assert "region_filter_alloc_protect_only" not in info["notes"]
    assert c.region_calls == 1


def test_resolve_mapped_label_uses_mem_type_from_regions():
    regions = [
        _region(0x10000, 0x1000, PAGE_READWRITE, MEM_PRIVATE),
        _region(0x20000, 0x1000, PAGE_READWRITE, MEM_MAPPED),
        _region(0x30000, 0x1000, PAGE_EXECUTE_READ, MEM_IMAGE),
    ]
    c = RegionsMockClient(regions=regions)
    spans, _info, err = _run(resolve_spans(
        c, pid=1, space="user", kernel_lookup=False, writable=True,
        mem_types=["mapped"]))
    assert err is None
    assert spans == [(0x20000, 0x1000)]


def test_resolve_regions_skip_non_committed_rows():
    regions = [_region(0x10000, 0x1000, 0, MEM_PRIVATE, state=0x2000),
               _region(0x20000, 0x1000, PAGE_READWRITE, MEM_PRIVATE)]
    c = RegionsMockClient(regions=regions)
    spans, _i, err = _run(resolve_spans(
        c, pid=1, space="user", kernel_lookup=False, writable=True))
    assert err is None and spans == [(0x20000, 0x1000)]


@pytest.mark.parametrize("kw", [
    {"region_exc": RuntimeError("unimplemented")},   # old agent / RPC refused
    {"source": "vad"},                               # agent fell back itself
])
def test_resolve_falls_back_to_vad_with_note(kw):
    vads = [{"start": 0x10000, "end": 0x11000, "protect": PAGE_READWRITE,
             "vad_type": 0}]
    c = RegionsMockClient(regions=[], vads=vads, **kw)
    spans, info, err = _run(resolve_spans(
        c, pid=1, space="user", kernel_lookup=False, writable=True))
    assert err is None
    assert spans == [(0x10000, 0x1000)]
    assert "region_filter_alloc_protect_only" in info["notes"]
    assert info["region_source"] == "vad"


def test_resolve_vad_fallback_distinguishes_private_from_mapped_when_ext_valid():
    vads = [
        {"start": 0x10000, "end": 0x11000, "protect": PAGE_READWRITE,
         "vad_type": 0, "ext_valid": True, "private_memory": True},
        {"start": 0x20000, "end": 0x21000, "protect": PAGE_READWRITE,
         "vad_type": 0, "ext_valid": True, "private_memory": False},
    ]
    c = MockClient(vads=vads)  # no query_regions at all (old client)
    spans, info, err = _run(resolve_spans(
        c, pid=1, space="user", kernel_lookup=False, writable=True,
        mem_types=["mapped"]))
    assert err is None and spans == [(0x20000, 0x1000)]
    assert "mem_type_private_vs_mapped_unknown" not in info["notes"]


def test_resolve_vad_fallback_old_driver_mapped_label_is_overinclusive():
    vads = [{"start": 0x10000, "end": 0x11000, "protect": PAGE_READWRITE,
             "vad_type": 0}]
    c = MockClient(vads=vads)
    spans, info, err = _run(resolve_spans(
        c, pid=1, space="user", kernel_lookup=False, writable=True,
        mem_types=["mapped"]))
    assert err is None and spans == [(0x10000, 0x1000)]
    assert "mem_type_private_vs_mapped_unknown" in info["notes"]


def test_mem_types_to_ints_accepts_mapped_label():
    notes: list[str] = []
    assert _mem_types_to_ints(["mapped"], notes) == {0}
    assert notes == []


# ------------------------------- scope='heap': private memory, no stacks ----

TEB = 0x7FF700000000
STACK_LO = 0x90000000      # the stack's reservation
STACK_GUARD = 0x900FD000
STACK_LIMIT = 0x900FE000   # TEB.StackLimit
STACK_BASE = 0x90100000    # TEB.StackBase, top of the reservation


def _teb_reads(limit=STACK_LIMIT, base=STACK_BASE):
    return {(TEB + 0x08, 16):
            base.to_bytes(8, "little") + limit.to_bytes(8, "little")}


def _private(base, size, protect=PAGE_READWRITE, allocation=None):
    row = _region(base, size, protect, MEM_PRIVATE)
    row["allocation_base"] = str(allocation or base)
    return row


def _stack_rows():
    return [_private(STACK_GUARD, 0x1000, PAGE_READWRITE | PAGE_GUARD, STACK_LO),
            _private(STACK_LIMIT, 0x2000, allocation=STACK_LO)]


def _heap(c, **kw):
    return _run(resolve_spans(
        c, pid=1, space="user", kernel_lookup=False, scope="heap", **kw))


def _one_thread():
    return {"threads": [{"tid": 100, "teb": TEB}]}


def test_scope_heap_takes_every_private_region_and_asks_for_no_heap_list():
    # heaps=None: mem_heaps raises if it is called
    c = RegionsMockClient(regions=[_private(0x10000, 0x1000),
                                   _private(0x7000000, 0x4000),
                                   *_stack_rows()],
                          threads=_one_thread(), reads=_teb_reads())
    spans, info, err = _heap(c)
    assert err is None
    assert spans == [(0x10000, 0x1000), (0x7000000, 0x4000)]
    assert info["notes"] == []
    assert info["scope_heap_span_count"] == 2


def test_scope_heap_removes_the_whole_stack_reservation_guard_included():
    c = RegionsMockClient(regions=[_private(0x10000, 0x1000), *_stack_rows()],
                          threads=_one_thread(), reads=_teb_reads())
    spans, _info, err = _heap(c, include_guarded=True)
    assert err is None
    assert spans == [(0x10000, 0x1000)]


def test_scope_heap_keeps_what_surrounds_a_stack_placed_inside_a_bigger_block():
    """A coroutine stack can live inside a heap block: only the stack goes."""
    block = _private(0xA0000000, 0x10000)
    c = RegionsMockClient(regions=[block], threads=_one_thread(),
                          reads=_teb_reads(0xA0004000, 0xA0008000))
    spans, _info, err = _heap(c)
    assert err is None
    assert spans == [(0xA0000000, 0x4000), (0xA0008000, 0x8000)]


def test_scope_heap_excludes_images_and_mapped_views():
    c = RegionsMockClient(regions=[
        _private(0x10000, 0x1000),
        _region(0x20000, 0x1000, PAGE_READWRITE, MEM_MAPPED),
        _region(0x30000, 0x1000, PAGE_READWRITE, MEM_IMAGE),
    ], threads={"threads": []})
    spans, _info, err = _heap(c)
    assert err is None
    assert spans == [(0x10000, 0x1000)]


def test_scope_heap_combines_with_flags_and_address_window():
    c = RegionsMockClient(regions=[
        _private(0x10000, 0x10000),
        _private(0x20000, 0x1000, PAGE_EXECUTE_READ),
        _private(0x40000, 0x1000),
    ], threads={"threads": []})
    spans, _info, err = _heap(c, writable=True, address=0x14000, size=0x20000)
    assert err is None
    assert spans == [(0x14000, 0xC000)]


@pytest.mark.parametrize("kw, note", [
    ({"raises": {"mem_read": RuntimeError("paged out")}}, "teb_read_failed:1"),
    ({"raises": {"thread_list": RuntimeError("denied")}},
     "thread_list_failed:RuntimeError"),
    ({"threads": {"threads": [{"tid": 100, "teb": 0}]}}, "teb_read_failed:1"),
    ({"threads": {"ok": False, "error": "x", "threads": []}},
     "thread_list_failed:x"),
])
def test_scope_heap_without_stack_bounds_still_scans_and_says_so(kw, note):
    kw.setdefault("threads", _one_thread())
    c = RegionsMockClient(regions=[_private(0x10000, 0x1000), *_stack_rows()],
                          **kw)
    spans, info, err = _heap(c)
    assert err is None
    assert (0x10000, 0x1000) in spans and (STACK_LIMIT, 0x2000) in spans
    assert note in info["notes"]
    assert "stacks_not_all_excluded" in info["notes"]


def test_scope_heap_on_the_vad_path():
    def vad(start, end, vt=0, private=True):
        return {"start": start, "end": end, "protect": PAGE_READWRITE,
                "vad_type": vt, "ext_valid": True, "private_memory": private}

    c = MockClient(vads=[
        vad(0x10000, 0x11000),
        vad(0x20000, 0x21000, private=False),          # mapped
        vad(0x30000, 0x31000, vt=2, private=False),    # image
        vad(0x40000, 0x41000, vt=4),                   # write-watch (GC heaps)
        vad(STACK_LO, STACK_BASE),
    ], threads=_one_thread(), reads=_teb_reads())
    spans, info, err = _heap(c)
    assert err is None
    assert spans == [(0x10000, 0x1000), (0x40000, 0x1000)]
    assert "mem_type_private_vs_mapped_unknown" not in info["notes"]


def test_scope_heap_on_an_old_driver_keeps_what_may_be_private():
    vads = [{"start": 0x10000, "end": 0x11000, "protect": PAGE_READWRITE,
             "vad_type": 0},
            {"start": 0x30000, "end": 0x31000, "protect": PAGE_READWRITE,
             "vad_type": 2}]
    c = MockClient(vads=vads, threads={"threads": []})
    spans, info, err = _heap(c)
    assert err is None
    assert spans == [(0x10000, 0x1000)]
    assert "mem_type_private_vs_mapped_unknown" in info["notes"]
