"""An answer that came out empty, or short, because of the default of an
optional setting names that setting - and says nothing when the setting could
not have changed it."""
from __future__ import annotations

import struct

import pytest

from .test_review_memory import _advertise, env  # noqa: F401 - fixture

BASE = 0x10000000
PAGE = 0x1000


def _said(body: dict) -> str:
    err = body.get("error") if isinstance(body.get("error"), dict) else {}
    return " ".join([*(body.get("warnings") or []), str(err.get("hint") or "")])


async def _scan(env, **kw) -> dict:
    args = {"pid": 4, "address": hex(BASE), "size": 64, "op": "eq", **kw}
    body = await env.mem("value_scan", **args)
    assert body["ok"] is True, body
    return body


def _fill(env, data: bytes = b"") -> None:
    env.c.regions = {BASE: bytearray(data or bytes(64))}


# ------------------------------------------------------------ value_scan --

async def test_value_scan_names_the_default_alignment(env) -> None:
    _fill(env)
    body = await _scan(env, value_type="int32", value=1234567)
    assert "options={'align': 1}" in _said(body), body


@pytest.mark.parametrize("kw", [
    {"value_type": "int32", "value": 1234567, "options": {"align": 4}},
    {"value_type": "int8", "value": 77},            # every byte already
    {"value_type": "int32", "value": 0},            # hits
])
async def test_value_scan_stays_quiet_when_no_setting_would_help(env, kw
                                                                 ) -> None:
    _fill(env)
    body = await _scan(env, **kw)
    assert "options={" not in _said(body), body


@pytest.mark.parametrize("value_type,default", [("float", "1e-4"),
                                                ("double", "1e-7")])
async def test_value_scan_names_the_default_tolerance(env, value_type, default
                                                      ) -> None:
    _fill(env)
    body = await _scan(env, value_type=value_type, value=12.5)
    assert "options={'tolerance':" in _said(body), body
    assert default in _said(body)
    body = await _scan(env, value_type=value_type, value=12.5,
                       options={"tolerance": 0.5})
    assert "tolerance" not in _said(body), body


async def test_value_scan_names_the_other_text_encodings(env) -> None:
    _fill(env)
    assert "value_type='utf16'" in _said(
        await _scan(env, value_type="string", value="zz"))
    assert "options={'encoding': 'utf16be'}" in _said(
        await _scan(env, value_type="utf16", value="zz"))


def _rows(*guards: int) -> dict:
    """A thread stack (reserve, guard, committed), then one data page per
    extra guard page the program set itself."""
    def row(base, size, protect, state=0x1000, owner=None):
        return {"base": base, "size": size, "protect": protect,
                "state": state, "type": 0x20000,
                "allocation_base": owner or base}

    stack = 0x20000000
    rows = [row(BASE, PAGE, 4),
            row(stack, 3 * PAGE, 0, state=0x2000),
            row(stack + 3 * PAGE, PAGE, 0x104, owner=stack),
            row(stack + 4 * PAGE, PAGE, 4, owner=stack)]
    rows += [row(g, PAGE, 0x104) for g in guards]
    return {"ok": True, "regions": rows}


def _regions(env, monkeypatch, *guards: int) -> None:
    env.c.regions = {BASE: bytearray(PAGE),
                     0x20004000: bytearray(PAGE)}

    async def query_regions(pid, **kw):
        return _rows(*guards)

    monkeypatch.setattr(env.c, "query_regions", query_regions, raising=False)


@pytest.mark.parametrize("verb,args", [
    ("value_scan", {"value_type": "int8", "op": "eq", "value": 77}),
    ("pattern_scan", {"pattern": "DE AD BE EF"}),
])
async def test_skipped_guard_pages_are_named_but_stack_guards_are_not(
        env, monkeypatch, verb, args) -> None:
    async def run(**extra):
        body = await env.mem(verb, pid=4, writable=True, **args, **extra)
        assert body["ok"] is True, body
        return body

    _regions(env, monkeypatch)
    assert "PAGE_GUARD" not in _said(await run())
    _regions(env, monkeypatch, 0x30000000)
    said = _said(await run())
    assert "PAGE_GUARD pages were not searched" in said
    # the option does not help: such a page cannot be read
    assert "include_guarded" not in said
    env.c.regions[0x30000000] = bytearray(PAGE)
    assert "PAGE_GUARD" not in _said(
        await run(options={"include_guarded": True}))


# ------------------------------------------------------------- next_scan --

async def test_next_scan_names_the_default_tolerance(env) -> None:
    _fill(env, struct.pack("<f", 1.0) * 16)
    first = await _scan(env, value_type="float", value=1.0)
    scan_id = first["data"]["scan_id"]
    body = await env.mem("next_scan", scan_id=scan_id, op="increased_by",
                         delta=1.0)
    assert "options={'tolerance':" in _said(body), body
    assert "scan_undo" in _said(body)


async def test_next_scan_on_integers_says_nothing(env) -> None:
    _fill(env)
    first = await _scan(env, value_type="int32", value=0)
    body = await env.mem("next_scan", scan_id=first["data"]["scan_id"],
                         op="eq", value=5)
    assert "options={" not in _said(body), body


# --------------------------------------------------------------- strings --

async def test_strings_names_min_len_only_when_shorter_strings_exist(env
                                                                     ) -> None:
    _fill(env, b"\0abc\0".ljust(64, b"\0"))
    body = await env.mem("strings", pid=4, address=hex(BASE), size=64)
    assert "options={'min_len': 3}" in _said(body), body
    _fill(env)
    body = await env.mem("strings", pid=4, address=hex(BASE), size=64)
    assert "min_len" not in _said(body), body


# ---------------------------------------------------------- pointer_scan --

def _record_pointer_scan(env, monkeypatch, chains=()) -> list[dict]:
    _advertise(env, pointer_map_version=1)
    seen: list[dict] = []

    async def pointer_scan(**kw):
        seen.append(kw)
        return {"ok": True, "chains": list(chains)}

    monkeypatch.setattr(env.c, "pointer_scan", pointer_scan)
    return seen


async def test_pointer_scan_names_what_could_widen_an_empty_result(
        env, monkeypatch) -> None:
    _record_pointer_scan(env, monkeypatch)
    said = _said(await env.mem("pointer_scan", map_id="pm1", target_va=BASE))
    assert "options={'static_only': false}" in said
    assert "max_depth" not in said and "max_offset" not in said

    said = _said(await env.mem(
        "pointer_scan", map_id="pm1", target_va=BASE,
        options={"static_only": False, "max_depth": 3, "max_offset": 64}))
    assert "static_only" not in said
    assert "'max_depth': 7" in said and "'max_offset': 4096" in said


async def test_pointer_scan_with_chains_says_nothing(env, monkeypatch) -> None:
    _record_pointer_scan(env, monkeypatch,
                         chains=[{"anchor_va": 1, "offsets": []}])
    body = await env.mem("pointer_scan", map_id="pm1", target_va=BASE)
    assert "options={" not in _said(body), body


async def test_pointer_scan_is_not_capped_at_the_shared_default(
        env, monkeypatch) -> None:
    seen = _record_pointer_scan(env, monkeypatch)
    await env.mem("pointer_scan", map_id="pm1", target_va=BASE)
    await env.mem("pointer_scan", map_id="pm1", target_va=BASE,
                  max_results=200)
    assert [kw["max_results"] for kw in seen] == [0, 200]


# ------------------------------------------------- walk_list, follow_chain --

def _linked(env) -> None:
    data = bytearray(PAGE)
    for i, nxt in enumerate((BASE + 0x100, BASE + 0x200, 0)):
        struct.pack_into("<Q", data, i * 0x100, nxt)
    env.c.regions = {BASE: data}


async def test_walk_list_cut_at_max_hops_says_how_to_go_on(env) -> None:
    _linked(env)
    body = await env.mem("walk_list", pid=4, address=hex(BASE),
                         options={"max_hops": 2})
    assert body["data"]["stopped_at"] == "max_hops"
    assert "options={'max_hops': 8}" in _said(body), body


@pytest.mark.parametrize("hops", [3, 64])
async def test_walk_list_that_reached_the_end_says_so(env, hops) -> None:
    _linked(env)
    body = await env.mem("walk_list", pid=4, address=hex(BASE),
                         options={"max_hops": hops})
    assert body["data"]["stopped_at"] == "null", body
    assert "options={" not in _said(body)


@pytest.mark.parametrize("verb,kw", [
    ("walk_list", {}), ("follow_chain", {"offsets": [0]})])
async def test_a_failed_kernel_read_names_allow_fault_only_if_allowed(
        env, verb, kw) -> None:
    env.c.regions = {}
    args = {"address": "0xfffff80000001000", "space": "kernel", **kw}
    assert "options={'allow_fault'" not in _said(await env.mem(verb, **args))
    env.ctx.cfg.security.allow_kernel_softfault = True
    assert "options={'allow_fault': true}" in _said(
        await env.mem(verb, **args))


async def test_expect_ascii_without_a_terminal_read_is_not_silent(env) -> None:
    _linked(env)
    body = await env.mem("follow_chain", pid=4, address=hex(BASE),
                         offsets=[0], options={"expect_ascii": True})
    assert body["ok"] is True, body
    assert "options={'terminal_size':" in _said(body), body


async def test_follow_chain_shows_text_and_explains_the_last_offset(env
                                                                    ) -> None:
    data = bytearray(PAGE)
    struct.pack_into("<Q", data, 0x10, BASE + 0x100)
    data[0x100:0x105] = b"hello"
    env.c.regions = {BASE: data}

    async def chain(offsets, **options):
        return await env.mem("follow_chain", pid=4, address=hex(BASE),
                             offsets=offsets,
                             options={"terminal_size": 5, **options})

    body = await chain([0x10, 0])
    assert body["data"]["hops"][-1]["ascii"] == "hello", body
    # Without the 0 the read lands on the pointer itself, not on the text.
    body = await chain([0x10], expect_ascii=True)
    assert body["ok"] is False
    assert "end offsets with 0" in _said(body), body


# --------------------------------------------------------------- dissect --

async def test_a_dissect_cut_by_the_row_cap_says_so(env) -> None:
    env.c.regions = {BASE: bytearray(0x8000)}
    body = await env.mem("dissect", pid=4, address=hex(BASE), size=0x8000,
                         options={"decorate": False})
    assert "options={'align': 8}" in _said(body), body
    body = await env.mem("dissect", pid=4, address=hex(BASE), size=0x4000,
                         options={"decorate": False})
    assert "options={" not in _said(body), body


@pytest.mark.parametrize("align", [8, "8"])
async def test_dissect_align_given_as_text_is_honoured(env, align) -> None:
    _advertise(env, dissect_version=2)
    await env.mem("dissect", pid=4, address=hex(BASE), size=64,
                  options={"align": align})
    sent = [c[1] for c in env.c.calls if c[0] == "dissect"]
    assert sent[-1]["align"] == 8


async def test_dissect_align_that_is_no_number_is_refused(env) -> None:
    body = await env.mem("dissect", pid=4, address=hex(BASE), size=64,
                         options={"align": "wide"})
    assert body["ok"] is False and "align must be 4 or 8" in str(body), body


async def test_compare_with_too_few_instances_says_so(env, monkeypatch) -> None:
    _advertise(env, dissect_version=2)

    async def dissect_compare(**kw):
        return {"ok": True, "offsets": [
            {"offset": 0, "classification": "inconclusive"}]}

    monkeypatch.setattr(env.c, "dissect_compare", dissect_compare)
    body = await env.mem("dissect_compare", pid=4, window_size=16,
                         base_vas=[BASE, BASE + 0x100],
                         options={"decorate": False})
    assert "options={'min_instances_for_class': 2}" in _said(body), body


# ------------------------------------------------------------- leak_scan --

async def test_an_empty_leak_scan_names_the_scope_it_skipped(env) -> None:
    body = await env.mem("leak_scan", needles=["nothing-like-this"])
    assert "options={'scopes': ['per_process']}" in _said(body), body
    body = await env.mem("leak_scan", needles=["nothing-like-this"],
                         options={"scopes": ["module_data"]})
    assert "per_process" not in _said(body), body
