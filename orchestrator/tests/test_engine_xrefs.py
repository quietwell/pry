"""One xref row per (site, target, kind), ``xrefs_in`` = the sites that call a
function, and audit's reachability: a walk from entry and exports over direct
calls."""

from __future__ import annotations

import json
import struct

import _pefixture as fx
import pytest

from pry import analysis as _an
from pry.analysis import audit, engine, pe, pseudo
from pry.mcp.tools import bin_engine

TEXT = fx.IMAGE_BASE + fx.TEXT_RVA

ENTRY, A, B, F, P, G, C, DEAD, D, E, TAIL, TAKEN = (
    TEXT + off for off in (0x00, 0x40, 0x60, 0x80, 0xA0, 0xB0, 0xC0, 0xD0,
                           0x100, 0x110, 0x120, 0x130))


def _image() -> bytes:
    """entry calls A twice, B, P, D and E and takes TAKEN's address. P is one
    function in three .pdata ranges: F (placed before it) and G chain back to
    it. D and E run into one shared tail. Nothing calls DEAD."""
    imports = {"ntoskrnl.exe": ["memcpy"]}
    probe = pe.parse(fx.build_pe(imports=imports), layout="file")
    iat = fx.IMAGE_BASE + probe.imports[0]["entries"][0]["thunk_rva"]
    code = bytearray(b"\xcc" * 0x140)
    at = 0

    def org(va: int) -> None:
        nonlocal at
        at = va - TEXT

    def put(raw: bytes) -> None:
        nonlocal at
        code[at:at + len(raw)] = raw
        at += len(raw)

    def rel32(opcode: bytes, target: int) -> None:
        put(opcode + struct.pack("<i", target - (TEXT + at + len(opcode) + 4)))

    def rel8(opcode: bytes, target: int) -> None:
        put(opcode + struct.pack("<b", target - (TEXT + at + 2)))

    def sink() -> None:
        put(b"\x49\x29\xd0")                    # sub r8, rdx
        rel32(b"\xff\x15", iat)                 # call [memcpy]

    for target in (A, A, B, P, D, E):
        rel32(b"\xe8", target)
    rel32(b"\x48\x8d\x05", TAKEN)               # lea rax, [TAKEN]
    put(b"\xc3")
    org(A)
    rel32(b"\xe8", A)                           # calls itself
    put(b"\x85\xc9")
    rel8(b"\x74", A + 0x0E)
    rel32(b"\xe9", B)                           # tail jump
    put(b"\xc3")
    org(B)
    put(b"\xc3")
    org(F)
    sink()
    rel32(b"\xe8", C)
    put(b"\xc3")
    org(P)
    put(b"\x85\xc9")
    rel8(b"\x74", F)                            # conditional, into F
    rel32(b"\xe9", G)                           # unconditional, into G
    org(G)
    rel8(b"\xeb", P)                            # back to the start of P
    org(C)
    put(b"\xc3")
    org(DEAD)
    sink()
    rel32(b"\xe8", C)
    put(b"\xc3")
    org(D)
    rel8(b"\xeb", TAIL)
    org(E)
    rel8(b"\xeb", TAIL)
    org(TAIL)
    sink()
    rel32(b"\xe8", C)
    put(b"\xc3")
    org(TAKEN)
    sink()
    put(b"\xc3")

    ranges = [(ENTRY, ENTRY + 0x26), (A, A + 0x0F), (B, B + 1),
              (F, F + 0x0F), (P, P + 9), (G, G + 2), (C, C + 1),
              (DEAD, DEAD + 0x0F),
              (D, D + 2), (E, E + 2), (TAKEN, TAKEN + 0x0A)]
    parent = (P - fx.IMAGE_BASE, P - fx.IMAGE_BASE + 9, fx.RDATA_RVA)
    data = bytearray(fx.build_pe(
        code=bytes(code), imports=imports,
        pdata=[(s - fx.IMAGE_BASE, e - fx.IMAGE_BASE) for s, e in ranges],
        strings=[(0x00, b"\x01\x00\x00\x00"),
                 (0x10, b"\x21\x00\x00\x00" + struct.pack("<III", *parent))]))
    for n, (start, _end) in enumerate(ranges):
        unwind = fx.RDATA_RVA + (0x10 if start in (G, F) else 0)
        struct.pack_into("<I", data,
                         fx.SEC_RAW[fx.RDATA_RVA] + 0x100 + n * 12 + 8, unwind)
    return bytes(data)


@pytest.fixture(scope="module")
def view():
    return engine.ImageView(pe.parse(_image(), layout="file"))


@pytest.fixture(scope="module")
def analysis(view):
    return engine.analyze_image(view)


def _rows(analysis, va) -> list[tuple[int, str]]:
    return sorted((r["from"], r["kind"]) for r in analysis.xrefs_to.get(va, []))


def test_a_site_is_one_row_however_often_its_block_was_decoded(analysis):
    for target, rows in analysis.xrefs_to.items():
        keys = [(r["from"], r["kind"]) for r in rows]
        assert len(keys) == len(set(keys)), target
    assert _rows(analysis, C) == [(F + 9, "call"), (DEAD + 9, "call"),
                                  (TAIL + 9, "call")]
    for site, rows in analysis.xrefs_from.items():
        keys = [(r["to"], r["kind"]) for r in rows]
        assert len(keys) == len(set(keys)), site


def test_xrefs_in_is_the_sites_that_call_the_function(analysis):
    for va, fn in analysis.functions.items():
        assert fn.xrefs_in == {s for s, k in _rows(analysis, va)
                               if k == "call"}, fn.name
    assert analysis.functions[A].xrefs_in == {ENTRY, ENTRY + 5, A}
    assert analysis.functions[B].xrefs_in == {ENTRY + 10, A + 9}
    assert analysis.functions[C].xrefs_in == {F + 9, DEAD + 9, TAIL + 9}
    assert analysis.functions[P].xrefs_in == {ENTRY + 15}
    assert not analysis.functions[TAKEN].xrefs_in      # lea is not a call


def test_a_jump_inside_one_function_family_is_not_a_call(analysis, view):
    assert _rows(analysis, F) == [(P + 2, "jump")]
    assert _rows(analysis, G) == [(P + 4, "jump")]
    assert _rows(analysis, P) == [(ENTRY + 15, "call"), (G, "jump")]
    assert not analysis.functions[F].xrefs_in
    assert not analysis.functions[G].xrefs_in
    assert analysis.functions[P].calls == set()
    assert P not in analysis.functions[G].calls
    lines = pseudo.pseudo(view, analysis, analysis.functions[G])["lines"]
    assert f"goto sub_{P:X};  /* same function */" in "\n".join(lines)


def test_call_paths_still_run_through_the_parts_of_a_function(analysis):
    assert analysis.paths_to(F) == [[ENTRY, P, F]]
    assert F not in analysis.roots() and G not in analysis.roots()
    assert DEAD in analysis.roots()


def _by_site(out: dict) -> dict[int, str]:
    assert len(out["findings"]) == len({f["site_va"]
                                        for f in out["findings"]})
    return {f["site_va"]: f["reachability"] for f in out["findings"]}


def test_audit_confirms_only_what_direct_calls_reach(analysis, view):
    out = audit.audit(analysis, view)
    assert _by_site(out) == {
        F + 3: "confirmed_direct",          # entry -> P -> (its part) F
        TAIL + 3: "confirmed_direct",       # entry -> D
        DEAD + 3: "unresolved",             # only dead code calls it
        TAKEN + 3: "unresolved",            # address taken, never called
    }
    assert "left_out" not in out


def test_audit_reachable_only_filters_and_says_how_many(analysis, view):
    out = audit.audit(analysis, view, reachable_only=True)
    assert set(_by_site(out)) == {F + 3, TAIL + 3}
    assert out["count"] == 2 and out["left_out"] == 2
    assert "2" in out["note"]


def _dispatch(action: str, **kw) -> dict:
    class _Cfg:
        def mcp_max_items(self):
            return 0

    class _Ctx:
        cfg = _Cfg()

    data = _image()
    args = {"target": "", "func": "", "compare_path": "", "reachability": "",
            "max_functions": 0, "max_instructions": 0, "limit": 0,
            "offset": 0, "fields": None, "filter": "", "summary": False,
            "verbosity": "full", **kw}
    out = bin_engine.dispatch(_Ctx(), _an, action, data,
                              pe.parse(data, layout="file"), 0, **args)
    body = getattr(out, "structured_content", None) or out
    return json.loads(body) if isinstance(body, str) else body


def _data(body: dict) -> dict:
    return body.get("data", body)


def test_funcs_and_xrefs_agree():
    rows = {int(r["va"], 16): r["xrefs_in"]
            for r in _data(_dispatch("funcs"))["items"]}
    for va in (A, B, C, P, F):
        shown = _data(_dispatch("xrefs", target=va))["items"]
        assert rows[va] == sum(r["kind"] == "call" for r in shown), hex(va)


@pytest.mark.parametrize("word", ["confirmed", "confirmed_direct"])
def test_reachability_filter_reaches_the_tool(word):
    out = _data(_dispatch("audit", reachability=word))
    assert out["count"] == 2 and out["left_out"] == 2


def test_an_unknown_reachability_value_is_refused():
    body = _dispatch("audit", reachability="direct")
    assert body["ok"] is False
    assert "confirmed" in json.dumps(body)
