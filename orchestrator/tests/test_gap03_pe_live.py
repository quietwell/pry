"""Item 3 — PE analysis on live modules without the driver.

Most of what was reported missing already existed:

* the section table on a live module works through ``bin_manage``'s
  ``_load_memory`` + image-layout parse — only the per-verb help failed
  to say so, which is why it got rewritten in PowerShell;
* ``.pdata`` has always been parsed (``analysis.pe._parse_pdata``), but
  only its COUNT was reachable, via ``info``'s ``pdata_functions``;
* per-section coherency data is already on the wire — the agent sends
  the section layout and labels every mismatch run — only the rollup was
  missing.

Genuinely new here: the padding-only code-cave scan with a purity
percentage. Its tests are the bulk of this file, because the easy way to
write a cave scanner is the dishonest one.
"""
from __future__ import annotations

import pytest

from pry.analysis.caves import DEFAULT_FILL_BYTES, SectionSpan, pdata_gaps, scan_caves
from pry.analysis.coherency import rollup

SEC_X = 0x20000000
SEC_R = 0x40000000


def _span(data: bytes, *, name: str = ".text", rva: int = 0x1000,
          slack: bool = False) -> SectionSpan:
    return SectionSpan(name=name, rva=rva, data=data,
                       characteristics=SEC_X | SEC_R, is_slack=slack)


def _caves(data: bytes, **kw):
    kw.setdefault("min_size", 8)
    return scan_caves([_span(data)], **kw)["caves"]


# ------------------------------------------------- cave detection ----

def test_pure_run_is_found():
    rows = _caves(b"\x90" * 4 + b"\xcc" * 64 + b"\x90" * 4, min_size=32)
    assert len(rows) == 1
    r = rows[0]
    assert r["size"] == 64
    assert r["fill"] == 0xCC
    assert r["purity"] == 100.0
    assert r["rva"] == 0x1000 + 4


def test_run_shorter_than_min_size_is_absent():
    assert _caves(b"\x00" * 16, min_size=32) == []


def test_default_purity_never_spans_a_stray_byte():
    """A stray byte splits the region: at min_purity=100 the scanner may
    report the pure sub-runs, but must never report one 64-byte cave
    across the impurity."""
    data = b"\xcc" * 30 + b"\x41" + b"\xcc" * 33
    rows = _caves(data, min_size=32)
    # Only the 33-byte pure tail clears min_size; the 30-byte head does
    # not, and nothing spans the 0x41.
    assert [r["size"] for r in rows] == [33]
    assert rows[0]["purity"] == 100.0
    assert rows[0]["rva"] == 0x1000 + 31
    assert all(r["size"] < 64 for r in rows)


def test_impure_region_is_excluded_at_default_purity():
    """Two sub-min_size runs either side of a stray byte: nothing
    qualifies as pure padding, so nothing is reported."""
    data = b"\xcc" * 20 + b"\x41" + b"\xcc" * 20
    assert _caves(data, min_size=32) == []


def test_impure_region_reports_its_purity_when_allowed():
    """The same region at min_purity=90 is one window, and its purity is
    in the row — so 97% can never read as clean padding."""
    data = b"\xcc" * 20 + b"\x41" + b"\xcc" * 20
    rows = _caves(data, min_size=32, min_purity=90.0)
    assert rows, "a ~98%-pure window should be reported at min_purity=90"
    r = rows[0]
    assert r["size"] >= 32
    assert 90.0 <= r["purity"] < 100.0
    assert r["purity"] == pytest.approx(100.0 * 40 / 41, abs=0.1)


def test_impure_window_respects_the_bar():
    """A region far below the bar stays excluded even when grown."""
    data = (b"\xcc" + b"\x41") * 40          # 50% pure
    assert _caves(data, min_size=32, min_purity=90.0) == []


def test_adjacent_different_fills_are_two_rows():
    """Merging an 0x00 run with an 0xCC run is how a mixed region
    acquires a purity score it does not deserve."""
    data = b"\x00" * 32 + b"\xcc" * 32
    rows = _caves(data, min_size=16)
    assert len(rows) == 2
    fills = sorted(r["fill"] for r in rows)
    assert fills == [0x00, 0xCC]
    assert all(r["purity"] == 100.0 for r in rows)
    assert all(r["size"] == 32 for r in rows)


def test_only_requested_fill_bytes_are_scanned():
    data = b"\x00" * 32 + b"\xcc" * 32
    rows = _caves(data, min_size=16, fill_bytes=[0xCC])
    assert len(rows) == 1
    assert rows[0]["fill"] == 0xCC


def test_default_fill_bytes():
    assert DEFAULT_FILL_BYTES == (0x00, 0xCC, 0x90)
    data = b"\x90" * 32
    assert len(_caves(data, min_size=16)) == 1


def test_non_executable_section_is_skipped_by_spans_not_scanner():
    """``scan_caves`` scans what it is given; the exec filter lives in
    ``spans_from_image``. Guard the contract both ways."""
    span = SectionSpan(name=".data", rva=0x2000, data=b"\xcc" * 64,
                       characteristics=SEC_R)   # no SEC_X
    assert scan_caves([span], min_size=16)["caves"], \
        "scan_caves must not second-guess its input"


def test_rows_are_sorted_biggest_first():
    data = b"\xcc" * 16 + b"\x41" + b"\xcc" * 64 + b"\x41" + b"\xcc" * 32
    rows = _caves(data, min_size=8)
    assert [r["size"] for r in rows] == [64, 32, 16]


def test_scanned_bytes_and_metadata_reported():
    res = scan_caves([_span(b"\xcc" * 100)], min_size=16, align=8)
    assert res["scanned_bytes"] == 100
    assert res["min_size"] == 16
    assert res["align"] == 8
    assert res["min_purity"] == 100.0
    assert res["truncated"] is False


def test_min_size_floor():
    """A 1-byte 'cave' is noise — the floor is enforced."""
    res = scan_caves([_span(b"\xcc\x41" * 50)], min_size=1)
    assert res["min_size"] >= 4
    assert res["caves"] == []


def test_max_caves_truncates_and_says_so():
    # Alternating 8-byte runs -> many rows.
    data = (b"\xcc" * 8 + b"\x41") * 50
    res = scan_caves([_span(data)], min_size=8, max_caves=10)
    assert res["truncated"] is True
    assert res["count"] == 10


# ------------------------------------------------------ alignment ----

def test_aligned_subrange_reported():
    # Run starts at rva 0x1001 (odd), so a 16-aligned window starts at
    # 0x1010 and is 16 bytes shorter.
    span = SectionSpan(name=".text", rva=0x1001, data=b"\xcc" * 64,
                       characteristics=SEC_X)
    r = scan_caves([span], min_size=16, align=16)["caves"][0]
    assert r["rva"] == 0x1001
    assert r["aligned_rva"] == 0x1010
    assert r["aligned_size"] == 64 - (0x1010 - 0x1001)


def test_alignment_eating_the_cave_reports_zero_usable():
    """Never advertise an aligned size the caller cannot use."""
    span = SectionSpan(name=".text", rva=0x1001, data=b"\xcc" * 20,
                       characteristics=SEC_X)
    r = scan_caves([span], min_size=16, align=64)["caves"][0]
    assert r["size"] == 20
    assert r["aligned_size"] == 0


# -------------------------------------------------- section slack ----

def test_slack_rows_are_labelled():
    res = scan_caves([_span(b"\xcc" * 64, slack=True)], min_size=16)
    r = res["caves"][0]
    assert r["section_slack"] is True
    assert "VirtualSize" in r["note"]


def test_non_slack_rows_carry_no_slack_flag():
    r = scan_caves([_span(b"\xcc" * 64)], min_size=16)["caves"][0]
    assert "section_slack" not in r


# ------------------------------------------------- pdata crossref ----

def test_pdata_gaps_between_functions():
    fns = [{"begin_rva": 0x1000, "end_rva": 0x1100},
           {"begin_rva": 0x1180, "end_rva": 0x1200}]
    assert pdata_gaps(fns) == [(0x1100, 0x1180)]


def test_pdata_gaps_with_section_bounds_include_head_and_tail():
    fns = [{"begin_rva": 0x1100, "end_rva": 0x1200}]
    got = pdata_gaps(fns, section_rva=0x1000, section_end=0x1300)
    assert got == [(0x1000, 0x1100), (0x1200, 0x1300)]


def test_pdata_gaps_coalesces_overlaps():
    """A gap must never be reported inside a function."""
    fns = [{"begin_rva": 0x1000, "end_rva": 0x1200},
           {"begin_rva": 0x1100, "end_rva": 0x1180}]   # nested
    assert pdata_gaps(fns) == []


def test_pdata_gaps_ignores_degenerate_entries():
    fns = [{"begin_rva": 0x1000, "end_rva": 0x1000},    # zero length
           {"begin_rva": 0x1200, "end_rva": 0x1100},    # inverted
           {"begin_rva": 0x1300, "end_rva": 0x1400}]
    assert pdata_gaps(fns) == []


def test_in_pdata_gap_flag():
    """A run inside a function's extent is almost certainly data the
    unwinder covers; one between functions is the interesting case."""
    # .text spans 0x1000..0x1200; one function covers 0x1000..0x1080.
    data = b"\x41" * 0x80 + b"\xcc" * 0x80
    span = SectionSpan(name=".text", rva=0x1000, data=data,
                       characteristics=SEC_X)
    gaps = pdata_gaps([{"begin_rva": 0x1000, "end_rva": 0x1080}],
                      section_rva=0x1000, section_end=0x1100)
    rows = scan_caves([span], min_size=32, gaps=gaps)["caves"]
    assert rows
    assert rows[0]["in_pdata_gap"] is True


def test_in_pdata_gap_false_inside_a_function():
    data = b"\xcc" * 0x80 + b"\x41" * 0x80
    span = SectionSpan(name=".text", rva=0x1000, data=data,
                       characteristics=SEC_X)
    # The function covers the whole padded region.
    gaps = pdata_gaps([{"begin_rva": 0x1000, "end_rva": 0x1100}],
                      section_rva=0x1000, section_end=0x1100)
    rows = scan_caves([span], min_size=32, gaps=gaps)["caves"]
    assert rows
    assert rows[0]["in_pdata_gap"] is False


def test_in_pdata_gap_absent_when_no_gaps_supplied():
    """Absent is honest; False would claim knowledge we do not have."""
    r = scan_caves([_span(b"\xcc" * 64)], min_size=16)["caves"][0]
    assert "in_pdata_gap" not in r


# -------------------------------------------- coherency rollup ----

_SECTIONS = [
    {"name": ".text", "va": 0x1000, "size": 0x1000,
     "characteristics": 0x60000020},
    {"name": ".rdata", "va": 0x2000, "size": 0x1000,
     "characteristics": 0x40000040},
    {"name": ".data", "va": 0x3000, "size": 0x1000,
     "characteristics": 0xC0000040},
]


def test_rollup_buckets_by_section():
    mm = [{"rva": 0x1010, "length": 16, "section": ".text"},
          {"rva": 0x1100, "length": 80, "section": ".text"},
          {"rva": 0x2000, "length": 8, "section": ".rdata"}]
    res = rollup(mm, _SECTIONS, mode="full")
    by = {r["name"]: r for r in res["per_section"]}
    assert by[".text"]["bytes_mismatched"] == 96
    assert by[".text"]["mismatch_ranges"] == 2
    assert by[".rdata"]["bytes_mismatched"] == 8
    assert by[".data"]["bytes_mismatched"] == 0


def test_rollup_orders_worst_section_first():
    mm = [{"rva": 0x2000, "length": 500, "section": ".rdata"},
          {"rva": 0x1000, "length": 10, "section": ".text"}]
    res = rollup(mm, _SECTIONS, mode="full")
    assert [r["name"] for r in res["per_section"]][0] == ".rdata"


def test_rollup_full_mode_gives_a_ratio():
    mm = [{"rva": 0x1000, "length": 0x100, "section": ".text"}]
    res = rollup(mm, _SECTIONS, mode="full")
    text = next(r for r in res["per_section"] if r["name"] == ".text")
    assert text["bytes_compared"] == 0x1000
    assert text["coherency"] == pytest.approx(1.0 - 0x100 / 0x1000)
    assert res["sampled"] is False
    assert "coverage_limits" not in res


@pytest.mark.parametrize("mode", ["quick", "normal"])
def test_rollup_sampled_mode_refuses_to_invent_a_ratio(mode):
    """A per-section denominator of SIZE would understate the mismatch
    rate on a sampled run, sometimes by orders of magnitude. A null is
    honest; a wrong ratio is a number someone acts on."""
    mm = [{"rva": 0x1000, "length": 0x100, "section": ".text"}]
    res = rollup(mm, _SECTIONS, mode=mode)
    text = next(r for r in res["per_section"] if r["name"] == ".text")
    assert text["coherency"] is None
    assert text["bytes_compared"] is None
    assert text["sampled"] is True
    # The mismatched byte count is still real and still reported.
    assert text["bytes_mismatched"] == 0x100
    assert res["coverage_limits"] == ["per_section_sampled"]


def test_rollup_resolves_unlabelled_mismatches_from_the_layout():
    mm = [{"rva": 0x1010, "length": 16}]          # no section label
    res = rollup(mm, _SECTIONS, mode="full")
    text = next(r for r in res["per_section"] if r["name"] == ".text")
    assert text["bytes_mismatched"] == 16


def test_rollup_keeps_mismatches_outside_every_section():
    """Header/inter-section runs are real and must not vanish into a
    section's tally."""
    mm = [{"rva": 0x200, "length": 32}]           # before .text
    res = rollup(mm, _SECTIONS, mode="full")
    assert all(r["bytes_mismatched"] == 0 for r in res["per_section"])
    assert res["outside_sections"]["bytes_mismatched"] == 32
    assert res["outside_sections"]["mismatch_ranges"] == 1


def test_rollup_flags_a_capped_range_list():
    """When max_mismatch_ranges clipped the list, per-section counts are
    lower bounds — say so rather than presenting them as totals."""
    mm = [{"rva": 0x1000, "length": 100, "section": ".text"}]
    res = rollup(mm, _SECTIONS, mode="full",
                 bytes_compared=0x3000, bytes_mismatched=5000)
    assert "mismatch_ranges_capped" in res["coverage_limits"]
    assert res["ranges_capped"]["bytes_in_ranges"] == 100
    assert res["ranges_capped"]["bytes_mismatched_total"] == 5000


def test_rollup_no_cap_flag_when_totals_agree():
    mm = [{"rva": 0x1000, "length": 100, "section": ".text"}]
    res = rollup(mm, _SECTIONS, mode="full",
                 bytes_compared=0x3000, bytes_mismatched=100)
    assert "ranges_capped" not in res


def test_rollup_empty_inputs():
    res = rollup([], [], mode="full")
    assert res["per_section"] == []
    assert "outside_sections" not in res


def test_rollup_tolerates_junk_rows():
    mm = [{"rva": "nope", "length": 16, "section": ".text"},
          {"rva": 0x1000, "length": 0, "section": ".text"},
          {"rva": 0x1000, "length": 16, "section": ".text"}]
    res = rollup(mm, _SECTIONS, mode="full")
    text = next(r for r in res["per_section"] if r["name"] == ".text")
    assert text["bytes_mismatched"] == 16


# ------------------------------------------- dispatch integration ----
# These drive the real `_dispatch_bin` body over a synthetic PE, so the
# verb wiring (args, envelope shape, pdata cross-reference) is covered,
# not just the pure helpers above.

def _img(**kw):
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).parent))
    from _pefixture import TEXT_RVA, build_pe

    from pry.analysis import pe as _pe
    blob = build_pe(**kw)
    return blob, _pe.parse(blob, layout="file"), TEXT_RVA


def _run(action, blob, img, **kw):
    import json

    from pry.config import PryConfig
    from pry.mcp.tools.bin import _dispatch_bin

    class _Ctx:
        cfg = PryConfig()

    base = dict(min_len=5, buckets=64, target="", func="", compare_path="",
                reachability="", max_functions=20000, max_instructions=0,
                limit=0, offset=0, fields=None, filter="", summary=False,
                verbosity="normal")
    base.update(kw)
    out = _dispatch_bin(_Ctx(), None, action, blob, img, img.image_base,
                        **base)
    return json.loads(out)


def _rows(res):
    """Rows out of a `_list_envelope` response (they live under data.items)."""
    d = res.get("data")
    if isinstance(d, dict) and "items" in d:
        return d["items"]
    return res.get("functions") or res.get("items") or []


def _num(v):
    """Addresses are hex-stamped by `_jh`; take either form."""
    if isinstance(v, str):
        return int(v, 16)
    return int(v)


def _by_rva(caves):
    return {_num(c["rva"]): c for c in caves}


def test_dispatch_functions_lists_pdata_extents():
    blob, img, text = _img(code=b"\xC3" * 0x80,
                           pdata=[(0x1000, 0x1040), (0x1080, 0x10C0)])
    res = _run("functions", blob, img)
    assert res["ok"] is True
    rows = _rows(res)
    assert len(rows) == 2
    assert _num(rows[0]["begin_rva"]) == 0x1000
    assert _num(rows[0]["size"]) == 0x40
    assert rows[0]["section"] == ".text"
    assert res["coverage"]["source"] == "exception_directory"
    assert res["coverage"]["status"] == "complete"


def test_dispatch_functions_gaps_mode():
    blob, img, text = _img(code=b"\xC3" * 0x80,
                           pdata=[(0x1000, 0x1040), (0x1080, 0x10C0)])
    res = _run("functions", blob, img, gaps=True)
    assert res["kind"] == "function_gaps"
    spans = {(_num(g["rva"]), _num(g["end_rva"])) for g in res["gaps"]}
    assert (0x1040, 0x1080) in spans
    assert _num(res["functions_total"]) == 2


def test_dispatch_functions_without_pdata_is_explicit():
    """An empty result must never read as 'no functions' — it says why."""
    blob, img, _ = _img(code=b"\xC3")
    res = _run("functions", blob, img)
    assert res["ok"] is True
    assert res["count"] == 0
    assert res["coverage"]["status"] == "complete"
    assert "analyze" in res["note"]


def test_dispatch_caves_finds_padding_and_crossrefs_pdata():
    blob, img, _ = _img(code=b"\x90" * 0x40 + b"\xcc" * 0x80 + b"\xC3",
                        pdata=[(0x1000, 0x1040)])
    res = _run("caves", blob, img, min_size=32)
    assert res["ok"] is True
    assert res["pdata_cross_referenced"] is True
    byrva = _by_rva(res["caves"])
    # The 0xCC run sits after the only function -> in a gap.
    cc = byrva[0x1040]
    assert cc["fill"] == "0xcc"
    assert _num(cc["size"]) == 0x80
    assert cc["purity"] == 100.0
    assert cc["in_pdata_gap"] is True
    # The 0x90 run is INSIDE the function extent -> not a gap.
    assert byrva[0x1000]["in_pdata_gap"] is False
    # VAs are stamped alongside RVAs.
    assert _num(cc["va"]) == img.image_base + 0x1040


def test_dispatch_caves_respects_fill_bytes_and_min_size():
    blob, img, _ = _img(code=b"\x90" * 0x40 + b"\xcc" * 0x80)
    res = _run("caves", blob, img, min_size=32, fill_bytes="cc")
    fills = {c["fill"] for c in res["caves"]}
    assert fills == {"0xcc"}


def test_dispatch_caves_bad_fill_bytes_is_bad_arg():
    blob, img, _ = _img(code=b"\xC3")
    res = _run("caves", blob, img, fill_bytes="zz")
    assert res["ok"] is False
    assert res["kind"] == "bad_arg"


def test_dispatch_caves_section_filter_miss_is_explicit():
    blob, img, _ = _img(code=b"\xcc" * 0x80)
    res = _run("caves", blob, img, sections=".nope")
    assert res["ok"] is True
    assert res["caves"] == []
    assert ".nope" in res["note"]


# ----------------------------------------- live-source inference ----

def test_load_source_infers_memory_from_module_and_pid():
    """bin_manage(module=, pid=) with no path/sha must route to the live
    memory loader — the item-3 friction fix. Without it the caller hit a
    'need source=memory' error despite the help promising module+pid."""
    import asyncio

    from pry.mcp.tools import bin as _bin

    captured = {}

    async def _fake_load_memory(ctx, *, module, pid, address, size, space,
                                name, kernel, action):
        captured["hit"] = {"module": module, "pid": pid}
        # (data, origin, base, size_img, salvage)
        return b"MZ", "memory", 0x140000000, 0x1000, None

    orig = _bin._load_memory
    _bin._load_memory = _fake_load_memory
    try:
        async def run():
            return await _bin._load_source(
                None, source="artifact", path="", sha256="",
                module="ntdll.dll", pid=4812, address=0, size=0,
                space="user", name="", kernel=False, layout="auto",
                action="sections")
        asyncio.run(run())
    except Exception:
        pass
    finally:
        _bin._load_memory = orig
    assert captured.get("hit") == {"module": "ntdll.dll", "pid": 4812}, \
        "module+pid did not route to the live memory loader"


def test_load_source_keeps_artifact_when_path_given():
    """The inference must not hijack an explicit artifact path."""
    import asyncio

    from pry.mcp.tools import bin as _bin

    called = {"memory": False}

    async def _fake_load_memory(ctx, **kw):
        called["memory"] = True
        return b"", "memory", 0, 0, None

    orig = _bin._load_memory
    _bin._load_memory = _fake_load_memory
    try:
        async def run():
            # path given + module given: must NOT infer memory
            return await _bin._load_source(
                None, source="artifact", path="dumps/x.sys", sha256="",
                module="x.sys", pid=0, address=0, size=0, space="user",
                name="", kernel=False, layout="auto", action="sections")
        asyncio.run(run())
    except Exception:
        pass
    finally:
        _bin._load_memory = orig
    assert called["memory"] is False, "explicit path was hijacked to memory"


def test_dispatch_caves_ignores_pages_it_could_not_read():
    """An unread page is zeros in the buffer, the very shape of a cave."""
    blob, img, _ = _img(code=b"\x90" * 0x20 + b"\x00" * 0x100 + b"\xcc" * 0x80)
    hole = {"holes": [{"offset": 0x1020, "size": 0x100}]}
    seen = _by_rva(_run("caves", blob, img, min_size=32)["caves"])
    assert 0x1020 in seen
    res = _run("caves", blob, img, min_size=32, salvage=hole)
    assert not [c for r, c in _by_rva(res["caves"]).items()
                if r < 0x1120 and r + _num(c["size"]) > 0x1020]
    assert 0x1120 in _by_rva(res["caves"])          # the 0xCC run is real
    assert res["coverage"]["status"] == "partial"
    assert res["coverage"]["limits"] == ["memory_read_holes"]


def test_dispatch_caves_with_nothing_read_is_unknown():
    blob, img, _ = _img(code=b"\xcc" * 0x80)
    res = _run("caves", blob, img, salvage={
        "holes": [{"offset": 0, "size": 0x100000}]})
    assert res["caves"] == [] and res["coverage"]["status"] == "unknown"
