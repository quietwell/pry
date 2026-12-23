"""Item 11 — byte-pattern scan on an artifact, and the analyze re-queue.

**11a.** There was no way to run a wildcard signature against a binary
already on disk: ``bin_manage(action='scan')`` is built-in signatures
only and its hint pointed at ``memory_manage scan_start``, which scans
LIVE memory. The session had to drop out to a hand-written local Python
script. ``bin_manage(action='pattern_scan')`` closes it, locating every
hit in the PE (file offset, RVA, VA, section, exec).

**11b.** ``disasm_func`` on a 2.74 MB pe32/x86 ``.text`` returned
``analysis_running`` + job ``a0001``; ``analyze_status`` said ``ready``;
re-issuing spawned ``a0002`` with the same result instead of hitting the
warm cache its own hint promised. Two defects:

* the finished inventory lived ONLY in ``_ANALYSIS_CACHE`` (an LRU
  capped at 4 images) while the job registry kept counters and matched
  jobs only while ``status == 'running'`` — so once the entry aged out,
  every re-issue started a fresh build and answered with the same
  "re-issue, it will be warm" hint, unboundedly;
* ``progress.budget`` read the budget off a live engine handle that is
  ``None`` both before the task starts and after it ends, so it reported
  ``0`` — which reads exactly like "no budget" when the real figure is
  ``ANALYSIS_BUDGET`` (2,000,000).

Recovery coverage itself is the honest finding underneath: it is SEEDED
(``.pdata`` + exports + entry), and a pe32/x86 image has no exception
directory at all, so most of ``.text`` is never visited. The refusal now
says that instead of a bare "not found".
"""
from __future__ import annotations

import asyncio
import json as _json
import struct
from pathlib import Path

import _pefixture as fx
import pytest

from pry.analysis import patterns as _pat
from pry.analysis import pe as _pe
from pry.analysis.engine import ImageView, wrap_blob
from pry.caller import CLIENT_ID
from pry.clients import ClientRegistry
from pry.config import PryConfig, TargetConfig
from pry.findings import FindingsLedger
from pry.ida_bridge import IdaBridge, IdaConfigLite
from pry.leases import LeaseManager
from pry.mcp._error_class import classify
from pry.mcp.error_maps import KNOWN_KINDS
from pry.mcp.tools import Context, build_server
from pry.mcp.tools import bin_engine as _be
from pry.ownership import OwnershipRegistry
from pry.session import Session

# The signature the session was hunting, with its ground truth from
# artifacts/SteamService.dll (pe32/x86, imagebase 0x10000000).
GROUND_PATTERN = ("55 8B EC 83 EC ?? 53 56 8B 75 08 8B D9 83 7E 0C 00 "
                  "0F 85 ? ? ? ?")
GROUND_FILE_OFF = 0x5BF50
GROUND_RVA = 0x5CB50
GROUND_VA = 0x1005CB50

_REPO_ARTIFACT = (Path(__file__).resolve().parents[2]
                  / "artifacts" / "SteamService.dll")


# --------------------------------------------------- 11a: the matcher ----


def _fixture_pe(code: bytes, **kw) -> bytes:
    return fx.build_pe(code=code, **kw)


def test_parses_both_wildcard_spellings():
    """'?' and '??' are one wildcard byte each, case-insensitively."""
    a = _pat.parse_pattern("55 8b EC ?? 53")
    b = _pat.parse_pattern("55 8B ec ? 53")
    assert a == b
    pat, mask = a
    assert pat == b"\x55\x8b\xec\x00\x53"
    assert mask == "xxx?x"


@pytest.mark.parametrize("bad, needle", [
    ("", "required"),
    ("55 ZZ EC", "bad pattern token"),
    ("55 8B 1234", "over a byte"),
    ("?? ??", "no fixed byte"),
    ("?", "no fixed byte"),
])
def test_malformed_patterns_name_the_problem(bad, needle):
    with pytest.raises(_pat.PatternError) as exc:
        _pat.parse_pattern(bad)
    assert exc.value.kind == "bad_pattern"
    assert needle in str(exc.value)
    # bad_pattern must classify as bad_arg, per the taxonomy.
    assert classify("bad_pattern")[0] == "bad_arg"
    assert "bad_pattern" in KNOWN_KINDS


def test_hit_is_located_in_the_pe():
    code = b"\x90\x90" + b"\x55\x8b\xec\x83\xec\x28\x53\x56" + b"\xc3"
    data = _fixture_pe(code)
    img = _pe.parse(data, layout="file")
    out = _pat.scan(data, img, pattern="55 8B EC 83 EC ?? 53 56")
    assert out["hits_total"] == 1
    hit = out["hits"][0]
    text = next(s for s in img.sections if s.name.startswith(".text"))
    assert hit["file_offset"] == text.raw_off + 2
    assert hit["rva"] == fx.TEXT_RVA + 2
    assert hit["va"] == fx.IMAGE_BASE + fx.TEXT_RVA + 2
    assert hit["section"] == ".text"
    assert hit["section_exec"] is True
    assert hit["in_section"] is True


def test_hit_outside_a_raw_backed_section_is_reported_as_such():
    """A hit in the headers is a hit, flagged — not dropped."""
    data = _fixture_pe(b"\xc3")
    img = _pe.parse(data, layout="file")
    out = _pat.scan(data, img, pattern="4D 5A")   # the MZ magic
    assert out["hits_total"] >= 1
    hit = out["hits"][0]
    assert hit["file_offset"] == 0
    assert hit["in_section"] is False
    assert hit["section"] == ""
    assert hit["section_exec"] is False
    assert "outside every raw-backed section" in hit["note"]


def test_non_exec_section_hit_says_so():
    data = _fixture_pe(b"\xc3", strings=[(0x10, b"\xde\xad\xbe\xef")])
    img = _pe.parse(data, layout="file")
    out = _pat.scan(data, img, pattern="DE AD BE EF")
    assert out["hits_total"] == 1
    hit = out["hits"][0]
    assert hit["in_section"] is True
    assert hit["section"] == ".rdata"
    assert hit["section_exec"] is False


def test_zero_hits_report_the_longest_matching_prefix():
    code = b"\x55\x8b\xec\x83\xec\x28\x53\x56\xc3"
    data = _fixture_pe(code)
    img = _pe.parse(data, layout="file")
    # Pin the wrong frame size: everything up to it still matches.
    out = _pat.scan(data, img, pattern="55 8B EC 83 EC 30 53 56")
    assert out["hits_total"] == 0
    assert out["hits"] == []
    probe = out["prefix_probe"]
    assert probe["matched_bytes"] == 5
    assert probe["matches"] == 1
    assert probe["expected_byte"] == 0x30
    assert probe["diverges_at_byte"] == 5
    assert probe["pattern_prefix"] == "55 8B EC 83 EC"


def test_prefix_probe_when_not_even_the_first_byte_occurs():
    data = _fixture_pe(b"\xc3")
    out = _pat.scan(data, _pe.parse(data, layout="file"),
                    pattern="FB FC FD FE")
    assert out["hits_total"] == 0
    assert out["prefix_probe"]["matched_bytes"] == 0
    assert "not even the first byte" in out["prefix_probe"]["note"]


def test_hits_are_capped_and_the_total_is_honest():
    data = b"\x90" * (_pat.MAX_HITS * 4)
    out = _pat.scan(data, None, pattern="90 90", max_hits=16)
    assert out["capped"] is True
    assert len(out["hits"]) == 16
    assert out["hits_total"] > _pat.MAX_HITS
    assert out["layout"] == "blob"
    assert out["hits"][0]["in_section"] is False
    assert "hits_total_is_a_floor" not in out


def test_the_counted_total_says_when_it_is_only_a_floor(monkeypatch):
    """Counting is bounded too — and when the bound bites, the figure is
    labelled a floor instead of passing for the real count."""
    monkeypatch.setattr(_pat, "MAX_COUNTED", 50)
    out = _pat.scan(b"\x90" * 500, None, pattern="90 90", max_hits=8)
    assert out["hits_total"] == 50
    assert out["hits_total_is_a_floor"] is True
    assert len(out["hits"]) == 8


def test_raw_blob_without_a_pe_still_scans():
    out = _pat.scan(b"junk\x55\x8b\xecjunk", None, pattern="55 8B EC")
    assert out["hits_total"] == 1
    assert out["hits"][0]["file_offset"] == 4
    assert out["hits"][0]["rva"] == -1
    assert out["hits"][0]["va"] == -1


def test_nibble_wildcards_carry_over_from_the_live_scan_grammar():
    out = _pat.scan(b"\x00\x6a\x01", None, pattern="6? 01")
    assert out["hits_total"] == 1
    assert _pat.scan(b"\x00\x7a\x01", None,
                     pattern="6? 01")["hits_total"] == 0


# ------------------------------------------- 11a: through the MCP tool ----


async def _ctx_server(tmp_path):
    cfg = PryConfig()
    cfg.security.authorized_targets = ["127.0.0.0/8"]
    cfg.target = TargetConfig(host="127.0.0.1", port=1)
    art = tmp_path / "artifacts"
    (art / "spill").mkdir(parents=True, exist_ok=True)
    cfg.artifacts.dir = str(art)
    session = Session(cfg)
    ledger = FindingsLedger(art / "findings.db")
    bridge = IdaBridge(IdaConfigLite.from_config(cfg.ida), art)
    clients_reg = ClientRegistry()
    leases_mgr = LeaseManager(
        publish_event=lambda ev: asyncio.create_task(clients_reg.publish(ev)))
    ctx = Context(cfg=cfg, session=session, ledger=ledger, bridge=bridge,
                  clients=clients_reg, leases=leases_mgr,
                  ownership=OwnershipRegistry())
    return ctx, build_server(ctx), art


async def _call(server, tool: str, args: dict) -> dict:
    token = CLIENT_ID.set("peer-pat")
    try:
        result = await server.call_tool(tool, args)
    finally:
        CLIENT_ID.reset(token)
    body = getattr(result, "structured_content", None)
    if body is None:
        text = result.content[0].text if result.content else ""
        body = _json.loads(text) if text else {}
    merged: dict = {}
    if isinstance(body.get("data"), dict):
        merged.update(body["data"])
    if isinstance(body.get("error"), dict):
        merged.update(body["error"])
    if isinstance(body.get("summary"), dict):
        merged["summary"] = body["summary"]
    merged.setdefault("ok", body.get("ok"))
    return merged


async def test_tool_pattern_scan_hexifies_the_hit(tmp_path):
    _ctx, server, art = await _ctx_server(tmp_path)
    code = b"\x90\x55\x8b\xec\x83\xec\x28\x53\x56\xc3"
    (art / "fix.sys").write_bytes(_fixture_pe(code))
    body = await _call(server, "bin_manage", {
        "action": "pattern_scan", "path": "fix.sys",
        "pattern": "55 8B EC 83 EC ?? 53 56"})
    assert body["ok"] is True, body
    assert body["hits_total"] == 1
    row = body["items"][0]
    # Offsets/addresses go out as '0x…' strings, like every other
    # address-bearing bin_manage row.
    assert row["va"] == hex(fx.IMAGE_BASE + fx.TEXT_RVA + 1)
    assert row["rva"] == hex(fx.TEXT_RVA + 1)
    assert row["section"] == ".text"
    assert row["section_exec"] is True
    # The `_int` mirrors are there for arithmetic at verbosity='full'
    # (stripped at the default, as everywhere else).
    full = await _call(server, "bin_manage", {
        "action": "pattern_scan", "path": "fix.sys",
        "pattern": "55 8B EC 83 EC ?? 53 56", "verbosity": "full"})
    assert full["items"][0]["rva_int"] == fx.TEXT_RVA + 1
    assert full["items"][0]["file_offset_int"] == int(row["file_offset"], 0)


async def test_tool_pattern_scan_bad_arg(tmp_path):
    _ctx, server, art = await _ctx_server(tmp_path)
    (art / "fix.sys").write_bytes(_fixture_pe(b"\xc3"))
    for bad in ("", "55 ZZ"):
        body = await _call(server, "bin_manage", {
            "action": "pattern_scan", "path": "fix.sys", "pattern": bad})
        assert body["ok"] is False, bad
        assert body["kind"] == "bad_pattern"
        assert body["class"] == "bad_arg"
        assert body["retryable"] is False


async def test_tool_pattern_scan_zero_hits(tmp_path):
    _ctx, server, art = await _ctx_server(tmp_path)
    (art / "fix.sys").write_bytes(_fixture_pe(b"\x55\x8b\xec\xc3"))
    body = await _call(server, "bin_manage", {
        "action": "pattern_scan", "path": "fix.sys",
        "pattern": "55 8B EC 90 90 90"})
    assert body["ok"] is True, body
    assert body["hits_total"] == 0
    assert body["items"] == []
    assert body["prefix_probe"]["matched_bytes"] == 3
    assert "prefix_probe" in body["hint"]


async def test_tool_pattern_scan_paging_controls(tmp_path):
    _ctx, server, art = await _ctx_server(tmp_path)
    (art / "fix.sys").write_bytes(_fixture_pe(b"\x90" * 64 + b"\xc3"))
    full = await _call(server, "bin_manage", {
        "action": "pattern_scan", "path": "fix.sys", "pattern": "90 90"})
    assert full["hits_total"] > 4
    paged = await _call(server, "bin_manage", {
        "action": "pattern_scan", "path": "fix.sys", "pattern": "90 90",
        "limit": 2, "offset": 1, "fields": ["file_offset"]})
    assert len(paged["items"]) == 2
    assert set(paged["items"][0]) == {"file_offset"}
    assert paged["items"][0]["file_offset"] == \
        full["items"][1]["file_offset"]
    summ = await _call(server, "bin_manage", {
        "action": "pattern_scan", "path": "fix.sys", "pattern": "90 90",
        "summary": True})
    assert summ["items"] == []
    assert summ["summary"]["item_total"] == full["summary"]["item_total"]


async def test_scan_hint_points_at_the_new_verb(tmp_path):
    """The misleading hint sent people to a live-memory-only verb for a
    byte pattern over a file."""
    from pry.mcp.tools.bin import _BIN_ACTION_HELP
    scan_help = _BIN_ACTION_HELP["scan"]["one_liner"]
    assert "use memory_manage scan_start for byte patterns" not in scan_help
    assert "pattern_scan" in scan_help
    assert "LIVE" in scan_help, "it must say what scan_start IS for"
    # and the new verb is discoverable through the tool itself.
    _ctx, server, _art = await _ctx_server(tmp_path)
    body = await _call(server, "bin_manage", {"action": "actions"})
    assert "pattern_scan" in _json.dumps(body)


@pytest.mark.skipif(not _REPO_ARTIFACT.exists(),
                    reason="artifacts/SteamService.dll not on this host")
async def test_ground_truth_on_the_real_artifact(tmp_path):
    """The operator's own acceptance check: exactly one hit, at
    0x5BF50 / RVA 0x5CB50 / VA 0x1005CB50 in an executable .text — and
    zero hits once the wildcarded frame size is pinned wrong."""
    _ctx, server, art = await _ctx_server(tmp_path)
    (art / "SteamService.dll").write_bytes(_REPO_ARTIFACT.read_bytes())
    body = await _call(server, "bin_manage", {
        "action": "pattern_scan", "path": "SteamService.dll",
        "pattern": GROUND_PATTERN, "verbosity": "full"})
    assert body["ok"] is True, body
    assert body["hits_total"] == 1
    hit = body["items"][0]
    assert hit["file_offset_int"] == GROUND_FILE_OFF
    assert hit["rva_int"] == GROUND_RVA
    assert hit["va_int"] == GROUND_VA
    assert hit["section"] == ".text"
    assert hit["section_exec"] is True
    assert body["image_base_int"] == 0x10000000

    pinned = await _call(server, "bin_manage", {
        "action": "pattern_scan", "path": "SteamService.dll",
        "pattern": GROUND_PATTERN.replace("83 EC ??", "83 EC 28")})
    assert pinned["ok"] is True, pinned
    assert pinned["hits_total"] == 0
    assert pinned["prefix_probe"]["matched_bytes"] == 11


# ------------------------------------------- 11b: the analyze re-queue ----


@pytest.fixture
def clean_jobs(monkeypatch):
    """Job registry + analysis cache are module globals. The inline limit is
    lowered so BIG takes the job path."""
    monkeypatch.setattr(_be, "_ENGINE_SYNC_MAX", 512 * 1024)
    _be._AJOBS.clear()
    _be._ANALYSIS_CACHE.clear()
    _be._AJOB_SEQ[0] = 0
    yield
    _be._AJOBS.clear()
    _be._ANALYSIS_CACHE.clear()
    _be._AJOB_SEQ[0] = 0


BIG = b"\x90" * (600 * 1024)   # over the limit clean_jobs sets


async def _kick(action: str = "funcs", budget: int = 2_000_000):
    out = _be.maybe_start_job(action, BIG, None, 0, budget,
                              "artifact:big.bin", "owner-a")
    if out is not None and out.get("analyze_id"):
        job = _be._AJOBS.get(out["analyze_id"])
        if job is not None and job.get("task") is not None:
            await job["task"]
    return out


async def test_up_to_4_mb_of_code_is_analyzed_inline():
    """ntdll (1.4 MB of code) answers in one call; only code past the limit
    goes through the job surface."""
    def kick(size: int):
        return _be.maybe_start_job("funcs", b"\x90" * size, None, 0, 1000,
                                   "artifact:size.bin", "owner-a")
    assert kick(4 * 1024 * 1024) is None
    out = kick(4 * 1024 * 1024 + 1)
    assert out["kind"] == "analysis_running"
    await _be._AJOBS.pop(out["analyze_id"])["task"]
    _be._ANALYSIS_CACHE.clear()


async def test_new_kinds_are_registered():
    for kind in ("analysis_incomplete", "analysis_failed"):
        assert kind in KNOWN_KINDS, kind
    assert classify("analysis_incomplete") == ("unavailable", False)
    assert classify("analysis_failed")[0] == "failed"


async def test_progress_reports_the_real_budget(clean_jobs):
    """`budget: 0` read exactly like "no budget" — it was the engine
    handle being None outside the task's lifetime."""
    out = await _kick(budget=1234)
    assert out["kind"] == "analysis_running"
    assert out["progress"]["budget"] == 1234
    status = _be.ajob_status(out["analyze_id"], "owner-a")
    assert status["progress"]["budget"] == 1234


async def test_retry_hits_the_warm_cache(clean_jobs):
    first = await _kick()
    assert first["kind"] == "analysis_running"
    assert first["analyze_id"] == "a0001"
    assert _be.maybe_start_job("funcs", BIG, None, 0, 2_000_000,
                               "artifact:big.bin", "owner-a") is None
    assert list(_be._AJOBS) == ["a0001"], "a second job was queued"


async def test_retry_after_cache_eviction_serves_from_the_job(clean_jobs):
    """The re-queue loop: the cache is an LRU capped at a few images, so
    a finished job must still be able to answer."""
    first = await _kick()
    _be._ANALYSIS_CACHE.clear()          # what the LRU cap does
    assert _be._AJOBS[first["analyze_id"]]["analysis"] is not None
    assert _be.maybe_start_job("funcs", BIG, None, 0, 2_000_000,
                               "artifact:big.bin", "owner-a") is None
    assert list(_be._AJOBS) == ["a0001"], "a second job was queued"
    assert _be._ANALYSIS_CACHE, "the cache was not re-primed"


async def test_lost_result_reports_incomplete_instead_of_requeueing(
        clean_jobs):
    """With the result genuinely gone the call must say so — the old
    code queued a new job and repeated the same warm-cache promise."""
    first = await _kick()
    job = _be._AJOBS[first["analyze_id"]]
    _be._ANALYSIS_CACHE.clear()
    job["analysis"] = None               # retention released
    out = _be.maybe_start_job("disasm_func", BIG, None, 0, 2_000_000,
                              "artifact:big.bin", "owner-a")
    assert out is not None
    assert out["ok"] is False
    assert out["kind"] == "analysis_incomplete"
    assert out["analyze_id"] == "a0001"
    assert out["previous_run"]["functions"] == job["functions"]
    assert "refresh=true" in out["hint"]
    assert list(_be._AJOBS) == ["a0001"], "a second job was queued anyway"
    # ...and the rebuild is still available, explicitly.
    again = _be.maybe_start_job("disasm_func", BIG, None, 0, 2_000_000,
                                "artifact:big.bin", "owner-a", refresh=True)
    assert again["kind"] == "analysis_running"
    assert again["analyze_id"] == "a0002"
    await _be._AJOBS["a0002"]["task"]


async def test_failed_job_reports_the_failure(clean_jobs):
    first = await _kick()
    job = _be._AJOBS[first["analyze_id"]]
    _be._ANALYSIS_CACHE.clear()
    job["analysis"] = None
    job["status"] = "error"
    job["error"] = "AnalysisError: capstone missing"
    out = _be.maybe_start_job("funcs", BIG, None, 0, 2_000_000,
                              "artifact:big.bin", "owner-a")
    assert out["ok"] is False
    assert out["kind"] == "analysis_failed"
    assert "capstone missing" in out["error"]
    assert list(_be._AJOBS) == ["a0001"]


async def test_status_says_whether_the_result_is_still_held(clean_jobs):
    first = await _kick()
    st = _be.ajob_status(first["analyze_id"], "owner-a")
    assert st["status"] == "ready"
    assert st["result_held"] is True
    _be._AJOBS[first["analyze_id"]]["analysis"] = None
    st = _be.ajob_status(first["analyze_id"], "owner-a")
    assert st["result_held"] is False
    assert "refresh=true" in st["hint"]


async def test_retention_never_outgrows_the_cache(clean_jobs):
    """Finished jobs hold the SAME Analysis objects the cache holds, so
    retention must be bounded by the same number."""
    for i in range(_be._AJOB_RETAIN + 2):
        blob = BIG + bytes([i])
        out = _be.maybe_start_job("funcs", blob, None, 0, 2_000_000,
                                  f"artifact:b{i}", "owner-a")
        await _be._AJOBS[out["analyze_id"]]["task"]
    held = [j for j in _be._AJOBS.values() if j.get("analysis") is not None]
    assert len(held) <= _be._AJOB_RETAIN
    assert len(_be._AJOBS) == _be._AJOB_RETAIN + 2


async def test_job_envelope_carries_the_poll_step(clean_jobs):
    out = await _kick()
    assert out["next"]["poll"] == {"tool": "bin_manage",
                                   "action": "analyze_status",
                                   "args": {"job_id": "a0001"}}


async def test_requeue_refusal_reaches_the_wire(tmp_path, monkeypatch,
                                                clean_jobs):
    """The same thing end to end through the tool: the operator's second
    identical call must come back as a classified refusal, not a new
    analysis_running envelope. (The exec-byte threshold is dropped so a
    fixture PE takes the background path a 2.74 MB .text took.)"""
    monkeypatch.setattr(_be, "_ENGINE_SYNC_MAX", 0)
    _ctx, server, art = await _ctx_server(tmp_path)
    (art / "fix.sys").write_bytes(_fixture_pe(b"\x48\x31\xc0\xc3"))
    call = {"action": "funcs", "path": "fix.sys"}

    first = await _call(server, "bin_manage", call)
    assert first["kind"] == "analysis_running", first
    jid = first["analyze_id"]
    await _be._AJOBS[jid]["task"]

    # Warm: the retry its hint promises actually serves.
    warm = await _call(server, "bin_manage", call)
    assert warm["ok"] is True
    assert list(_be._AJOBS) == [jid]

    # Result genuinely gone: an honest refusal, still only one job.
    _be._ANALYSIS_CACHE.clear()
    _be._AJOBS[jid]["analysis"] = None
    lost = await _call(server, "bin_manage", call)
    assert lost["ok"] is False, lost
    assert lost["kind"] == "analysis_incomplete"
    assert lost["class"] == "unavailable"
    assert lost["retryable"] is False
    assert lost["analyze_id"] == jid
    assert list(_be._AJOBS) == [jid], "a second job was queued"


# ----------------------------- 11b: why the inventory was near-empty ----


def test_decoder_width_comes_from_the_image():
    """A pe32/x86 image was being decoded as x86-64."""
    x64 = _pe.parse(_fixture_pe(b"\xc3"), layout="file")
    assert ImageView(x64).bits == 64
    assert wrap_blob(b"\x90" * 16).bits == 64, "a blob has no header to ask"

    x86 = _pe.parse(_x86_pe(), layout="file")
    assert x86.pe32_plus is False
    assert x86.machine == 0x014C
    assert ImageView(x86).bits == 32

    from pry.analysis.engine import Engine
    assert Engine(ImageView(x86)).bits == 32
    assert Engine(ImageView(x86), bits=64).bits == 64, "explicit bits win"


def _x86_pe() -> bytes:
    """The x64 fixture, rewritten to a PE32 i386 header: enough for the
    machine/pe32_plus fields the width decision reads."""
    data = bytearray(_fixture_pe(b"\x55\x8b\xec\xc3"))
    nt = struct.unpack_from("<I", data, 0x3C)[0]
    struct.pack_into("<H", data, nt + 4, 0x014C)     # Machine = i386
    struct.pack_into("<H", data, nt + 24, 0x10B)     # PE32 magic
    return bytes(data)


async def test_a_missing_function_says_what_the_inventory_cannot_know(tmp_path):
    """Without .pdata a function nothing refers to is not in the inventory —
    "no function for X" alone would be a lie."""
    _ctx, server, art = await _ctx_server(tmp_path)
    (art / "fix.sys").write_bytes(_fixture_pe(b"\x48\x31\xc0\xc3"))
    body = await _call(server, "bin_manage", {
        "action": "disasm_func", "path": "fix.sys",
        "func": hex(fx.IMAGE_BASE + fx.TEXT_RVA + 0x40)})
    assert body["ok"] is False
    assert body["kind"] == "func_not_found"
    assert body["code_reached"].endswith(" KB")
    assert "nothing refers to" in body["coverage_note"]
    assert "pattern_scan" in body["coverage_note"]


async def test_missing_function_on_a_truncated_inventory_is_not_not_found(
        tmp_path):
    """Absence inside a budget-truncated inventory is not evidence, so it
    gets its own kind rather than ``func_not_found``."""
    _ctx, server, art = await _ctx_server(tmp_path)
    (art / "fix.sys").write_bytes(
        _fixture_pe(b"\x48\x31\xc0" * 20 + b"\xc3",
                    exports={"Go": fx.TEXT_RVA}))
    body = await _call(server, "bin_manage", {
        "action": "disasm_func", "path": "fix.sys",
        "func": hex(fx.IMAGE_BASE + fx.TEXT_RVA + 0x40),
        "max_instructions": 1})
    assert body["ok"] is False, body
    assert body["kind"] == "analysis_incomplete"
    assert body["class"] == "unavailable"
    assert body["truncated"] is True
    assert "max_instructions" in body["hint"]
