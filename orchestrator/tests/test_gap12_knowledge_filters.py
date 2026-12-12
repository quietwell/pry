"""Item 12 — ``knowledge_manage`` list verbs ignored their row filters.

Observed live: ``list(module='SteamService.dll', fields=[...])`` returned
64 rows out of an ``item_total`` of 1480, every one an unrelated
``driver_candidates`` finding from an older sweep. ``module=`` had no
effect and nothing warned — while ``about(module=…)`` filtered the same
data correctly. ``list_findings``' SQL only ever knew ``session_id`` and
``status``; every other scoping key the tool accepts was dropped on the
floor.

A silently unfiltered result set is the bug: the caller cannot tell it
from a genuine "no matches". So two rules are under test here:

* every documented row selector either **filters** or comes back in
  ``warnings`` naming where it IS honoured — never silence;
* the same applies to the shaping kwargs (``fields``/``filter``/
  ``offset``/``summary``), which ``search`` / ``artifacts`` / ``sessions``
  accepted and ignored because they bypassed the shared list envelope.

Also pinned here: ``supersedes=`` is provenance, not a staling verb (see
``test_supersedes_*``).
"""
from __future__ import annotations

import asyncio
import json as _json
from typing import Any

import pytest

from pry.caller import CLIENT_ID
from pry.clients import ClientRegistry
from pry.config import PryConfig, TargetConfig
from pry.findings import FindingsLedger
from pry.ida_bridge import IdaBridge, IdaConfigLite
from pry.leases import LeaseManager
from pry.mcp.tools import Context, build_server
from pry.ownership import OwnershipRegistry
from pry.session import Session

SHA_A = "ab" * 32
SHA_B = "cd" * 32


async def _server(tmp_path):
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
    return ctx, build_server(ctx)


async def _call(server, args: dict) -> dict:
    token = CLIENT_ID.set("peer-kb")
    try:
        result = await server.call_tool("knowledge_manage", args)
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
    merged["warnings"] = list(body.get("warnings") or [])
    merged["summary"] = body.get("summary") or {}
    merged.setdefault("ok", body.get("ok"))
    return merged


def _seed(led) -> dict[str, str]:
    """The observed shape: a pile of unrelated older findings, plus the
    two that were actually being looked for."""
    sid_old = led.start_session("older-sweep")
    sid_new = led.start_session("fresh-run")
    led.upsert_artifact(SHA_A, name="SteamService.dll", kind="dll", size=9,
                        origin="download", alias="SteamService.dll")
    led.upsert_artifact(SHA_B, name="other.sys", kind="sys", size=9,
                        origin="download", alias="other.sys")
    for i in range(8):
        led.record(sid_old, "info",
                   f"driver_candidates: c:\\windows\\system32\\drivers\\d{i}.sys",
                   "older sweep", module=f"d{i}.sys", agent_id="peer-old")
    one = led.record(sid_new, "high", "SteamService.dll: unsigned loader",
                     "fresh", module="SteamService.dll", artifact_sha=SHA_A,
                     address="0x1005cb50", function="LoaderCheck",
                     agent_id="peer-kb")
    two = led.record(sid_new, "medium", "SteamService.dll: weak ACL", "fresh",
                     module="SteamService.dll", artifact_sha=SHA_A,
                     agent_id="peer-new")
    return {"one": one, "two": two, "sid_old": sid_old, "sid_new": sid_new}


def _ids(body: dict) -> set[str]:
    """Ids out of a list envelope, whichever row rendering came back."""
    out: set[str] = set()
    for row in body.get("items") or []:
        if isinstance(row, dict):
            if row.get("id"):
                out.add(row["id"])
        elif isinstance(row, str):
            for tok in row.split():
                if tok.startswith("id="):
                    out.add(tok[3:])
    return out


# ------------------------------------------------------- the regression ----


async def test_module_actually_filters(tmp_path):
    """The reported defect: module= returned the whole table."""
    ctx, server = await _server(tmp_path)
    seeded = _seed(ctx.ledger)
    body = await _call(server, {
        "action": "list", "module": "SteamService.dll",
        "fields": ["id", "title", "status", "stale", "supersedes"]})
    assert body["ok"] is True, body
    assert body["summary"]["item_total"] == 2
    assert _ids(body) == {seeded["one"], seeded["two"]}


async def test_list_now_agrees_with_about(tmp_path):
    """about(module=) always filtered correctly — the two must agree."""
    ctx, server = await _server(tmp_path)
    _seed(ctx.ledger)
    listed = await _call(server, {"action": "list",
                                  "module": "SteamService.dll"})
    about = await _call(server, {"action": "about",
                                 "module": "SteamService.dll"})
    assert listed["summary"]["item_total"] == len(about["findings"]) == 2


async def test_bare_list_is_still_global(tmp_path):
    """No selector means every session, as before — the fix must not
    quietly start scoping."""
    ctx, server = await _server(tmp_path)
    _seed(ctx.ledger)
    body = await _call(server, {"action": "list", "limit": 100})
    assert body["summary"]["item_total"] == 10
    assert body["warnings"] == []


# ------------------------------------------------------ every selector ----


@pytest.mark.parametrize("sel", [
    {"module": "SteamService.dll"},
    {"artifact_sha": SHA_A},
    {"alias": "SteamService.dll"},
    {"agent": "peer-kb"},
    {"severity": "high"},
    {"address": "0x1005cb50"},
    {"function": "LoaderCheck"},
])
async def test_each_selector_narrows(tmp_path, sel):
    ctx, server = await _server(tmp_path)
    seeded = _seed(ctx.ledger)
    body = await _call(server, {"action": "list", **sel})
    assert body["ok"] is True, body
    got = _ids(body)
    assert got, f"{sel} returned nothing"
    assert got <= {seeded["one"], seeded["two"]}, sel
    assert body["summary"]["item_total"] < 10, f"{sel} did not narrow"
    assert body["warnings"] == [], sel


async def test_finding_id_and_session_and_target_narrow(tmp_path):
    ctx, server = await _server(tmp_path)
    seeded = _seed(ctx.ledger)
    one = await _call(server, {"action": "list",
                               "finding_id": seeded["one"]})
    assert _ids(one) == {seeded["one"]}
    sess = await _call(server, {"action": "list",
                                "session_id": seeded["sid_new"]})
    assert _ids(sess) == {seeded["one"], seeded["two"]}
    tgt = await _call(server, {"action": "list", "target": "fresh-run"})
    assert _ids(tgt) == {seeded["one"], seeded["two"]}
    assert _ids(await _call(server, {"action": "list",
                                     "target": "no-such-target"})) == set()


async def test_selectors_are_anded_not_ored(tmp_path):
    """about() ORs its keys; a list filter must narrow, not widen."""
    ctx, server = await _server(tmp_path)
    seeded = _seed(ctx.ledger)
    ctx.ledger.update(seeded["two"], "confirmed")
    both = await _call(server, {"action": "list",
                                "module": "SteamService.dll",
                                "status": "open"})
    assert _ids(both) == {seeded["one"]}
    none = await _call(server, {"action": "list", "module": "d0.sys",
                                "status": "confirmed"})
    assert _ids(none) == set()
    assert none["summary"]["item_total"] == 0


async def test_severity_default_does_not_filter(tmp_path):
    """`severity` defaults to 'info' for record(); filtering on the
    default would hide every non-info finding from a bare list."""
    ctx, server = await _server(tmp_path)
    _seed(ctx.ledger)
    bare = await _call(server, {"action": "list", "limit": 100})
    assert bare["summary"]["item_total"] == 10
    explicit = await _call(server, {"action": "list", "severity": "info",
                                    "limit": 100})
    assert explicit["summary"]["item_total"] == 8


async def test_alias_with_no_artifact_returns_nothing(tmp_path):
    """An alias that resolves to no sha must not fall back to unfiltered
    — that is the bug in miniature."""
    ctx, server = await _server(tmp_path)
    _seed(ctx.ledger)
    body = await _call(server, {"action": "list", "alias": "nothing.sys"})
    assert body["ok"] is True, body
    assert body["summary"]["item_total"] == 0


# ------------------------------------------- selectors a verb can't use ----


@pytest.mark.parametrize("verb, sel, needle", [
    ("list", {"path": "dumps/x.sys"}, "about only"),
    ("list", {"kind": "dll"}, "artifacts"),
    ("sessions", {"module": "SteamService.dll"}, "list / search"),
    ("artifacts", {"status": "open"}, "honoured by: list"),
    ("evidence_list", {"module": "x.sys"}, "list / search"),
])
async def test_unhonoured_selector_warns(tmp_path, verb, sel, needle):
    """Never return an unfiltered set in silence: say which selector was
    not applied and where it works."""
    ctx, server = await _server(tmp_path)
    _seed(ctx.ledger)
    body = await _call(server, {"action": verb, **sel})
    assert body["ok"] is True, body
    name = next(iter(sel))
    hit = [w for w in body["warnings"] if w.startswith(f"{name}=")]
    assert hit, f"{verb}({name}=) warned nothing: {body['warnings']}"
    assert "NOT applied" in hit[0]
    assert needle in hit[0]


# ------------------------------------------------------------- fields= ----


async def test_no_bogus_warning_for_a_selector_that_was_applied(tmp_path):
    """q=/since= ARE honoured by list (one routes, one filters), so they
    must not be reported as dropped. search_kind only means anything on
    the q route — alone it IS ignored, and says so."""
    ctx, server = await _server(tmp_path)
    _seed(ctx.ledger)
    for args in ({"action": "list", "since": "0"},
                 {"action": "list", "q": "SteamService"},
                 {"action": "list", "q": "SteamService",
                  "search_kind": "finding"},
                 {"action": "list", "since": "0",
                  "module": "SteamService.dll"}):
        body = await _call(server, args)
        assert body["warnings"] == [], args
    alone = await _call(server, {"action": "list",
                                 "search_kind": "finding"})
    assert any(w.startswith("search_kind=") for w in alone["warnings"])


async def test_fields_unknown_column_warns(tmp_path):
    ctx, server = await _server(tmp_path)
    _seed(ctx.ledger)
    body = await _call(server, {"action": "list",
                                "fields": ["id", "nonesuch"]})
    assert any("unknown field(s)" in w and "nonesuch" in w
               for w in body["warnings"]), body["warnings"]


async def test_fields_real_but_empty_column_says_so(tmp_path):
    """`supersedes` is a real column; the compact renderer drops empty
    scalars, so a blank column reads as a dropped field unless we say
    which it was."""
    ctx, server = await _server(tmp_path)
    _seed(ctx.ledger)
    body = await _call(server, {"action": "list", "module": "d0.sys",
                                "fields": ["id", "supersedes"]})
    assert any("empty on every returned row" in w and "supersedes" in w
               for w in body["warnings"]), body["warnings"]


async def test_supersedes_is_projected_when_set(tmp_path):
    """And when a row HAS a value it comes through — the field was never
    actually dropped, which the warning above now makes visible."""
    ctx, server = await _server(tmp_path)
    seeded = _seed(ctx.ledger)
    ctx.ledger.record(seeded["sid_new"], "info", "successor", "",
                      module="SteamService.dll", supersedes=seeded["one"])
    body = await _call(server, {"action": "list",
                                "module": "SteamService.dll",
                                "fields": ["id", "supersedes"]})
    blob = _json.dumps(body["items"])
    assert seeded["one"] in blob
    assert "supersedes" in blob
    assert not any("empty on every" in w for w in body["warnings"])


# ------------------------------------------------- the other list verbs ----


async def test_search_selectors_filter_and_shape(tmp_path):
    ctx, server = await _server(tmp_path)
    _seed(ctx.ledger)
    hit = await _call(server, {"action": "search", "q": "SteamService",
                               "module": "SteamService.dll"})
    assert hit["ok"] is True, hit
    assert hit["count"] >= 1
    # Legacy key preserved for existing callers, and it is the ONLY copy
    # of the rows (no duplicate `items` payload).
    assert hit["hits"]
    assert "items" not in hit
    miss = await _call(server, {"action": "search", "q": "SteamService",
                                "module": "d0.sys"})
    assert miss["count"] == 0, miss
    # ...and the shaping kwargs it used to ignore now work.
    shaped = await _call(server, {"action": "search", "q": "SteamService",
                                  "fields": ["ref_id", "module"]})
    assert shaped["hits"]
    summ = await _call(server, {"action": "search", "q": "SteamService",
                                "summary": True})
    assert summ["hits"] == []
    assert summ["summary"]["item_total"] >= 1


async def test_search_hits_carry_their_scope(tmp_path):
    """A hit you cannot locate is half an answer; module/sha now ride
    along (and are what the selectors filter on)."""
    ctx, server = await _server(tmp_path)
    _seed(ctx.ledger)
    body = await _call(server, {"action": "search", "q": "unsigned",
                                "verbosity": "full"})
    rows = [r for r in body["hits"] if isinstance(r, dict)]
    assert rows, body
    assert rows[0]["module"] == "SteamService.dll"
    assert rows[0]["artifact_sha"] == SHA_A


async def test_artifacts_module_resolves_like_alias(tmp_path):
    """Its help said "alias | module"; only alias was ever read."""
    ctx, server = await _server(tmp_path)
    _seed(ctx.ledger)
    body = await _call(server, {"action": "artifacts",
                                "module": "SteamService.dll"})
    assert body["ok"] is True, body
    assert body["count"] == 1
    assert "items" not in body, "rows must not be carried twice"
    assert body["artifacts"][0]["sha256"] == SHA_A
    assert body["warnings"] == []


async def test_artifacts_honours_paging_and_summary(tmp_path):
    ctx, server = await _server(tmp_path)
    _seed(ctx.ledger)
    first = await _call(server, {"action": "artifacts", "limit": 1})
    assert len(first["artifacts"]) == 1
    second = await _call(server, {"action": "artifacts", "limit": 1,
                                  "offset": 1})
    assert len(second["artifacts"]) == 1
    assert (second["artifacts"][0]["sha256"]
            != first["artifacts"][0]["sha256"])
    summ = await _call(server, {"action": "artifacts", "summary": True})
    assert summ["artifacts"] == []
    assert summ["summary"]["item_total"] == 2


async def test_sessions_is_paged_and_projected(tmp_path):
    ctx, server = await _server(tmp_path)
    _seed(ctx.ledger)
    body = await _call(server, {"action": "sessions", "limit": 1,
                                "fields": ["id", "target"]})
    assert body["ok"] is True, body
    assert len(body["items"]) == 1
    assert body["summary"]["item_total"] == 2
    row = body["items"][0]
    if isinstance(row, dict):
        assert set(row) <= {"id", "target"}


async def test_evidence_list_honours_fields_and_summary(tmp_path):
    ctx, server = await _server(tmp_path)
    seeded = _seed(ctx.ledger)
    ctx.ledger.add_evidence(seeded["one"], "note", "a bit of evidence")
    body = await _call(server, {"action": "evidence_list", "summary": True})
    assert body["ok"] is True, body
    assert body["items"] == []


async def test_list_q_route_keeps_its_shape_and_filters(tmp_path):
    """The q= route still says routed_to=search and still answers under
    hits/count — and now honours module= too."""
    ctx, server = await _server(tmp_path)
    _seed(ctx.ledger)
    body = await _call(server, {"action": "list", "q": "SteamService"})
    assert body["routed_to"] == "search"
    assert body["hits"]
    assert "items" not in body
    assert body["count"] >= 1
    scoped = await _call(server, {"action": "list", "q": "SteamService",
                                  "module": "d0.sys"})
    assert scoped["count"] == 0


async def test_list_since_route_honours_selectors(tmp_path):
    ctx, server = await _server(tmp_path)
    seeded = _seed(ctx.ledger)
    body = await _call(server, {"action": "list", "since": "0",
                                "module": "SteamService.dll"})
    assert body["ok"] is True, body
    assert _ids(body) == {seeded["one"], seeded["two"]}


# -------------------------------------------- supersedes: what it means ----


async def test_supersedes_is_provenance_not_staling(tmp_path):
    """Determined from the code, pinned here: mark_stale is the only
    writer of stale=1 (and it files the reason as evidence), so recording
    a successor never rewrites the earlier finding. The response says so
    rather than leaving the caller to infer it from stale=0."""
    ctx, server = await _server(tmp_path)
    seeded = _seed(ctx.ledger)
    rec = await _call(server, {"action": "record", "title": "successor",
                               "module": "SteamService.dll",
                               "supersedes": seeded["one"]})
    assert rec["ok"] is True, rec
    assert any("provenance only" in w and "mark_stale" in w
               for w in rec["warnings"]), rec["warnings"]
    # The superseded row is untouched...
    prior = ctx.ledger.get_finding(seeded["one"])
    assert prior.stale == 0
    assert prior.status == "open"
    # ...the pointer is stored on the NEW row...
    assert ctx.ledger.get_finding(rec["finding_id"]).supersedes == seeded["one"]
    # ...and mark_stale is what actually stales it.
    marked = await _call(server, {"action": "mark_stale",
                                  "finding_id": seeded["one"],
                                  "stale_reason": "superseded"})
    assert marked["marked"] == 1
    assert ctx.ledger.get_finding(seeded["one"]).stale == 1


async def test_supersedes_dangling_id_warns(tmp_path):
    """Storing a pointer to nothing in silence would be the same family
    of defect as the ignored filters."""
    ctx, server = await _server(tmp_path)
    _seed(ctx.ledger)
    rec = await _call(server, {"action": "record", "title": "orphan",
                               "supersedes": "deadbeef0000"})
    assert rec["ok"] is True, rec
    assert any("does not name any known finding" in w
               for w in rec["warnings"]), rec["warnings"]
    # Still stored as given — the warning does not change the data.
    assert ctx.ledger.get_finding(
        rec["finding_id"]).supersedes == "deadbeef0000"


async def test_stale_is_reachable_through_filter(tmp_path):
    """`stale` is a column, not a tool param; filter= reaches it."""
    ctx, server = await _server(tmp_path)
    seeded = _seed(ctx.ledger)
    ctx.ledger.mark_stale(finding_id=seeded["one"], reason="rebased")
    body = await _call(server, {"action": "list", "filter": {"stale": 1},
                                "limit": 100})
    assert _ids(body) == {seeded["one"]}


# ----------------------------------------------------- ledger contract ----


def test_list_findings_positional_calls_are_unchanged(tmp_path):
    """Every in-tree caller passes (session_id, status) positionally; the
    new selectors are keyword-only and default to None."""
    led = FindingsLedger(tmp_path / "f.db")
    seeded = _seed(led)
    assert len(led.list_findings()) == 10
    assert len(led.list_findings(None, None)) == 10
    assert len(led.list_findings(seeded["sid_new"])) == 2
    assert len(led.list_findings(seeded["sid_new"], "open")) == 2
    assert len(led.list_findings(None, "confirmed")) == 0


def test_list_findings_selectors(tmp_path):
    led = FindingsLedger(tmp_path / "f.db")
    seeded = _seed(led)
    assert len(led.list_findings(module="SteamService.dll")) == 2
    assert len(led.list_findings(artifact_sha=SHA_A)) == 2
    assert len(led.list_findings(sha_in=[SHA_A, SHA_B])) == 2
    # None = no sha filter; [] = resolved to nothing = no rows. Falling
    # back to unfiltered on an empty expansion is the original bug.
    assert len(led.list_findings(sha_in=None)) == 10
    assert len(led.list_findings(sha_in=[])) == 0
    assert len(led.list_findings(agent_id="peer-old")) == 8
    assert len(led.list_findings(severity="high")) == 1
    assert len(led.list_findings(function="LoaderCheck")) == 1
    assert len(led.list_findings(target="older-sweep")) == 8
    assert len(led.list_findings(finding_id=seeded["two"])) == 1
    assert len(led.list_findings(stale=0)) == 10
    assert len(led.list_findings(stale=1)) == 0
    # AND, not OR.
    assert len(led.list_findings(module="SteamService.dll",
                                 severity="high")) == 1
    assert len(led.list_findings(module="d0.sys", severity="high")) == 0


def test_empty_fields_warning_is_quiet_without_fields():
    """It must not fire for callers who never asked for fields."""
    from pry.mcp._envelope.paging import empty_fields_warning
    rows: list[Any] = [{"id": "1", "note": ""}, {"id": "2", "note": ""}]
    assert empty_fields_warning(rows, ()) == []
    assert empty_fields_warning(rows, ["id"]) == []
    assert empty_fields_warning([], ["note"]) == []
    assert empty_fields_warning(rows, ["nonesuch"]) == []
    out = empty_fields_warning(rows, ["note"])
    assert out and "note" in out[0]
    # A False flag is dropped by the compact renderer, so it counts...
    flags: list[Any] = [{"id": "1", "wow64": False}, {"id": "2",
                                                      "wow64": False}]
    assert empty_fields_warning(flags, ["wow64"])
    # ...but an honest 0 is rendered, so it must NOT warn (0 == False in
    # Python; the check has to tell them apart).
    zeros: list[Any] = [{"id": "1", "stale": 0}, {"id": "2", "stale": 0}]
    assert empty_fields_warning(zeros, ["stale"]) == []
