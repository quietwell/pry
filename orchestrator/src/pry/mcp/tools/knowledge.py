"""Knowledge tool registration for the pry MCP server.

Wraps the exact code that used to live inline inside ``build_server``.
Every symbol the closure closes over is re-exported by ``.common`` —
``from .common import *`` brings in the pydantic types, the
``AgentClient`` / ``FindingsLedger`` / ``IdaBridge`` handles, the
``READONLY_*`` annotations, the ``PRIMARY_TARGET`` default, and every
``_helper`` function.
"""

from __future__ import annotations

# Part 3 evidence envelope: retained-record read/prune surface.
from .._spill import FIT_KEY as _FIT_KEY
from .._spill import fit_rows as _fit_rows
from ..evidence import store as _ev_store
from ..evidence import views as _ev_views
from .common import *  # noqa: F401,F403 — closures rely on module-scope helpers
from .context import Context
from .follow import (  # noqa: F401 — file_manage closure calls these directly
    _auto_key,
    _auto_kick_start,
    _auto_kick_status,
    _auto_kick_stop,
    _follow_key,
    _follow_list,
    _follow_poll,
    _follow_start,
    _follow_stop,
)

#: Hits a search fetches; the envelope pages and counts within them.
_SEARCH_HITS = 1000


def _ev_int(v: Any) -> int:
    """Defensive offset/limit coercion (accepts '0x...' strings)."""
    try:
        return int(v, 0) if isinstance(v, str) else int(v)
    except (TypeError, ValueError):
        return 0


# ---------------------------------------------------------------------------
# Row selectors on the list-returning verbs.
#
# ``list`` used to push only session_id/status into SQL. Every other
# scoping key on the tool — module, artifact_sha, address, function,
# agent, target, … — was accepted, ignored, and the WHOLE findings table
# came back with nothing saying so, which is indistinguishable from a
# genuine "no matches". The tables below are the contract: what each verb
# honours, and what it must WARN about instead of quietly dropping.
# ---------------------------------------------------------------------------

#: Scoping params each list-returning verb turns into a row filter.
_HONOURED: dict[str, tuple[str, ...]] = {
    # q= routes to search and since= filters, so both ARE honoured here;
    # search_kind only means anything on the q route (which reports
    # against the "search" row below).
    "list": ("session_id", "status", "finding_id", "artifact_sha", "alias",
             "module", "address", "function", "agent", "severity",
             "target", "q", "since"),
    "search": ("q", "since", "agent", "search_kind", "artifact_sha",
               "module", "address", "function"),
    "artifacts": ("alias", "module", "artifact_sha", "kind"),
    "sessions": (),
    "evidence_list": (),
}

#: Every scoping param a caller might reasonably expect to filter rows,
#: with where it IS honoured — so the warning can say where to go.
_SELECTOR_HOMES: dict[str, str] = {
    "session_id": "list",
    "status": "list",
    "finding_id": "list / update / add_evidence / link / mark_stale",
    "artifact_sha": "list / search / artifacts / about",
    "alias": "list / artifacts / about",
    "module": "list / search / artifacts / about",
    "address": "list / search / about",
    "function": "list / search / about",
    "agent": "list / search",
    "severity": "list (filter={'severity': …} works everywhere)",
    "target": "list / about / mark_stale",
    "kind": "artifacts (artifact kind); search_kind= scopes search",
    "path": "about only (it hashes the file to a sha)",
    "q": "search / list(q=)",
    "since": "search / list(since=)",
    "search_kind": "search / list(q=)",
}


def _raw_args() -> dict:
    """The arguments the caller actually sent, parked in CALL_INFO by the
    surface middleware. Needed because a param with a non-empty default
    (``severity='info'``) cannot otherwise be told from one the caller
    chose — the same reason ``trace_manage._explicit_offset`` reads it."""
    try:
        from ._runtime.surface import CALL_INFO
    except Exception:  # noqa: BLE001 — import cycles during bootstrap
        return {}
    info = CALL_INFO.get() or {}
    raw = info.get("args") if info.get("tool") == "knowledge_manage" else None
    return raw if isinstance(raw, dict) else {}


def _selector_warnings(verb: str) -> list[str]:
    """One warning per scoping param the caller sent that *verb* does not
    turn into a row filter. Never silently drop a selector."""
    honoured = _HONOURED.get(verb)
    if honoured is None:
        return []
    raw = _raw_args()
    out: list[str] = []
    for name, home in _SELECTOR_HOMES.items():
        if name in honoured or not str(raw.get(name) or "").strip():
            continue
        out.append(
            f"{name}= is not a row selector for action='{verb}' and was "
            f"NOT applied; it is honoured by: {home}. Verb selectors: "
            f"{', '.join(honoured) or 'none'}"
            + ("" if verb in ("sessions", "evidence_list")
               else " (filter={field: value} narrows any column)"))
    return out


def _missing_evidence(evidence_id: str) -> str:
    """Standard ``missing_evidence`` error — malformed AND unknown ids both
    land here (never a filesystem path), with the exact id echoed."""
    return _j({
        "ok": False,
        "kind": "missing_evidence",
        "error": f"no evidence record {evidence_id!r}",
        "hint": ("records live for this orchestrator session; re-run the "
                 "producing action to recreate"),
    })


# module-level so the lazy action-annotation resolves.
KNOWLEDGE_ACTIONS = [
    "record", "list", "update", "add_evidence", "sessions",
    # shared knowledge base
    "about", "search", "annotate", "link", "mark_stale", "artifacts",
    # the removed_action hint for generate_report pointed here
    # before it existed — now it does (full-KB JSON dump to reports/).
    "export_json",
    # Part 3 evidence envelope: page back / inspect / list / prune the
    # retained heavy-result records (see mcp/evidence/).
    "evidence_get", "evidence_summary", "evidence_list", "evidence_prune",
    # discoverability
    "actions",
]


# ``about`` row shapes at the default verbosity. It is the check-first
# call agents make before every deep recon, so the default answers "is
# there anything here, and what" - ids, titles, where - and
# verbosity='full' (or knowledge_manage list/search) returns whole rows.
_ABOUT_COMPACT_FIELDS: dict[str, tuple[str, ...]] = {
    "artifacts": ("sha256", "name", "kind", "size", "aliases",
                  "findings_count", "notes_count", "events_count", "origin"),
    "findings": ("id", "severity", "title", "status", "module", "address",
                 "function", "agent_id", "created", "stale"),
    "notes": ("id", "kind", "module", "address", "function", "agent_id",
              "content", "created"),
    "events": ("tool", "action", "module", "address", "agent_id", "summary",
               "created"),
    "ida_sessions": ("ida_session_name", "status", "engine",
                     "opened_by_agent", "last_touched"),
}
_ABOUT_TEXT_CAP = 160
_ABOUT_EVENTS_CAP = 10


def _shape_about(result: dict, *, verbosity: str, summary: bool) -> dict:
    """Trim a ledger ``about()`` result for the wire (see above)."""
    sections = ("artifacts", "findings", "notes", "events", "ida_sessions")
    counts = {k: len(result.get(k) or []) for k in sections}
    if summary:
        out = {"counts": counts}
        if result.get("resolved_path"):
            out["resolved_path"] = result["resolved_path"]
        return out
    if str(verbosity or "normal") == "full":
        return {**result, "counts": counts}
    out: dict = {"counts": counts}
    for sec in sections:
        rows = list(result.get(sec) or [])
        if sec == "events":
            rows = rows[:_ABOUT_EVENTS_CAP]
        keep = _ABOUT_COMPACT_FIELDS[sec]
        shaped = []
        for row in rows:
            if not isinstance(row, dict):
                continue
            r = {k: row[k] for k in keep if row.get(k) not in (None, "", [])}
            for k, v in list(r.items()):
                if isinstance(v, str) and len(v) > _ABOUT_TEXT_CAP:
                    r[k] = v[:_ABOUT_TEXT_CAP] + "..."
            shaped.append(r)
        out[sec] = shaped
    if result.get("resolved_path"):
        out["resolved_path"] = result["resolved_path"]
    truncated = counts["events"] > _ABOUT_EVENTS_CAP
    out["hint"] = (
        "compact rows" + (f" (first {_ABOUT_EVENTS_CAP} events)"
                          if truncated else "")
        + "; verbosity='full' returns whole rows, summary=true counts only")
    return out


def register(mcp, ctx: Context) -> None:
    """Register the ``knowledge_manage`` tool on *mcp*, using *ctx* for state."""
    # --------------------------------------------------------- knowledge_manage --
    # renamed from `findings_manage` to reflect the wider surface
    # (findings + notes + artifact index + tool-event breadcrumbs + IDA
    # sessions + FTS search). The old `findings_manage` alias is gone
    # (see the note at the end of this function).

    _KB_ACTION_HELP = {
        "actions": {"one_liner": "this list — per-verb help",
                    "key_args": "none",
                    "example": "knowledge_manage(action='actions')"},
        "record": {"one_liner": "file a finding (dedupes an open finding "
                                "with the same title/artifact_sha/address/"
                                "module/function, only when artifact_sha or "
                                "address is set). supersedes=<finding_id> "
                                "records provenance ONLY — it does not "
                                "mark that finding stale; mark_stale does",
                   "key_args": "title, description, severity, artifact_sha, "
                               "address, module, function, supersedes, "
                               "dedupe",
                   "example": "knowledge_manage(action='record', "
                              "title='pool tag X is owned by Y.sys', "
                              "artifact_sha='...')"},
        "list": {"one_liner": "list findings, newest first, narrowed by "
                              "EVERY selector "
                              "given (AND): session_id, status, "
                              "finding_id, artifact_sha, alias, module, "
                              "address, function, agent, severity, "
                              "target. filter={'stale': 1} reaches any "
                              "other column; since= filters by age, q= "
                              "routes to search (ranked). A selector this verb "
                              "cannot apply comes back in warnings — it "
                              "is never dropped silently",
                 "key_args": "module, artifact_sha, alias, address, "
                             "function, session_id, status, agent, "
                             "severity, target, q, since, filter, "
                             "fields, limit/offset",
                 "example": "knowledge_manage(action='list', "
                            "module='SteamService.dll')"},
        "update": {"one_liner": "change a finding's status/severity/title",
                   "key_args": "finding_id, status, severity, title",
                   "example": "knowledge_manage(action='update', "
                              "finding_id='f-123', status='confirmed')"},
        "add_evidence": {"one_liner": "attach evidence to an existing "
                                      "finding",
                         "key_args": "finding_id, evidence_kind, content",
                         "example": "knowledge_manage(action='add_evidence', "
                                    "finding_id='f-123', content='...')"},
        "sessions": {"one_liner": "list KB sessions (paged/projected like "
                                  "every other list verb; no row "
                                  "selectors — filter={'target': …} "
                                  "narrows)",
                     "key_args": "limit/offset, fields, filter, summary",
                     "example": "knowledge_manage(action='sessions')"},
        "about": {"one_liner": "check-first lookup: findings + notes + "
                               "events for an artifact/module/address/target "
                               "(compact rows; verbosity='full' for whole "
                               "rows, summary=true for counts)",
                  "key_args": "artifact_sha | alias | module | address | "
                              "function | target | path, verbosity, summary",
                  "example": "knowledge_manage(action='about', "
                             "alias='nvlddmkm.sys')"},
        "search": {"one_liner": "FTS over findings + notes + evidence. "
                                "module/artifact_sha/address/function "
                                "narrow the hits in SQL (and ride along "
                                "on each row, so a hit is locatable); "
                                "evidence rows carry no scope, so any of "
                                "those selectors excludes them",
                   "key_args": "q, search_kind, since, agent, module, "
                               "artifact_sha, address, function, "
                               "limit/offset, fields, filter",
                   "example": "knowledge_manage(action='search', "
                              "q='object header')"},
        "annotate": {"one_liner": "write a scratch note (no finding "
                                  "ceremony)",
                     "key_args": "content, note_kind, artifact_sha/module/address",
                     "example": "knowledge_manage(action='annotate', "
                                "content='tmp note', module='X.sys')"},
        "link": {"one_liner": "link a finding to another artifact/session",
                 "key_args": "finding_id, artifact_sha/module/address",
                 "example": "knowledge_manage(action='link', "
                            "finding_id='f-123', artifact_sha='...')"},
        "mark_stale": {"one_liner": "flag findings as stale with a reason; "
                                    "every selector given must match",
                       "key_args": "finding_id | module | target, "
                                   "stale_reason",
                       "example": "knowledge_manage(action='mark_stale', "
                                  "finding_id='f-123', stale_reason='rebased')"},
        "artifacts": {"one_liner": "version index — every sha256 under an "
                                   "alias (module= resolves the same way; "
                                   "artifact_sha= and kind= narrow too)",
                      "key_args": "alias | module, artifact_sha, kind, "
                                  "limit/offset, fields, filter, summary",
                      "example": "knowledge_manage(action='artifacts', "
                                 "alias='ntoskrnl.exe')"},
        "export_json": {"one_liner": "dump the whole KB to reports/ as JSON",
                        "key_args": "out_dir",
                        "example": "knowledge_manage(action='export_json')"},
        "evidence_get": {"one_liner": "page a retained heavy-result record "
                                      "back by evidence_id",
                         "key_args": "evidence_id, offset, limit",
                         "example": "knowledge_manage(action='evidence_get', "
                                    "evidence_id='ev_...', offset=0, "
                                    "limit=64)"},
        "evidence_summary": {"one_liner": "counts + provenance + coverage "
                                          "for a retained record (no "
                                          "payload)",
                             "key_args": "evidence_id",
                             "example": "knowledge_manage("
                                        "action='evidence_summary', "
                                        "evidence_id='ev_...')"},
        "evidence_list": {"one_liner": "list retained evidence records "
                                       "(metadata only, paged)",
                          "key_args": "filter, offset, limit",
                          "example": "knowledge_manage(action='evidence_list', "
                                     "limit=50)"},
        "evidence_prune": {"one_liner": "delete one retained record (or all "
                                        "with evidence_id='' + confirm=true; "
                                        "needs allow_delete)",
                           "key_args": "evidence_id, confirm",
                           "example": "knowledge_manage(action='evidence_prune', "
                                      "evidence_id='ev_...')"},
    }

    @mcp.tool(annotations=READONLY_FALSE, output_schema=None)
    async def knowledge_manage(action: Annotated[str, Field(json_schema_extra={"enum": KNOWLEDGE_ACTIONS})],
                               session_id: str = "", severity: str = "info",
                              title: str = "", description: str = "", refs: str = "",
                              finding_id: str = "", status: str = "", evidence_kind: str = "note",
                              content: str = "", out_dir: str = "",
                              # shared-knowledge scoping fields
                              artifact_sha: str = "", module: str = "",
                              address: str = "", function: str = "",
                              alias: str = "", target: str = "",
                              supersedes: str = "", dedupe: bool = True,
                              note_kind: str = "context",
                              # artifacts-relative path scoping for about()
                              path: str = "",
                              q: str = "", since: str = "", agent: str = "",
                              search_kind: str = "", kind: str = "",
                              stale_reason: str = "",
                              # unified paging (Layer 3)
                              limit: int = 0,
                              offset: int = 0,
                              max_results: int = 0,
                              cursor: str = "",
                              verbosity: str = "normal",
                              fields: list[str] | None = None,
                              filter: Any = "",
                              summary: bool = False,
                              evidence_id: str = "",
                              confirm: bool = False) -> str:
        """Shared cross-agent knowledge base: findings, notes, evidence,
        artifact index and tool breadcrumbs. Call about (artifact_sha /
        alias / module / address) before deep recon to see what peers
        found; record / update / add_evidence as you go. Per-verb help:
        knowledge_manage(action='actions', verb='<verb>')."""
        args = {"action": action, "finding_id": finding_id,
                "artifact_sha": artifact_sha, "module": module,
                "address": address, "alias": alias,
                # Forward verbosity so _guard's _opts_from_args honors it in
                # finalize (list/search row-collapse opt-out via full/raw).
                "verbosity": verbosity}

        async def run() -> str:
            led = ctx.ledger
            cid = current_client_id()

            def _list_sel() -> dict:
                """``list_findings`` kwargs for this call's selectors.

                Every one is optional and absent when the caller did not
                scope by it, so a bare ``list`` is the same global query
                it has always been.

                ``severity`` is read off the caller's own arguments
                because the param defaults to ``'info'`` for ``record``
                — filtering on the default would silently hide every
                non-info finding from a plain ``list``.
                """
                raw = _raw_args()
                sel: dict[str, Any] = {
                    "session_id": session_id or None,
                    "status": status or None,
                }
                if finding_id:
                    sel["finding_id"] = finding_id
                if artifact_sha:
                    sel["artifact_sha"] = artifact_sha
                if alias:
                    # An alias can name several shas (one per version);
                    # an empty list means "resolved to nothing", which
                    # list_findings treats as no match — NOT as no
                    # filter.
                    sel["sha_in"] = led.artifact_by_alias(alias)
                for name, val in (("module", module), ("address", address),
                                  ("function", function),
                                  ("agent_id", agent), ("target", target)):
                    if val:
                        sel[name] = val
                sev = str(raw.get("severity") or "").strip()
                if sev:
                    sel["severity"] = sev
                # `stale` is a column, not a tool param (an unknown kwarg
                # is already refused as bad_arg); filter={'stale': 1}
                # reaches it.
                return sel

            if action == "record":
                sid = session_id or ctx.get_current_session_id(cid) or led.start_session(
                    ctx.session.cfg.target_endpoint)
                if not ctx.get_current_session_id(cid):
                    ctx.set_current_session_id(cid, sid)
                fid, dup = led.record_ex(
                    sid, severity, title, description, refs,
                    agent_id=cid, artifact_sha=artifact_sha, module=module,
                    address=address, function=function, supersedes=supersedes,
                    dedupe=bool(dedupe),
                )
                out = {"ok": True, "finding_id": fid, "session_id": sid}
                if dup:
                    out["duplicate_of"] = dup
                    out["hint"] = (
                        "an open finding with the same title+sha+address+"
                        "module+function already exists; add_evidence to"
                        " append, or dedupe=false to force a new row"
                    )
                if supersedes:
                    # supersedes= is a PROVENANCE pointer, by design: the
                    # only writer of stale=1 is mark_stale (which also
                    # files the reason as evidence), so recording a
                    # successor never silently rewrites someone else's
                    # row. Say so here rather than leave the caller to
                    # infer it from an unchanged stale=0.
                    warns = [
                        f"supersedes={supersedes!r} is recorded on this "
                        "finding as provenance only — it does NOT mark "
                        f"{supersedes!r} stale. Use "
                        "knowledge_manage(action='mark_stale', "
                        f"finding_id={supersedes!r}, stale_reason=…) if "
                        "that is what you meant."
                    ]
                    if led.get_finding(supersedes) is None:
                        warns.append(
                            f"supersedes={supersedes!r} does not name any "
                            "known finding — the pointer was stored as "
                            "given; check the id")
                    out["warnings"] = warns
                return _j(out)
            if action == "list":
                # default scope is now GLOBAL (all sessions). Pass
                # session_id explicitly to filter — nothing else changed.
                # T2.5 (PR#1): when q= or since= is set on list, route
                # transparently through search — list_findings' SQL only
                # knows session_id/status, so previously those kwargs were
                # silently dropped. search already supports both via
                # findings/search.py; a since-only call (no q) falls back
                # to a Python-side `created >= since` filter on the normal
                # list_findings output because FTS requires a MATCH query.
                if q or since:
                    since_v: float | None = None
                    if since:
                        try:
                            since_v = float(since)
                        except ValueError:
                            try:
                                import datetime as _dt
                                since_v = _dt.datetime.fromisoformat(
                                    since).timestamp()
                            except (ValueError, TypeError):
                                return _j({"ok": False, "kind": "bad_arg",
                                           "error": f"list: unparseable "
                                                    f"since: {since!r}"})
                    eff_limit = limit or max_results or 50
                    if q:
                        # The scoping keys ride into the FTS join, so a
                        # q= search narrowed by module= returns hits in
                        # that module instead of the unscoped set.
                        hits = led.search(q, since=since_v, agent=agent,
                                          kind=search_kind,
                                          limit=_SEARCH_HITS,
                                          module=module,
                                          artifact_sha=artifact_sha,
                                          address=address,
                                          function=function)
                        # Rows keep their established `hits` name (and
                        # `count`), so existing callers are unaffected —
                        # but they now flow through the shared envelope,
                        # which is what makes fields/filter/offset/
                        # summary work instead of being dropped.
                        env = _list_envelope(
                            hits, tool="knowledge_manage", action="list",
                            items_key="hits",
                            limit=eff_limit, offset=offset,
                            fields=fields or (), filter=filter,
                            summary=summary,
                            global_cap=ctx.cfg.mcp_max_items(),
                            warnings=_selector_warnings("search"),
                            extras={
                                "routed_to": "search",
                                "hint": ("list(q=|since=) routes to search "
                                         "for ranked results; call search "
                                         "directly for q= tuning")})
                        env["data"]["count"] = len(env["data"]["hits"])
                        return _j(env)
                    # since-only path: no FTS query, filter the plain
                    # list_findings output.
                    rows_all = [f.__dict__ for f in led.list_findings(
                        newest_first=True, **_list_sel())]
                    if since_v is not None:
                        rows_all = [r for r in rows_all
                                    if float(r.get("created") or 0)
                                    >= since_v]
                    return _j(_list_envelope(
                        rows_all, tool="knowledge_manage",
                        action="list",
                        limit=eff_limit, offset=offset,
                        fields=fields or (),
                        filter=filter,
                        summary=summary,
                        global_cap=ctx.cfg.mcp_max_items(),
                        warnings=_selector_warnings("list"),
                    ))
                rows = [f.__dict__ for f in led.list_findings(
                    newest_first=True, **_list_sel())]
                eff_limit = limit or max_results
                return _j(_list_envelope(
                    rows, tool="knowledge_manage", action="list",
                    limit=eff_limit, offset=offset,
                    fields=fields or (),
                    filter=filter,
                    summary=summary,
                    global_cap=ctx.cfg.mcp_max_items(),
                    warnings=_selector_warnings("list"),
                ))
            if action in ("update", "add_evidence"):
                if not finding_id:
                    return _j({"ok": False, "kind": "bad_arg",
                               "error": f"{action} requires finding_id="})
                if led.get_finding(finding_id) is None:
                    return _j({"ok": False, "kind": "not_found",
                               "error": f"no finding with id {finding_id!r}"})
            if action == "update":
                # severity= defaults to "info": only apply one the caller
                # sent, or every other update reset it.
                sent = "severity" in _raw_args() or severity != "info"
                led.update(finding_id, status or None, title or None,
                           description or None,
                           (severity or None) if sent else None)
                return _j({"ok": True})
            if action == "add_evidence":
                eid = led.add_evidence(finding_id, evidence_kind, content)
                return _j({"ok": True, "evidence_id": eid})
            if action == "sessions":
                # Was a bare list dump: limit/offset/fields/filter/summary
                # were all accepted and ignored. Same rows, now shaped.
                return _j(_list_envelope(
                    led.sessions(), tool="knowledge_manage",
                    action="sessions",
                    limit=limit or max_results, offset=offset,
                    cursor=cursor, fields=fields or (), filter=filter,
                    summary=summary,
                    global_cap=ctx.cfg.mcp_max_items(),
                    warnings=_selector_warnings("sessions"),
                ))
            if action == "about":
                # path= (artifacts-relative or absolute) resolves to
                # the artifact sha so "what do we know about this dump" works
                # straight after dump_module — no manual sha threading.
                eff_sha = artifact_sha
                path_note = ""
                if path and not eff_sha:
                    from pathlib import Path as _P

                    from .._artifacts import resolve_artifact_path as _rap
                    cand = _P(path).expanduser()
                    if not cand.is_file():
                        # Canonical store resolution covers 'dumps/x.sys',
                        # 'artifacts/dumps/x.sys', and abs-under-root.
                        rp = _rap(ctx.cfg, path)
                        if rp is not None and rp.is_file():
                            cand = rp
                        else:
                            alt = _P(ctx.cfg.artifacts_dir()) / path
                            cand = alt if alt.is_file() else cand
                    if cand.is_file():
                        # off the loop: an about(path=) of a multi-GB
                        # dump used to hash it on the event loop
                        digest, _sz = await asyncio.to_thread(
                            _sha256_file, str(cand))
                        if digest:
                            eff_sha = digest
                            path_note = str(cand)
                    if not eff_sha:
                        return _j({"ok": False, "kind": "not_found",
                                   "error": f"about(path={path!r}): no local "
                                            "file at that path (absolute or "
                                            "artifacts-relative)"})
                if not any([eff_sha, alias, module, address, function,
                            target]):
                    return _j({
                        "ok": False,
                        "kind": "bad_arg",
                        "error": ("about() requires at least one scoping key:"
                                  " artifact_sha, alias, module, address,"
                                  " function, target or path"),
                    })
                eff_limit = limit or max_results or 50
                try:
                    result = led.about(
                        sha=eff_sha, alias=alias, module=module,
                        address=address, function=function, target=target,
                        limit=eff_limit,
                    )
                except ValueError as exc:
                    return _j({"ok": False, "kind": "bad_arg", "error": str(exc)})
                if path_note:
                    result["resolved_path"] = path_note
                return _j({"ok": True,
                           **_shape_about(result, verbosity=verbosity,
                                          summary=summary)})
            if action == "search":
                if not q:
                    return _j({"ok": False, "kind": "bad_arg",
                               "error": "search() requires q"})
                since_v: float | None = None
                if since:
                    try:
                        since_v = float(since)
                    except ValueError:
                        try:
                            import datetime as _dt
                            since_v = _dt.datetime.fromisoformat(since).timestamp()
                        except (ValueError, TypeError):
                            return _j({"ok": False, "kind": "bad_arg",
                                       "error": f"unparseable since: {since!r}"})
                eff_limit = limit or max_results or 50
                hits = led.search(q, since=since_v, agent=agent,
                                  kind=search_kind, limit=_SEARCH_HITS,
                                  module=module, artifact_sha=artifact_sha,
                                  address=address, function=function)
                # fields/filter/offset/summary were accepted and ignored
                # here too; route through the shared envelope and keep
                # the legacy hits/count keys for existing callers.
                env = _list_envelope(
                    hits, tool="knowledge_manage", action="search",
                    items_key="hits",
                    limit=eff_limit, offset=offset, cursor=cursor,
                    fields=fields or (), filter=filter, summary=summary,
                    global_cap=ctx.cfg.mcp_max_items(),
                    warnings=_selector_warnings("search"),
                )
                env["data"]["count"] = len(env["data"]["hits"])
                return _j(env)
            if action == "annotate":
                if not content:
                    return _j({"ok": False, "kind": "bad_arg",
                               "error": "annotate() requires content"})
                nid = led.annotate(
                    content, agent_id=cid, artifact_sha=artifact_sha,
                    module=module, address=address, function=function,
                    target=target, kind=note_kind or "context",
                )
                return _j({"ok": True, "note_id": nid})
            if action == "link":
                if not finding_id:
                    return _j({"ok": False, "kind": "bad_arg",
                               "error": "link() requires finding_id"})
                ok = led.link(
                    finding_id,
                    artifact_sha=artifact_sha or None,
                    module=module or None,
                    address=address or None,
                    function=function or None,
                )
                if not ok:
                    return _j({"ok": False, "kind": "not_found",
                               "error": f"no finding with id {finding_id!r}"})
                return _j({"ok": True, "finding_id": finding_id})
            if action == "mark_stale":
                if not any([finding_id, module, target]):
                    return _j({"ok": False, "kind": "bad_arg",
                               "error": ("mark_stale requires finding_id OR"
                                         " module OR target")})
                if finding_id and led.get_finding(finding_id) is None:
                    return _j({"ok": False, "kind": "not_found",
                               "error": f"no finding with id {finding_id!r}"})
                n = led.mark_stale(
                    finding_id=finding_id or None,
                    filter_module=module or None,
                    filter_target=target or None,
                    reason=stale_reason,
                )
                return _j({"ok": True, "marked": n, "filters": {
                    k: v for k, v in (("finding_id", finding_id),
                                      ("module", module),
                                      ("target", target)) if v}})
            if action == "artifacts":
                eff_limit = limit or max_results or 100
                # The help says "alias | module" and the verb only ever
                # read alias=; an artifact's alias IS its module name, so
                # module= now resolves the same way instead of being
                # dropped.
                # The SQL LIMIT has to cover the page the envelope will
                # slice, or offset= pages off the end of the fetch.
                rows = [a.__dict__ for a in led.artifacts_list(
                    alias=alias or module, sha=artifact_sha, kind=kind,
                    limit=max(0, _ev_int(offset)) + eff_limit)]
                for r in rows:
                    r["findings_count"] = led._count(
                        "findings", "artifact_sha=?", (r["sha256"],))
                    r["notes_count"] = led._count(
                        "notes", "artifact_sha=?", (r["sha256"],))
                    r["events_count"] = led._count(
                        "tool_events", "artifact_sha=?", (r["sha256"],))
                # offset/fields/filter/summary/cursor were accepted and
                # ignored; shape through the shared envelope and keep the
                # legacy artifacts/count keys.
                env = _list_envelope(
                    rows, tool="knowledge_manage", action="artifacts",
                    items_key="artifacts",
                    limit=eff_limit, offset=offset, cursor=cursor,
                    fields=fields or (), filter=filter, summary=summary,
                    global_cap=ctx.cfg.mcp_max_items(),
                    warnings=_selector_warnings("artifacts"),
                )
                env["data"]["count"] = len(env["data"]["artifacts"])
                return _j(env)
            if action == "generate_report":
                # dropped. Kept an explicit steer for anyone with
                # scripted callers so they see the migration hint instead
                # of a generic unknown_action.
                return _j({
                    "ok": False,
                    "kind": "removed_action",
                    "error": ("generate_report was removed. Use"
                              " knowledge_manage(action='export_json' |"
                              " 'list' | 'about') or read the SQLite DB"
                              " directly."),
                })
            if action == "export_json":
                # the removed_action hint above used to name this
                # action before it existed — implement it rather than
                # reword the hint. Full findings+evidence JSON dumped to
                # reports_dir; oversized content spills per convention.
                import datetime as _dt
                import json as _json
                findings = ctx.ledger.list_findings()
                payload = _json.loads(ctx.ledger.export_json())
                out_dir = ctx.cfg.reports_dir()
                out_dir.mkdir(parents=True, exist_ok=True)
                stamp = _dt.datetime.now().strftime("%Y%m%d_%H%M%S")
                p = out_dir / f"knowledge_export_{stamp}.json"
                p.write_text(_json.dumps(payload, indent=2),
                             encoding="utf-8")
                return _j({"ok": True, "path": str(p),
                           "findings": len(payload),
                           "bytes": p.stat().st_size})
            if action in ("evidence_get", "evidence_summary"):
                # Recorded target content renders back out here — callers
                # must treat it as data, never instructions (Part 1
                # classifies these UNTRUSTED_SESSION).
                root = Path(ctx.cfg.artifacts_dir())
                try:
                    rec = _ev_store.load(evidence_id, artifacts_root=root)
                except (_ev_store.EvidenceIdError, FileNotFoundError):
                    return _missing_evidence(evidence_id)
                if action == "evidence_get":
                    off = max(0, _ev_int(offset))
                    lim = _ev_int(limit) or 64
                    lim = max(1, min(lim, 4096))
                    page, total, truncated = _ev_views.page_view(
                        rec, offset=off, limit=lim)
                    budget = (-1 if verbosity == "raw"
                              else ctx.cfg.mcp_max_bytes())

                    # this is how a spilled answer is read back, so it is
                    # cut to the budget rather than spilled again
                    def _fit(env: dict) -> None:
                        def _count(k: int) -> None:
                            summ = env["summary"]
                            summ["item_count"] = k
                            summ.pop("truncated", None)
                            summ.pop("next_cursor", None)
                            if off + k < total:
                                summ["truncated"] = True
                                summ["next_cursor"] = f"offset:{off + k}"

                        _fit_rows(env, budget, "content", _count)

                    answer: Any = _envelope_ok(
                        {"evidence_id": evidence_id,
                         "field": _ev_views.main_field(rec),
                         "offset": off, "content": page, _FIT_KEY: _fit},
                        kind=_resolve_kind("knowledge_manage", "evidence_get"),
                        tool="knowledge_manage", action="evidence_get",
                        item_count=len(page), item_total=total,
                        truncated=True if truncated else None,
                        next_cursor=(f"offset:{off + len(page)}"
                                     if truncated else None),
                    )
                    return answer
                out = _ev_views.summary_view(rec)
                row = ctx.ledger.evidence_record(evidence_id)
                if row:
                    for k in ("created", "tool", "action", "detail",
                              "size_bytes"):
                        if row.get(k) is not None:
                            out[k] = row[k]
                return _j({"ok": True, **out})
            if action == "evidence_list":
                rows = ctx.ledger.evidence_records()
                return _j(_list_envelope(
                    rows, tool="knowledge_manage", action="evidence_list",
                    limit=limit or max_results or 50, offset=offset,
                    cursor=cursor,
                    # fields= and summary= were the two shaping kwargs
                    # this verb accepted and dropped.
                    fields=fields or (), filter=filter, summary=summary,
                    global_cap=ctx.cfg.mcp_max_items(),
                    warnings=_selector_warnings("evidence_list"),
                ))
            if action == "evidence_prune":
                # Gated in Session.assert_allowed via security.allow_delete;
                # the no-id bulk form additionally demands confirm=true.
                root = Path(ctx.cfg.artifacts_dir())
                if evidence_id:
                    try:
                        gone = _ev_store.delete(evidence_id, artifacts_root=root)
                    except _ev_store.EvidenceIdError:
                        return _missing_evidence(evidence_id)
                    removed = bool(ctx.ledger.delete_evidence_record(evidence_id)) or gone
                    return _j({"ok": True, "deleted": 1 if removed else 0})
                if not confirm:
                    return _j({
                        "ok": False,
                        "kind": "bad_arg",
                        "error": ("evidence_prune with no evidence_id deletes"
                                  " ALL retained evidence records; pass"
                                  " confirm=true to proceed"),
                    })
                n_rows = ctx.ledger.delete_all_evidence_records()
                n_files = _ev_store.delete_all(root)
                return _j({"ok": True, "deleted": max(n_rows, n_files),
                           "rows": n_rows, "files": n_files})
            if action == "actions":
                return _actions_help("knowledge_manage", _KB_ACTION_HELP)
            return _unknown_action("knowledge_manage", action, KNOWLEDGE_ACTIONS, _KB_ACTION_HELP)

        return await _guard(ctx, "knowledge_manage", action, args, run)

    # taxonomy brief §7.1: the ``findings_manage`` deprecated
    # alias is removed outright. Callers hit
    # ``knowledge_manage`` directly; the capability registry does not
    # route anything to a ``findings_manage`` tool name. See
    # ``an internal plan`` §7.1.
