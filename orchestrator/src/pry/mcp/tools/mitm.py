"""``mitm_manage`` — system-root-trust HTTPS interception of a lab VM.

``start`` mints a per-session CA (RSA-2048, NameConstraints limited to the
authorised domains, short validity, key kept on THIS host), runs a mitmproxy
instance bound to the lab-facing interface that serves only the target, and
arms the target through the kernel agent: janitor scheduled task, journal,
CA in ``LocalMachine\\Root``, system proxy, optional QUIC block. ``stop``
removes everything and verifies it. See docs/plans/2026-11-30-mitm-system-root.md.

Gates (all must hold for ``start``/``renew``; no ``force`` override exists):
``security.allow_mitm`` AND machine trust == ``lab``. The cleanup verbs
(``stop``, ``purge``, ``audit``) are deliberately NOT gated by
``allow_mitm``: switching the flag off must never strand a machine with a
trusted interception root. Secrets are redacted at read time; ``reveal=[…]``
is explicit and logged (flow ids + categories, never values).

Kernel-view only: the exec path used to drive the target is the kernel agent's.
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from typing import TYPE_CHECKING, NamedTuple

from .._coverage import looked as _looked
from .._envelope.paging import _filter_rows
from .._envelope.paging import page_offset as _page_offset
from .._envelope.paging import resolve_limit as _resolve_limit
from .common import *  # noqa: F401,F403 — closures rely on module-scope helpers
from .context import Context

if TYPE_CHECKING:  # pragma: no cover
    from ...mitm.session import MitmSessionManager


MITM_ACTIONS = ["start", "status", "renew", "stop", "audit", "purge",
                "flows", "flow", "har", "actions"]

_MITM_ACTION_HELP = {
    "actions": {"one_liner": "this list — per-verb help",
                "key_args": "none",
                "example": "mitm_manage(action='actions')"},
    "start": {
        "one_liner": ("ACTUATOR: arm HTTPS interception of the target for the "
                      "given domains with a temporary system-root CA; "
                      "requires security.allow_mitm and machine trust 'lab' "
                      "(no force). Everything is removed again by stop, the "
                      "target janitor, or expiry"),
        "key_args": "scope_domains, ttl_s, block_quic, proxy_host, proxy_port, name",
        "example": ("mitm_manage(action='start', scope_domains=['example.com'], "
                    "ttl_s=1800)"),
    },
    "status": {
        "one_liner": ("session state, remaining TTL, live target verification "
                      "(cert present, proxy settings); clean=false while armed"),
        "key_args": "name",
        "example": "mitm_manage(action='status')",
    },
    "renew": {
        "one_liner": ("ACTUATOR: extend the TTL (never beyond the CA's "
                      "notAfter; start a new session for that)"),
        "key_args": "ttl_s, name",
        "example": "mitm_manage(action='renew', ttl_s=1800)",
    },
    "stop": {
        "one_liner": ("tear down: restore proxy, remove CA + rules, verify; "
                      "residue=[] means verified clean. Never gated"),
        "key_args": "name",
        "example": "mitm_manage(action='stop')",
    },
    "audit": {
        "one_liner": ("residue report on the target (root-store certs, tasks, "
                      "firewall rules, proxy settings, leftover files); "
                      "purge=true also sweeps them by name"),
        "key_args": "purge, name",
        "example": "mitm_manage(action='audit')",
    },
    "purge": {
        "one_liner": ("sweep every PRY-MITM-* artifact on the target by name "
                      "and delete old local session dirs; refuses while a "
                      "session is active"),
        "key_args": "name",
        "example": "mitm_manage(action='purge')",
    },
    "flows": {
        "one_liner": ("captured flows (redacted by default); filter by host "
                      "(exact or '*.suffix'), status (200 | 2xx | 4xx | 5xx | "
                      "error), since_seq"),
        "key_args": "session_id, host, status, since_seq, reveal, limit, verbosity",
        "example": "mitm_manage(action='flows', host='*.example.com', status='4xx')",
    },
    "flow": {
        "one_liner": ("one flow with headers and bodies (redacted unless "
                      "reveal=['headers'|'cookies'|'query'|'body'|'all'])"),
        "key_args": "id, session_id, reveal",
        "example": "mitm_manage(action='flow', id=12, reveal=['headers'])",
    },
    "har": {
        "one_liner": "HAR 1.2 export of a session's flows (redacted by default)",
        "key_args": "session_id, reveal, limit",
        "example": "mitm_manage(action='har', reveal=[])",
    },
}


def _refused(kind: str, error: str, hint: str = "") -> dict:
    return {"ok": False, "kind": kind, "error": error, **({"hint": hint} if hint else {})}


def _gate_start(ctx: Context, machine: str) -> dict | None:
    """Gate for start/renew: flag AND lab trust. No force override."""
    if not getattr(ctx.cfg.security, "allow_mitm", False):
        return _refused("not_allowed", "mitm start/renew disabled by security.allow_mitm",
                        "enable only for a lab VM you own: this installs a temporary "
                        "root CA in the target's trust store")
    try:
        trust = str(ctx.registry.trust_for(machine) or "untrusted").lower()
    except Exception:  # noqa: BLE001
        trust = "untrusted"
    if trust != "lab":
        return _refused("trust_too_low",
                        f"machine {machine!r} has trust={trust}; mitm requires trust='lab' "
                        "(there is no force override)",
                        f"machines_manage(action='set', machine={machine!r}, trust='lab') "
                        "if this is really your lab VM")
    return None


def _mgr(ctx: Context) -> "MitmSessionManager":
    mgr = getattr(ctx, "_mitm_manager", None)
    if mgr is None:
        from ...mitm.session import MitmSessionManager
        led = ctx.ledger

        def on_event(kind: str, payload: dict) -> None:
            _ledger_event(ctx, led, kind, payload)

        mgr = MitmSessionManager(
            mitm_cfg=ctx.cfg.mitm,
            base_dir=ctx.cfg.artifacts_dir() / "mitm",
            on_event=on_event,
        )
        ctx._mitm_manager = mgr          # type: ignore[attr-defined]
        ctx._mitm_reconciled = set()     # type: ignore[attr-defined]
    return mgr


# Events worth a findings-ledger row (secret values never reach `payload`).
_LEDGER_EVENTS = {
    "mitm_started": ("warning", "mitm: interception armed — trust store modified"),
    "mitm_clean": ("info", "mitm: session torn down and verified clean"),
    "mitm_teardown_incomplete": ("warning", "mitm: teardown NOT verified clean"),
    "mitm_rollback_incomplete": ("warning", "mitm: arming rollback NOT verified clean"),
    "mitm_proxy_died": ("warning", "mitm: proxy died — target torn down"),
    "mitm_orphan_found": ("warning", "mitm: orphan session found on target"),
    "mitm_orphan_swept": ("info", "mitm: orphan session swept"),
    "mitm_purge": ("info", "mitm: purge sweep"),
    "mitm_reveal": ("warning", "mitm: redacted fields revealed"),
}


def _ledger_event(ctx: Context, led, kind: str, payload: dict) -> None:
    spec = _LEDGER_EVENTS.get(kind)
    if spec is None:
        return
    try:
        cid = current_client_id()
        sid = ctx.get_current_session_id(cid) or led.start_session(
            ctx.session.cfg.target_endpoint)
        if not ctx.get_current_session_id(cid):
            ctx.set_current_session_id(cid, sid)
        led.record(sid, spec[0], spec[1], _j(payload), agent_id=cid)
    except Exception:  # noqa: BLE001 — auditing never breaks the state machine
        pass


async def shutdown_mitm(ctx: Context) -> None:
    """Server shutdown: fail-open every live session (best effort)."""
    mgr = getattr(ctx, "_mitm_manager", None)
    if mgr is not None:
        await mgr.shutdown()


def startup_mitm(ctx: Context) -> None:
    """Server start: destroy orphan CA keys / expired session dirs. Cheap, local."""
    try:
        _mgr(ctx).sweep_local()
    except Exception:  # noqa: BLE001
        pass


# ---------------------------------------------------------------- flows view --

# filter= on flows: rows read per step, and where it stops.
_FILTER_BATCH = 200
_FILTER_SCAN_MAX = 20_000
_PREVIEW = 2048


def _flow_row(redacted: dict, verbosity: str) -> dict:
    base = {k: redacted.get(k) for k in (
        "id", "seq", "session_id", "ts", "client_ip", "scheme", "host", "port", "method",
        "url", "status_code", "error", "duration_ms", "tls_version")}
    base["req_bytes"] = len(redacted.get("req_body") or "")
    base["resp_bytes"] = len(redacted.get("resp_body") or "")
    base["redactions"] = redacted.get("redactions")
    if verbosity == "compact":
        return base
    for k in ("req_headers", "resp_headers", "req_content_type", "resp_content_type",
              "req_body_truncated", "resp_body_truncated", "server_cert_subject"):
        base[k] = redacted.get(k)
    for k in ("req_body", "resp_body"):
        v = redacted.get(k) or ""
        if verbosity != "full" and len(v) > _PREVIEW:
            base[k] = v[:_PREVIEW]
            base[k + "_preview_truncated"] = True
        else:
            base[k] = v
    return base


class _FlowPage(NamedTuple):
    rows: list[dict]     # shaped, at most one page
    start: int           # position of the first one among the matches
    total: int           # matches in the whole session
    last_seq: int        # pass as since_seq= to continue after this page
    unsearched: dict[str, str]   # what filter= could not look at: limit -> why


async def _flow_page(store: Any, which: dict, redact: Callable[[dict], dict], *,
                     verbosity: str, start: int, size: int, filter: str) -> _FlowPage:
    """One page of flows plus how many there are. ``filter=`` matches the
    redacted flow with its whole bodies, whatever ``verbosity`` shows of it,
    so it has to walk every flow; only the page itself is kept."""
    total = store.count(**which)
    if not filter:
        rows = [_flow_row(redact(r), verbosity)
                for r in store.list(limit=size, offset=start, **which)]
        return _FlowPage(rows, start, total,
                         max((r.get("seq") or 0 for r in rows), default=0), {})
    kept: list[dict] = []
    cut = hidden = 0
    matches = seen = last = 0
    while seen < min(total, _FILTER_SCAN_MAX):
        raw = store.list(limit=_FILTER_BATCH, offset=seen, **which)
        if not raw:
            break
        seen += len(raw)
        last = max(last, *(int(r.get("seq") or 0) for r in raw))
        for r in raw:
            red = redact(r)
            if not _filter_rows([_flow_row(red, "full")], filter):
                cut += bool(r.get("req_body_truncated") or r.get("resp_body_truncated"))
                hidden += any((red.get("redactions") or {}).values())
                continue
            if start <= matches < start + size:
                kept.append(_flow_row(red, verbosity))
            matches += 1
        await asyncio.sleep(0)      # other calls get a turn between batches
    if start + len(kept) < matches:     # more matches: continue after these
        last = max((r.get("seq") or 0 for r in kept), default=0)
    unsearched = {}
    if seen < total:
        unsearched["filter_scan_cap"] = (
            f"filter= looked at the first {_FILTER_SCAN_MAX} flows only; narrow with "
            "host=, status= or since_seq=")
    if hidden:
        unsearched["redacted_values"] = (
            f"{hidden} flows without a match hold redacted values, which filter= does not "
            "see; reveal= shows them")
    if cut:
        unsearched["bodies_cut_at_capture"] = (
            f"{cut} flows without a match have a body longer than was captured")
    return _FlowPage(kept, start, matches, last, unsearched)


def _har(flows: list[dict], session_id: str) -> dict:
    entries = []
    for f in flows:
        started = ""
        try:
            from datetime import datetime, timezone
            started = datetime.fromtimestamp(float(f.get("ts") or 0), tz=timezone.utc).isoformat()
        except Exception:  # noqa: BLE001
            pass
        rq = [{"name": k, "value": v} for k, v in (f.get("req_headers") or [])]
        rs = [{"name": k, "value": v} for k, v in (f.get("resp_headers") or [])]
        req_body = f.get("req_body") or ""
        resp_body = f.get("resp_body") or ""
        request = {"method": f.get("method") or "", "url": f.get("url") or "",
                   "httpVersion": "HTTP/1.1", "headers": rq, "queryString": [], "cookies": [],
                   "headersSize": -1, "bodySize": len(req_body)}
        if req_body:
            request["postData"] = {"mimeType": f.get("req_content_type") or "", "text": req_body}
        entries.append({
            "startedDateTime": started, "time": f.get("duration_ms") or 0,
            "request": request,
            "response": {"status": f.get("status_code") or 0, "statusText": "",
                         "httpVersion": "HTTP/1.1", "headers": rs, "cookies": [],
                         "content": {"size": len(resp_body),
                                     "mimeType": f.get("resp_content_type") or "",
                                     "text": resp_body},
                         "redirectURL": "", "headersSize": -1, "bodySize": len(resp_body)},
            "cache": {}, "timings": {"send": 0, "wait": f.get("duration_ms") or 0, "receive": 0},
            "_flow_id": f.get("id"), "_error": f.get("error") or "",
            "_redactions": f.get("redactions"),
        })
    return {"log": {"version": "1.2", "creator": {"name": "pry", "version": "mitm"},
                    "comment": f"session {session_id}", "entries": entries}}


def register(mcp, ctx: Context) -> None:
    """Register the ``mitm_manage`` tool on *mcp*, using *ctx* for state."""

    @mcp.tool(annotations=READONLY_FALSE, output_schema=None)
    async def mitm_manage(action: Annotated[str, Field(
                              json_schema_extra={"enum": MITM_ACTIONS})],
                          scope_domains: list[str] | None = None,
                          ttl_s: int = 1800,
                          block_quic: bool = True,
                          proxy_host: str = "",
                          proxy_port: int = 0,
                          purge: bool = False,
                          session_id: str = "",
                          host: str = "",
                          status: str = "",
                          since_seq: int = 0,
                          id: int = 0,
                          reveal: list[str] | None = None,
                          limit: int = 64,
                          offset: int = 0,
                          cursor: str = "",
                          fields: list[str] | None = None,
                          filter: str = "",
                          summary: bool = False,
                          verbosity: str = "normal",
                          name: str = "") -> str:
        """System-root-trust HTTPS interception of a lab VM (kernel view).
        ``start`` (ACTUATOR; needs security.allow_mitm + machine trust 'lab',
        no force) arms a temporary, name-constrained root CA + system proxy
        for ``scope_domains`` only; ``stop`` removes everything and verifies
        (residue=[] = clean); ``renew`` extends the TTL; ``audit``/``purge``
        report/sweep leftovers; ``flows``/``flow``/``har`` read captured
        traffic with secrets redacted unless ``reveal=[headers|cookies|query|
        body|all]`` (logged). Per-verb help: ``mitm_manage(action='actions')``."""
        args = {"action": action, "name": name, "session_id": session_id,
                "scope_domains": scope_domains or [], "ttl_s": ttl_s,
                "reveal": list(reveal or []), "id": id, "purge": purge}

        async def run() -> Any:
            if action not in MITM_ACTIONS:
                return _unknown_action("mitm_manage", action, MITM_ACTIONS, _MITM_ACTION_HELP)
            if action == "actions":
                return _actions_help("mitm_manage", _MITM_ACTION_HELP)
            verb = verbosity if verbosity in ("compact", "normal", "full") else "normal"
            mgr = _mgr(ctx)

            # ---- local, read-only verbs (no target needed) --------------------
            if action in ("flows", "flow", "har"):
                return await _read_flows(mgr, action, verb)

            # ---- target verbs: kernel view, machine identity -------------------
            n = (name or "").strip().lower()
            if n.endswith(".user") or n == "user":
                return _j(_refused("bad_arg", "mitm_manage drives the target through the kernel "
                                   "agent; use the '.kernel' view (or a bare machine name)"))
            view = ctx.session.resolve_view_name(name)
            if view.lower().endswith(".user"):
                return _j(_refused("bad_arg", "mitm_manage needs the machine's kernel view; "
                                   "connect it with target_manage(action='connect')"))
            machine = ctx.session.machine_of(view)
            c = ctx.session.require_client(name)
            from ...mitm.target import TargetDriver
            driver = TargetDriver(c)

            if action in ("start", "renew"):
                refusal = _gate_start(ctx, machine)
                if refusal is not None:
                    return _j(refusal)

            # first contact per process: tear down anything this process doesn't own
            done = ctx._mitm_reconciled        # type: ignore[attr-defined]
            if machine not in done and action != "stop":
                rec = await mgr.reconcile(machine=machine, driver=driver)
                if rec.get("action") != "audit_failed":
                    done.add(machine)
                if rec.get("action") in ("swept_orphan", "retry_teardown"):
                    args["reconcile"] = rec.get("action")

            if action == "start":
                if not scope_domains:
                    return _j(_refused("bad_arg", "start: scope_domains is required "
                                       "(the domains you are authorised to intercept)"))
                out = await mgr.start(machine=machine, driver=driver, target_ip=c.host,
                                      scope_domains=list(scope_domains), ttl_s=int(ttl_s),
                                      block_quic=bool(block_quic), proxy_host=proxy_host,
                                      proxy_port=int(proxy_port or 0), name=name)
                return _j(out)
            if action == "status":
                return _j(await mgr.status(machine=machine, driver=driver))
            if action == "renew":
                return _j(await mgr.renew(machine=machine, ttl_s=int(ttl_s), driver=driver))
            if action == "stop":
                return _j(await mgr.stop(machine=machine, driver=driver))
            if action == "audit":
                return _j(await mgr.audit(machine=machine, driver=driver, purge=bool(purge)))
            if action == "purge":
                out = await mgr.audit(machine=machine, driver=driver, purge=True)
                out["local"] = mgr.sweep_local()
                return _j(out)
            return _unknown_action("mitm_manage", action, MITM_ACTIONS, _MITM_ACTION_HELP)

        async def _read_flows(mgr, act: str, verb: str) -> Any:
            from ...mitm.redact import normalize_reveal, redact_flow
            try:
                cats = normalize_reveal(reveal, allow_reveal=bool(
                    getattr(ctx.cfg.mitm, "allow_reveal", True)))
            except ValueError as e:
                return _j(_refused("bad_arg", str(e)))
            except PermissionError as e:
                return _j(_refused("not_allowed", str(e)))
            got = mgr.store_for(session_id, machine="")
            if got is None:
                return _j(_refused("not_found", "no mitm session with captured flows "
                                   "(start one, or pass session_id=)"))
            sid, store = got
            try:
                if act == "flow":
                    if not int(id or 0):
                        return _j(_refused("bad_arg", "flow: id= is required"))
                    row = store.get(int(id))
                    if row is None:
                        return _j(_refused("not_found", f"no flow {id} in session {sid}"))
                    rows = [row]
                else:
                    st: Any = status
                    if isinstance(st, str) and st.isdigit():
                        st = int(st)
                    which = {"host": host or None, "status": st or None,
                             "since_seq": int(since_seq or 0)}
                    if act == "flows":
                        page = await _flow_page(
                            store, which, lambda r: redact_flow(r, cats), verbosity=verb,
                            start=_page_offset(offset, cursor), filter=filter,
                            size=_resolve_limit("mitm_manage", "flows", limit, default_limit=64,
                                                global_cap=ctx.cfg.mcp_max_items()))
                        rows = page.rows
                    else:
                        rows = store.list(session_id=None, limit=min(int(limit or 64), 1000),
                                          offset=0, **which)
                        total = store.count(**which)
            finally:
                if sid not in getattr(mgr, "_stores", {}):
                    try:
                        store.close()
                    except Exception:  # noqa: BLE001
                        pass
            if cats:
                _ledger_event(ctx, ctx.ledger, "mitm_reveal",
                              {"session_id": sid, "action": act,
                               "flow_ids": [r.get("id") for r in rows][:200],
                               "categories": sorted(cats)})
            if act == "flows":
                env = _list_envelope(
                    rows, tool="mitm_manage", action="flows",
                    limit=len(rows) or 1, offset=0, fields=fields or (),
                    summary=summary, global_cap=ctx.cfg.mcp_max_items(),
                    extras={"session_id": sid, "revealed": sorted(cats),
                            "last_seq": page.last_seq or int(since_seq or 0)},
                    warnings=list(page.unsearched.values()))
                # The rows are one page already: say what they are a page of.
                more = page.start + len(rows) < page.total
                env["summary"].update(item_total=page.total, truncated=more or bool(
                    summary and page.total))
                env["summary"].pop("next_cursor", None)
                if more and not summary:
                    env["summary"]["next_cursor"] = f"offset:{page.start + len(rows)}"
                env["coverage"] = _looked("event-window", *page.unsearched)
                return env
            red = [redact_flow(r, cats) for r in rows]
            if act == "har":
                doc = _har(red, sid)
                doc["log"]["_revealed"] = sorted(cats)
                # HAR keeps unknown "_" keys, so the file says what it lacks.
                doc["log"].update(_flows_exported=len(rows), _flows_total=total)
                doc["coverage"] = _looked("event-window", len(rows) < total and "limit")
                if len(rows) < total:
                    doc["warnings"] = [
                        f"{total - len(rows)} of {total} flows are not in this export: raise "
                        f"limit= (at most 1000) or continue with since_seq={rows[-1]['id']}"]
                return _j(doc)
            out = _flow_row(red[0], "full")
            out.update(ok=True, revealed=sorted(cats))
            return _j(out)

        return await _guard(ctx, "mitm_manage", action, args, run)
