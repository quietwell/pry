"""Network tool registration for the pry MCP server.

``net_manage`` — IPHLPAPI snapshot + reverse-DNS LRU + service-tag
resolver, plus a ``SetTcpEntry(MIB_TCP_STATE_DELETE_TCB)`` kill verb.
Umagent-only: the SI netlist.c surface is a pure IPHLPAPI call, and
``SetTcpEntry`` is a user-mode API. The ``.kernel`` suffix on
``name=`` is rejected with ``kind='bad_arg'`` before any gRPC fires.

``kill`` is an ACTUATOR: double-gated by
``security.allow_kill_connection`` (default false) + the standard
``_check_actuator_trust`` path via the capability registry.

``trace`` is a convenience over the ETW session verbs (start / pull /
stop) for DNS queries, per-PID connections and plaintext HTTP bodies.
It is ETW-based (driver-free) and umagent-only like the rest of this tool.
"""

from __future__ import annotations

import base64

from .._coverage import coverage as _coverage
from .._coverage import looked as _looked
from .._envelope.paging import page_offset as _page_offset
from .common import *  # noqa: F401,F403 — closures rely on module-scope helpers
from .context import Context

# More services or connections than a Windows machine has; a cap only so that
# a broken agent cannot answer without end.
_ALL_ROWS = 20000

NET_ACTIONS = ["list", "interfaces", "stats", "trace", "kill", "actions"]


_NET_ACTION_HELP = {
    "actions": {"one_liner": "this list — per-verb help",
                "key_args": "none",
                "example": "net_manage(action='actions')"},
    "list": {
        "one_liner": ("TCP+UDP (v4+v6) snapshot — PID / process / "
                      "service-tag / owning-module decorated; umagent "
                      "view only"),
        "key_args": ("families, protos, states, pid, include_loopback, "
                     "resolve_hostnames, include_services, limit"),
        "example": ("net_manage(action='list', protos=['tcp'], "
                    "states=['ESTABLISHED'], limit=64)"),
    },
    "interfaces": {
        "one_liner": "GetAdaptersAddresses projection",
        "key_args": "include_down",
        "example": "net_manage(action='interfaces')",
    },
    "stats": {
        "one_liner": "netstat -s equivalent per-protocol counters",
        "key_args": "families, protos",
        "example": "net_manage(action='stats', protos=['tcp'])",
    },
    "trace": {
        "one_liner": ("ETW-based network trace (umagent only): start / pull "
                      "/ stop a private ETW session over DNS, per-PID "
                      "connections and plaintext HTTP bodies"),
        "key_args": ("trace_op, trace_session, bundles, since_seq, "
                     "pid, limit"),
        "example": ("net_manage(action='trace', trace_op='start', "
                    "bundles=['dns','http'])"),
    },
    "kill": {
        "one_liner": ("SetTcpEntry(MIB_TCP_STATE_DELETE_TCB) — ACTUATOR, "
                      "gated by security.allow_kill_connection"),
        "key_args": "local, remote, state_hint",
        "example": ("net_manage(action='kill', "
                    "local='10.0.0.5:49231', remote='93.184.216.34:443')"),
    },
}


# ETW provider bundles for the trace verb. Friendly names resolve through
# agent/src/etw/etw_registry.cpp; manifest providers need on-target
# verification (event_manage etw_providers).
_NET_TRACE_BUNDLES = {
    "dns":  ["dns_client"],
    "net":  ["kernel_network"],
    "http": ["wininet", "wininet_capture", "webio", "winhttp"],
}
_NET_TRACE_DEFAULT_SESSION = "pry-net-trace"


# States that _apply_rows uses for simple server-side filtering before
# the envelope's filter engine runs. Any TCP state the agent returns is
# a plain string; this is just a case-folded containment set.
_TCP_STATE_NAMES = {
    "CLOSED", "LISTENING", "LISTEN", "SYN_SENT", "SYN_RCVD",
    "ESTABLISHED", "FIN_WAIT_1", "FIN_WAIT_2", "CLOSE_WAIT",
    "CLOSING", "LAST_ACK", "TIME_WAIT", "DELETE_TCB",
}


def _net_trace_row(e: dict) -> dict:
    """Best-effort projection of one ETW event dict into a trace row.

    Never raises on missing keys: absent fields come back as 0 / ''. A
    body field is base64-decoded when it really is base64; otherwise the
    raw text is kept."""
    f = e.get("fields") or {}
    body = ""
    for k in ("Payload", "Data", "Body"):   # best-effort body field names
        if k in f:
            try:
                body = base64.b64decode(f[k], validate=True).decode(
                    "latin-1", "replace")
            except Exception:
                body = f[k]
            break
    return {
        "seq": int(e.get("seq", 0) or 0),
        "ts_100ns": int(e.get("ts_100ns", 0) or 0),
        "pid": int(e.get("pid", 0) or 0),
        "kind": e.get("kind", ""),
        "event_id": int(e.get("event_id", 0) or 0),
        # common normalized columns, best-effort:
        "query": f.get("QueryName", "") or f.get("Name", ""),
        "remote": f.get("RemoteAddress", "") or f.get("DestinationAddress", ""),
        "url": f.get("URL", "") or f.get("Url", ""),
        "body": body,
        "fields": f,
    }


def _is_kernel_name(name: str) -> bool:
    """``.kernel`` suffix on ``name=`` means "pin to the driver view".
    net_manage is umagent-only — reject explicit kernel pins with a
    clear hint (see ``_kernel_pin_can_route`` for the fix-05 escape)."""
    n = (name or "").strip().lower()
    return n.endswith(".kernel") or n == "kernel"


def _kernel_pin_can_route(ctx, name: str) -> bool:
    """Thin alias for the shared helper in ``_runtime/driver_gate``.

    This check lived in three copies (``svc``/``tls``/``net``); the
    driver preflight needs the same answer, so the implementation moved
    to ``driver_gate.can_route_to_sibling``. Kept as a name here because
    the call sites and their comments reference it.
    """
    from ._runtime.driver_gate import can_route_to_sibling
    return can_route_to_sibling(ctx, name)


def _user_view_name(ctx, name: str) -> str:
    """The view an umagent-only surface means by *name*: omitted or a bare
    machine selects that machine's .user view, as svc_manage does, rather
    than its default (kernel) view. An explicit view is left alone.
    Shared with ``tls``."""
    n = (name or "").strip()
    if not n:
        return "user"
    if "." in n or n.lower() in ("user", "kernel") or n in ctx.session.clients:
        return name
    try:
        resolved = ctx.session.resolve_view_name(n)
    except Exception:  # noqa: BLE001 — require_client reports it
        return name
    if resolved == n:              # not a machine
        return name
    return f"{ctx.session.machine_of(resolved)}.user"


def _list_row(r: dict, *, verbosity: str) -> dict:
    """Project one gRPC row into the per-verbosity shape.

    compact : proto, family, pid, process, state, local, remote,
              service_tag, remote_host
    normal  : + create_time_ms, owning_module_names, offload
    full    : + scope_id_local, scope_id_remote
    """
    base = {
        "proto": r.get("proto", ""),
        "family": r.get("family", ""),
        "pid": int(r.get("pid", 0) or 0),
        "process": r.get("process", ""),
        "state": r.get("state", ""),
        "local": r.get("local", ""),
        "remote": r.get("remote", ""),
        "service_tag": r.get("service_tag", ""),
        "remote_host": r.get("remote_host", ""),
    }
    if verbosity == "compact":
        return base
    base["create_time_ms"] = int(r.get("create_time_ms", 0) or 0)
    base["offload"] = r.get("offload", "")
    base["owning_module_names"] = list(r.get("owning_module_names") or [])
    if verbosity == "normal":
        return base
    # full
    base["scope_id_local"] = int(r.get("scope_id_local", 0) or 0)
    base["scope_id_remote"] = int(r.get("scope_id_remote", 0) or 0)
    return base


def register(mcp, ctx: Context) -> None:
    """Register the ``net_manage`` tool on *mcp*, using *ctx* for state."""

    @mcp.tool(annotations=READONLY_FALSE, output_schema=None)
    async def net_manage(action: Annotated[str, Field(
                              json_schema_extra={"enum": NET_ACTIONS})],
                         families: list[str] | None = None,
                         protos: list[str] | None = None,
                         states: list[str] | None = None,
                         pid: int = 0,
                         include_loopback: bool = False,
                         include_services: bool = True,
                         resolve_hostnames: bool = False,
                         module_resolve: bool = False,
                         local: str = "",
                         remote: str = "",
                         state_hint: str = "ESTABLISHED",
                         include_down: bool = False,
                         limit: int = 64,
                         offset: int = 0,
                         cursor: str = "",
                         fields: list[str] | None = None,
                         filter: str = "",
                         summary: bool = False,
                         verbosity: str = "normal",
                         trace_op: str = "pull",
                         trace_session: str = "",
                         since_seq: int = 0,
                         bundles: list[str] | None = None,
                         name: str = "") -> str:
        """Network inventory + actuator. ``list`` returns TCP+UDP (v4+v6)
        snapshot rows with PID / process / service-tag / optional
        reverse-DNS decoration. ``kill`` tears down a TCP flow via
        SetTcpEntry — gated by security.allow_kill_connection. The whole
        tool is umagent-only; a ``.kernel`` ``name=`` suffix is rejected.
        Per-verb help: ``net_manage(action='actions')``."""
        args = {"action": action, "name": name, "pid": pid,
                "local": local, "remote": remote}

        async def run() -> Any:
            if action not in NET_ACTIONS:
                return _unknown_action("net_manage", action,
                                        NET_ACTIONS, _NET_ACTION_HELP)
            if action == "actions":
                return _actions_help("net_manage", _NET_ACTION_HELP)
            # .user-only enforcement. Explicit .kernel pin fails fast
            # with a clear hint — unless the machine's .user view is
            # connected and routing.auto_fallback is on, in which case
            # the call is dispatched and the client-level UNIMPLEMENTED
            # fallback reroutes it (the envelope reports routed_via).
            # An empty name resolves to the focus machine's default
            # view below.
            route_pin = _is_kernel_name(name) and \
                _kernel_pin_can_route(ctx, name)
            if _is_kernel_name(name) and not route_pin:
                return _j({
                    "ok": False, "kind": "bad_arg",
                    "error": ("net_manage is umagent-only — IPHLPAPI + "
                              "SetTcpEntry are user-mode APIs"),
                    "hint": ("drop the '.kernel' suffix on name= (or "
                             "pass name='<machine>.user'); "
                             "target_manage(action='connect', "
                             "name='<machine>.user') if the view is not "
                             "yet connected"),
                })
            # Resolve the view; if it still ends in .kernel after
            # focus resolution (defaulted machine with no .user), we
            # want the same error rather than a surprise agent call.
            # fix-05: a routable explicit .kernel pin (route_pin) passes
            # through — bare / .user names keep this refusal.
            view = _user_view_name(ctx, name)
            try:
                resolved = ctx.session.resolve_view_name(view)
            except Exception:
                resolved = view
            missing = (resolved.endswith(".user")
                       and resolved not in ctx.session.clients)
            if missing or (_is_kernel_name(resolved) and not route_pin):
                return _j({
                    "ok": False, "kind": "no_target",
                    "error": ("net_manage: no .user view connected on "
                              f"machine {resolved!r} — this surface is "
                              "umagent-only"),
                    "hint": ("connect umagent via "
                             "target_manage(action='connect', "
                             f"name='{resolved.rsplit('.', 1)[0]}.user')"),
                })
            c = ctx.session.require_client(view)
            if resolved in getattr(ctx.session, "clients", {}):
                args["name"] = resolved     # stamp the view that answered

            if action == "list":
                if limit == 0:
                    return _j({
                        "ok": False, "kind": "bad_arg",
                        "error": "list: limit=0 is refused — pass a "
                                 "positive cap or omit the arg to get "
                                 "the default 64",
                    })
                # The agent stops at the limit it is given; see svc.py. Host
                # name lookups are per row and may take seconds each, so with
                # them only the caller's page is read.
                want = _ALL_ROWS
                if resolve_hostnames:   # one row more shows if there is a next page
                    want = int(limit or 64) + _page_offset(offset, cursor) + 1
                res = await c.net_list(
                    families=families, protos=protos, states=states,
                    pid=int(pid or 0),
                    include_loopback=bool(include_loopback),
                    module_resolve=bool(module_resolve),
                    include_services=bool(include_services),
                    resolve_hostnames=bool(resolve_hostnames),
                    limit=want,
                )
                if not res.get("ok"):
                    return _j(res)
                verb = verbosity if verbosity in ("compact", "normal", "full") \
                       else "normal"
                items = [_list_row(r, verbosity=verb)
                          for r in res.get("items", [])]
                env = _list_envelope(
                    items, tool="net_manage", action="list",
                    limit=limit, offset=offset, cursor=cursor,
                    fields=fields or (), filter=filter,
                    summary=summary,
                    global_cap=ctx.cfg.mcp_max_items(),
                    extras={
                        "truncated_agent": bool(res.get("truncated")),
                        "dns_cache_hits": int(res.get("dns_cache_hits", 0)),
                        "dns_cache_misses": int(res.get("dns_cache_misses", 0)),
                        "dns_cache_size": int(res.get("dns_cache_size", 0)),
                    },
                    warnings=([
                        f"only the first {want} connections were read, so a "
                        "missing one may still exist. Narrow the list on the "
                        "machine with pid=, protos=, families= or states="
                        + (", raise limit=, or leave out resolve_hostnames"
                           if resolve_hostnames else "")]
                        if res.get("truncated") else ()),
                )
                env["coverage"] = _looked(
                    "enumeration", res.get("truncated") and "agent_row_cap")
                return env

            if action == "interfaces":
                res = await c.net_interfaces(include_down=bool(include_down))
                if not res.get("ok"):
                    return _j(res)
                env = _list_envelope(
                    res.get("items", []),
                    tool="net_manage", action="interfaces",
                    limit=limit, offset=offset, cursor=cursor,
                    fields=fields or (), filter=filter, summary=summary,
                    global_cap=ctx.cfg.mcp_max_items(),
                )
                env["coverage"] = _coverage("enumeration", "complete")
                return env

            if action == "stats":
                res = await c.net_stats(families=families, protos=protos)
                if not res.get("ok"):
                    return _j(res)
                env = _list_envelope(
                    res.get("counters", []),
                    tool="net_manage", action="stats",
                    limit=0, offset=0, cursor="",
                    fields=fields or (), filter=filter, summary=summary,
                    global_cap=ctx.cfg.mcp_max_items(),
                )
                env["coverage"] = _coverage("enumeration", "complete")
                return env

            if action == "trace":
                session = trace_session or _NET_TRACE_DEFAULT_SESSION
                op = (trace_op or "pull").lower()
                sel = bundles or ["dns", "net", "http"]
                providers = []
                for b in sel:
                    providers.extend(_NET_TRACE_BUNDLES.get(b, []))
                providers = list(dict.fromkeys(providers))
                if op == "start":
                    res = await c.etw_start(session, providers)
                    return _j(res)
                if op == "stop":
                    res = await c.etw_stop(session)
                    return _j(res)
                if op == "pull":
                    res = await c.etw_tail(session, since_seq=int(since_seq),
                                           limit=int(limit or 64))
                    if not res.get("ok"):
                        return _j(res)
                    rows = [_net_trace_row(e) for e in res.get("events", [])]
                    if int(pid or 0):
                        rows = [r for r in rows if r.get("pid") == int(pid)]
                    env = _list_envelope(
                        rows, tool="net_manage", action="trace",
                        limit=limit, offset=offset, cursor=cursor,
                        fields=fields or (), filter=filter, summary=summary,
                        global_cap=ctx.cfg.mcp_max_items(),
                        extras={"last_seq": int(res.get("last_seq", 0)),
                                "dropped": int(res.get("dropped", 0)),
                                "session": session},
                    )
                    env["coverage"] = _looked(
                        "event-window",
                        res.get("dropped") and "events_dropped",
                        len(res.get("events", [])) >= int(limit or 64)
                        and "more_events_waiting")
                    return env
                return _j({"ok": False, "kind": "bad_arg",
                           "error": "trace: trace_op must be start|pull|stop"})

            if action == "kill":
                # Orchestrator-side primary gate. _check_actuator_trust
                # (fired by _guard before run() resolves) covers the
                # machine-trust leg; this flag is the "do you even want
                # this surface" switch.
                if not getattr(ctx.cfg.security, "allow_kill_connection",
                                False):
                    return _j({
                        "ok": False, "kind": "not_allowed",
                        "error": ("kill: disabled by "
                                  "security.allow_kill_connection"),
                        "hint": ("enable the flag only after confirming "
                                 "the target VM is one you may disrupt; "
                                 "SetTcpEntry(DELETE_TCB) is irreversible"),
                    })
                if not local or not remote:
                    return _j({
                        "ok": False, "kind": "bad_arg",
                        "error": ("kill: local= and remote= are required "
                                  "('ip:port' each)"),
                        "hint": ("net_manage(action='kill', "
                                 "local='10.0.0.5:49231', "
                                 "remote='93.184.216.34:443')"),
                    })
                res = await c.net_kill(local=local, remote=remote,
                                        state_hint=state_hint)
                return _j({
                    "ok": bool(res.get("ok")),
                    "kind": ("kill_failed" if not res.get("ok") else None),
                    "error": res.get("error", "") or "",
                    "killed": bool(res.get("killed", False)),
                    "local": local, "remote": remote,
                })

            return _unknown_action("net_manage", action,
                                    NET_ACTIONS, _NET_ACTION_HELP)

        return await _guard(ctx, "net_manage", action, args, run)
