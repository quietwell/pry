"""``target_manage(action='capabilities')`` — what each connected view
can actually serve, and why not when it cannot.

The capability registry already knows which verbs are kernel-only,
user-only or view-independent, and ``tool_index`` already prints that.
What it does not know is **runtime truth**: the connected agent's build,
whether the driver is loaded, whether the driver ABI matches, and which
optional services that agent advertises through ``StatusResponse``'s
feature-version fields. A verb declared for both views still fails with
gRPC ``UNIMPLEMENTED`` when the handler landed in a later agent.

So this joins the static declaration against one cached ``status()`` per
view — no probing, no per-verb RPC — and reports, per verb:

* ``available: true`` with ``reason: null``; or
* ``available: false`` with a closed-vocabulary ``reason`` and a
  ``detail`` naming the concrete blocker, plus ``sibling_view`` when
  another connected view of the same machine CAN serve it.

``sibling_view`` is the field that turns "view does not implement X" from
a dead end into a retarget. It is the same reasoning
``agent_client._errors.unimplemented_hint`` already does for an
UNIMPLEMENTED response — surfaced *before* the call instead of after it.

Verbs with no registry entry are reported as ``unclassified`` rather
than assumed available: claiming availability we have not established is
exactly the failure this action exists to prevent.
"""

from __future__ import annotations

from typing import Any

from ..common import *  # noqa: F401,F403 — closure helpers (_j, ...)
from .._runtime import capabilities as _caps

#: ``reason`` vocabulary. Closed, so a caller can branch on it.
REASONS = (
    "kernel_view_only",     # declared views={kernel}, this view is user
    "user_view_only",       # declared views={user}, this view is kernel
    "driver_absent",        # needs_driver and no driver is loaded
    "driver_abi_mismatch",  # driver loaded but ABI != agent ABI
    "feature_version",      # agent does not advertise the service
    "gate_disabled",        # a config gate is off
    "trust_too_low",        # machine trust below min_trust_actuator
    "not_implemented",      # registry says the handler does not exist
    "unclassified",         # no registry entry — availability unknown
)

#: Which ``StatusResponse`` feature-version field gates which capability.
#: Each entry is ``(tool, action) -> (status_field, minimum)``.
_FEATURE_GATES: dict[tuple[str, str], tuple[str, int]] = {
    ("memory_manage", "heap_attrib"): ("memory_heap_attrib_version", 1),
    ("memory_manage", "value_scan"): ("scan_service_version", 1),
    ("memory_manage", "scan_start"): ("scan_service_version", 1),
    ("memory_manage", "pointer_map"): ("pointer_map_version", 1),
    ("memory_manage", "dissect"): ("dissect_version", 1),
    ("memory_manage", "inject"): ("inject_version", 1),
    ("dump_manage", "arm_crash_dumps"): ("crash_capture_version", 0),
    ("dump_manage", "disarm_crash_dumps"): ("crash_capture_version", 0),
    ("dump_manage", "collect_crash"): ("crash_capture_version", 0),
}

#: Feature-version fields worth echoing per view, with the short name
#: used in the response.
_FEATURE_FIELDS = (
    ("scan_service_version", "scan_service"),
    ("pointer_map_version", "pointer_map"),
    ("dissect_version", "dissect"),
    ("memory_heap_attrib_version", "memory_heap_attrib"),
    ("inject_version", "inject"),
    ("crash_capture_version", "crash_capture"),
)

_DRIVER_LOADED = frozenset({
    "loaded", "DRIVER_SERVICE", "DRIVER_MANUAL_MAPPED",
    "SERVICE", "MANUAL_MAPPED",
})

_TRUST_ORDER = ("untrusted", "semi_trusted", "trusted", "lab")


def _driver_is_loaded(status: dict[str, Any]) -> bool:
    ds = str(status.get("driver_state") or "")
    if ds in _DRIVER_LOADED:
        return True
    return bool(status.get("driver_present"))


def _trust_ok(trust: str, minimum: str) -> bool:
    """Is *trust* at or above *minimum*? Unknown values fail closed."""
    try:
        return _TRUST_ORDER.index(trust) >= _TRUST_ORDER.index(minimum)
    except ValueError:
        return False


def _gate_satisfied(gate: str | None, cfg, trust: str) -> tuple[bool, str]:
    """Evaluate a capability's gate. Returns ``(ok, detail)``."""
    if not gate:
        return True, ""
    if gate == "min_trust_actuator":
        minimum = str(getattr(getattr(cfg, "security", None),
                              "min_trust_actuator", "untrusted") or
                      "untrusted")
        if _trust_ok(trust, minimum):
            return True, ""
        return False, (f"machine trust {trust or '<unset>'!r} is below "
                       f"security.min_trust_actuator={minimum!r} — pass "
                       "force=true, or raise the machine's trust with "
                       "machines_manage(action='set', trust=...)")
    # "security.allow_function_call" style: a dotted config path.
    node: Any = cfg
    for part in gate.split("."):
        node = getattr(node, part, None)
        if node is None:
            break
    if node is None:
        return True, ""          # unknown gate: do not invent a refusal
    if bool(node):
        return True, ""
    return False, f"{gate}=false in the orchestrator config"


def _view_feature_versions(status: dict[str, Any]) -> dict[str, int]:
    out: dict[str, int] = {}
    for field, short in _FEATURE_FIELDS:
        out[short] = int(status.get(field) or 0)
    return out


def _classify(cap, *, kind: str, status: dict[str, Any], cfg,
              trust: str, siblings: dict[str, str],
              features: dict[str, int]) -> dict[str, Any]:
    """One capability against one connected view."""
    row: dict[str, Any] = {"tool": cap.tool, "action": cap.action}

    # View-independent verbs: no target at all.
    if not cap.views:
        row.update(available=True, reason=None, view_independent=True)
        return row

    if cap.deprecated:
        row.update(available=False, reason="not_implemented",
                   detail=f"deprecated in favour of {cap.deprecated}")
        return row
    if not cap.implemented:
        # The registry's own flag; most entries leave it False as a
        # historical default, so only trust an explicit deprecation
        # above and do not refuse purely on this.
        pass

    if kind not in cap.views:
        reason = ("kernel_view_only" if cap.views == frozenset({"kernel"})
                  else "user_view_only" if cap.views == frozenset({"user"})
                  else "not_implemented")
        row.update(available=False, reason=reason,
                   detail=(f"declared views={sorted(cap.views)}; this view "
                           f"is {kind!r}"))
        sib = siblings.get(next(iter(cap.views)) if len(cap.views) == 1
                           else "")
        if sib:
            row["sibling_view"] = sib
        return row

    if cap.needs_driver and not _driver_is_loaded(status):
        row.update(available=False, reason="driver_absent",
                   detail=(f"needs the pry driver; driver_state="
                           f"{status.get('driver_state')!r} — "
                           "target_manage(action='driver_load')"))
        return row
    if (cap.needs_driver and _driver_is_loaded(status)
            and status.get("driver_abi_ok") is False):
        row.update(available=False, reason="driver_abi_mismatch",
                   detail=(f"driver ABI {status.get('driver_abi_version')} "
                           f"!= agent ABI {status.get('agent_abi_version')}"
                           " — redeploy a matching pair"))
        return row

    gate_key = _FEATURE_GATES.get((cap.tool, cap.action))
    if gate_key:
        field, minimum = gate_key
        have = int(status.get(field) or 0)
        if have < minimum:
            row.update(available=False, reason="feature_version",
                       detail=(f"{field}={have} on this view, needs "
                               f">= {minimum} — redeploy a current agent "
                               "build"))
            other = [v for k, v in siblings.items() if v]
            if other:
                row["sibling_view"] = other[0]
            return row

    ok, detail = _gate_satisfied(cap.gate, cfg, trust)
    row["gate"] = cap.gate
    row["gate_satisfied"] = ok
    if not ok:
        row.update(available=False,
                   reason=("trust_too_low"
                           if cap.gate == "min_trust_actuator"
                           else "gate_disabled"),
                   detail=detail)
        return row

    row.update(available=True, reason=None)
    return row


async def do_capabilities(ctx, *, name: str = "", tool: str = "",
                          available_only: bool = False,
                          verbosity: str = "compact") -> str:
    """Build the per-view capability matrix."""
    sess = ctx.session
    views = list(sess.clients)
    if name:
        try:
            views = [sess.resolve_view_name(name)]
        except Exception as exc:  # noqa: BLE001 — surfaced as bad_arg
            return _j({"ok": False, "kind": "bad_arg",
                       "error": f"capabilities: {exc}"})
    if not views:
        return _j({"ok": False, "kind": "no_target",
                   "error": "capabilities: no view is connected",
                   "hint": "target_manage(action='connect') first; the "
                           "static declaration is in "
                           "target_manage(action='tool_index')"})

    want_tool = (tool or "").strip()
    caps = [c for c in _caps.all_capabilities()
            if not want_tool or c.tool == want_tool]
    if want_tool and not caps:
        return _j({"ok": False, "kind": "not_found",
                   "error": f"capabilities: no registry entry for tool "
                            f"{want_tool!r}",
                   "hint": "target_manage(action='tool_index') lists the "
                           "tools the registry covers"})

    # Registry coverage: verbs a tool advertises but the registry does
    # not describe. Reported, never assumed available.
    advertised = _advertised_actions()
    registered = {(c.tool, c.action) for c in _caps.all_capabilities()}
    unclassified = sorted(
        f"{t}.{a}" for (t, a) in advertised - registered
        if not want_tool or t == want_tool)

    out_views: dict[str, Any] = {}
    totals = {"total": 0, "available": 0}
    by_reason: dict[str, int] = {}

    for view in views:
        kind = sess.view_kind_of(view)
        machine = sess.machine_of(view)
        siblings = {
            sess.view_kind_of(v): v
            for v in sess.clients
            if v != view and sess.machine_of(v) == machine
        }
        client = sess.clients.get(view)
        status: dict[str, Any] = {}
        try:
            status = await client.status() if client is not None else {}
        except Exception as exc:  # noqa: BLE001 — a dead view still gets a row
            out_views[view] = {
                "ok": False, "kind": "status_probe_failed",
                "error": f"{type(exc).__name__}: {exc}",
                "hint": "target_manage(action='status') for this view",
            }
            continue
        trust = ""
        try:
            trust = str(ctx.registry.trust_for(machine) or "")
        except Exception:  # noqa: BLE001 — trust is advisory here
            trust = ""
        features = _view_feature_versions(status)

        rows: list[dict[str, Any]] = []
        for cap in caps:
            row = _classify(cap, kind=kind, status=status, cfg=ctx.cfg,
                            trust=trust, siblings=siblings,
                            features=features)
            totals["total"] += 1
            if row.get("available"):
                totals["available"] += 1
            else:
                r = str(row.get("reason") or "unknown")
                by_reason[r] = by_reason.get(r, 0) + 1
            if available_only and not row.get("available"):
                continue
            rows.append(row)

        entry: dict[str, Any] = {
            "machine": machine,
            "view_kind": kind,
            "agent_version": str(status.get("agent_version") or ""),
            "driver_state": str(status.get("driver_state") or ""),
            "driver_abi_ok": status.get("driver_abi_ok"),
            "trust": trust,
            "feature_versions": features,
            "capabilities": rows,
        }
        if siblings:
            entry["sibling_views"] = siblings
        out_views[view] = entry

    res: dict[str, Any] = {
        "ok": True,
        "views": out_views,
        "summary": {**totals, "by_reason": by_reason,
                    "reasons": list(REASONS)},
    }
    if unclassified:
        res["unclassified"] = unclassified
        res["unclassified_count"] = len(unclassified)
        res["unclassified_note"] = (
            "these verbs have no capability-registry entry, so this "
            "action cannot say whether a given view serves them — they "
            "are NOT counted as available. tool_index lists what the "
            "registry does cover.")
    return _j(res)


#: Tool-module name -> MCP tool name. The action-enum ATTRIBUTE names do
#: not track the tool name (``EMU_ACTIONS`` in ``emulate.py`` is
#: ``emulate_manage``; ``VALUE_MANAGE_ACTIONS`` is ``value_manage``, not
#: ``value_manage_manage``), so the module is the reliable key. A module
#: absent from this map is simply not counted — coverage is advisory and
#: must never guess a tool name.
_MODULE_TOOL: dict[str, str] = {
    "bin": "bin_manage", "bp": "bp_manage", "cpu": "cpu_manage",
    "debug": "debug_manage", "desktop": "desktop_manage",
    "device": "device_manage", "dump": "dump_manage",
    "emulate": "emulate_manage", "events": "event_manage",
    "exec_": "exec_manage", "files": "file_manage",
    "ghidra": "ghidra_manage", "ida": "ida_manage",
    "kernel": "kernel_manage", "knowledge": "knowledge_manage",
    "machines": "machines_manage", "memory": "memory_manage",
    "mitm": "mitm_manage", "module": "module_manage", "net": "net_manage",
    "object": "object_manage", "process": "process_manage",
    "reconstruct": "reconstruct_manage", "reg": "reg_manage",
    "scripts": "script_manage", "selfprot": "selfprot_manage",
    "svc": "svc_manage", "symbols": "symbols_manage",
    "target": "target_manage", "thread": "thread_manage",
    "tls": "tls_manage", "token": "token_manage", "trace": "trace_manage",
    "value": "value_manage", "watchdog": "watchdog_manage",
}


def _advertised_actions() -> set[tuple[str, str]]:
    """Every ``(tool, action)`` the live tool modules advertise.

    Read off each tool module's action enum — the same source callers
    actually reach through the MCP schema — so registry coverage is
    measured against reality rather than a second hand-written list.
    """
    import importlib
    import pkgutil

    out: set[tuple[str, str]] = set()
    try:
        from .. import __name__ as _pkg
        pkg = importlib.import_module(_pkg)
    except Exception:  # noqa: BLE001 — coverage is advisory
        return out
    for mod in pkgutil.iter_modules(pkg.__path__):
        tool = _MODULE_TOOL.get(mod.name)
        if not tool:
            continue
        try:
            m = importlib.import_module(f"{_pkg}.{mod.name}")
        except Exception:  # noqa: BLE001
            continue
        for attr in dir(m):
            if not attr.endswith("_ACTIONS"):
                continue
            val = getattr(m, attr, None)
            if not isinstance(val, (list, tuple)):
                continue
            for a in val:
                if isinstance(a, str) and a:
                    out.add((tool, a))
    return out


__all__ = ["REASONS", "do_capabilities"]
