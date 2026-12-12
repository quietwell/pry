"""Driver-state preflight + driver_load/unload status merge.

``_require_driver`` returns an error envelope dict when the kernel
driver isn't up; ``_merge_driver_state`` follows a driver_load /
driver_unload RPC with one ``status()`` probe and merges the result
into the response so callers don't need a second round-trip.
"""

from __future__ import annotations

from ..._error_enrich import enrich_error as _enrich_error
from . import capabilities as _caps


def can_route_to_sibling(ctx, name: str = "") -> bool:
    """Would the client-level ``auto_fallback`` reroute this call?

    An ``UNIMPLEMENTED`` response is already retried on the linked
    sibling view (``AgentClient._call``), with the detour reported as
    ``routed_via``. ``svc_manage`` / ``tls_manage`` / ``net_manage``
    each carried a private copy of this check; it lives here now so the
    driver preflight can use the same answer.

    This matters because the preflight refuses **before any RPC is
    issued**, so the reroute never sees the call. A preflight that
    refuses a call the transport layer would have satisfied is a
    regression dressed up as an error message.
    """
    try:
        c = ctx.session.clients.get(ctx.session.resolve_view_name(name))
        if c is None or getattr(c, "fallback", None) is None:
            return False
        if not bool(getattr(c, "auto_fallback", True)):
            return False
        return bool(getattr(getattr(ctx.cfg, "routing", None),
                            "auto_fallback", True))
    except Exception:  # noqa: BLE001 — a guard must never crash the call
        return False


def sibling_view(ctx, name: str = "", kind: str = "user") -> str:
    """The connected view of the same machine with view-kind *kind*, or
    ``""``. Used to name the retarget in a refusal."""
    try:
        view = ctx.session.resolve_view_name(name)
        machine = ctx.session.machine_of(view)
        for other in ctx.session.clients:
            if other == view:
                continue
            if (ctx.session.machine_of(other) == machine
                    and ctx.session.view_kind_of(other) == kind):
                return other
    except Exception:  # noqa: BLE001
        return ""
    return ""


def needs_driver(tool: str, action: str) -> bool:
    """Does ``(tool, action)`` need the driver, per the capability
    registry? Unknown pairs answer False — the preflight must not
    invent a requirement for a verb nobody classified."""
    cap = _caps.canonical(tool, action)
    return bool(cap is not None and cap.needs_driver)


async def _merge_driver_state(ctx, result: dict, verb: str,
                              view: str = "") -> dict:
    """after driver_load / driver_unload, follow up with one status()
    probe and merge driver_state / driver_present / driver_version into the
    response envelope so callers don't need a second round-trip to know
    whether the SCM operation actually took effect.

    The status probe is best-effort: if it fails we still return the RPC's
    result unchanged. Failures at this layer would just mean an extra
    status call for the caller — we don't want to mask the load/unload
    result behind a status-probe error.
    """
    if not isinstance(result, dict):
        return result
    try:
        client = ctx.session.require_client(view)
    except Exception:
        return result
    try:
        st = await client.status()
    except Exception as exc:
        result.setdefault("driver_state_probe_error", f"{type(exc).__name__}: {exc}")
        return result
    driver_state = st.get("driver_state")
    if driver_state is not None:
        result.setdefault("driver_state", driver_state)
    ds_upper = str(driver_state or "").upper()
    driver_present = ds_upper in ("LOADED", "DRIVER_SERVICE", "DRIVER_MANUAL_MAPPED",
                                   "SERVICE", "MANUAL_MAPPED")
    result.setdefault("driver_present", driver_present)
    if "driver_version" in st:
        result.setdefault("driver_version", st.get("driver_version"))
    if "service_state" in st:
        result.setdefault("service_state", st.get("service_state"))
    result.setdefault("verb", verb)
    return result


async def _require_driver(ctx, tool: str, action: str,
                          name: str = "", *,
                          load_driver: bool = False,
                          allow_sibling_route: bool = True
                          ) -> dict | None:
    """Preflight check for actions that need the kernel driver loaded.

    Returns an error envelope dict (to be _j()'d and returned) if the driver
    isn't up; returns None to signal "OK to proceed". Every driver-dependent
    action calls this as its first line so the LLM gets a clean, actionable
    error instead of a deep gRPC failure.

    Two refinements keep the preflight from being worse than no
    preflight:

    * ``allow_sibling_route`` (default on) lets the call through when the
      capability is also served by the driver-free user view AND the
      client-level ``auto_fallback`` would reroute an ``UNIMPLEMENTED``
      there. Refusing a call the transport layer would have satisfied is
      a regression dressed up as an error message.
    * ``load_driver`` (or ``routing.auto_driver_load``) loads the driver
      and lets the verb proceed, reporting the attempt. On failure the
      ORIGINAL ``driver_absent`` error is returned with the load result
      nested under ``driver_autoload`` — the caller asked for the verb,
      not for the load.
    """
    try:
        c = ctx.session.require_client(name) if name else ctx.session.require_client()
    except Exception as exc:
        return {"ok": False, **_enrich_error(tool, action, f"no target connected: {exc}"),
                "kind": "no_target",
                "hint": "run target_manage(action='connect') first"}
    try:
        st = await c.status()
    except Exception as exc:
        return {"ok": False, **_enrich_error(tool, action, str(exc)),
                "kind": "status_probe_failed",
                "hint": "check target_manage(action='status')"}
    ds = str(st.get("driver_state", ""))
    # driver_state is a string on the LLM side; the driver-absent
    # envelope wraps each flag as {value, confidence, source}. Accept both
    # legacy scalars and the new envelope shape.
    if ds and ds not in ("loaded", "DRIVER_SERVICE", "DRIVER_MANUAL_MAPPED"):
        driver_present = bool(st.get("driver_present", False))
        if not driver_present:
            # The sibling view first, the driver second: it is the
            # cheaper and less invasive answer, and on a box where
            # policy forbids the driver it is the only one.
            cap = _caps.canonical(tool, action)
            sib = ""
            if cap is not None and "user" in cap.views:
                sib = sibling_view(ctx, name, kind="user")
            env = {"ok": False,
                   "error": f"{tool} {action}: driver not loaded on target (state={ds!r})",
                   "kind": "driver_absent",
                   "tool": tool, "action": action}
            # Would auto_fallback have satisfied this anyway? Then do
            # not refuse: let the RPC be issued so the reroute fires and
            # the envelope reports routed_via.
            if (allow_sibling_route and sib
                    and can_route_to_sibling(ctx, name)):
                return None
            autoload = await try_autoload_driver(
                ctx, tool, action, name=name, explicit=bool(load_driver))
            if autoload is not None:
                if autoload.get("ok"):
                    return None          # driver is up; run the verb
                env["driver_autoload"] = autoload
            if sib:
                env["sibling_view"] = sib
                env["hint"] = (
                    "this verb is also served by the driver-free user "
                    f"view — retry with name={sib!r}; or load the driver "
                    "with target_manage(action='driver_load')")
            else:
                env["hint"] = (
                    "run target_manage(action='driver_load') and retry; "
                    "check target_manage(action='status') to confirm "
                    "driver_state == 'loaded'. "
                    "target_manage(action='capabilities') says up front "
                    "which verbs this view can serve")
            return env
    return None


__all__ = [
    "_merge_driver_state",
    "_require_driver",
    "can_route_to_sibling",
    "needs_driver",
    "sibling_view",
    "try_autoload_driver",
]


async def try_autoload_driver(ctx, tool: str, action: str, *,
                              name: str = "", explicit: bool = False,
                              ) -> dict | None:
    """Load the driver and report what happened, or ``None`` when
    auto-load is not permitted for this call.

    ``driver_load`` is documented as destructive and permission-gated, so
    this never fires unless the operator asked for it: either
    ``routing.auto_driver_load`` is on, or the call passed
    ``load_driver=true`` (*explicit*). The machine's
    ``security.min_trust_actuator`` gate still applies — auto-load must
    not become a way around a trust refusal — and it is attempted at most
    once per call.

    The returned block goes on the response as ``driver_autoload``. On
    failure the CALLER must still return its original ``driver_absent``
    error with this nested inside: the caller asked for the verb, not for
    the load.
    """
    allowed = bool(explicit) or bool(getattr(
        getattr(ctx.cfg, "routing", None), "auto_driver_load", False))
    if not allowed:
        return None
    import time as _time
    t0 = _time.monotonic()
    try:
        from ..target import driver as _drv
        res = await _drv.do_driver_load(ctx, name=name, method="service",
                                        verbose=False)
    except Exception as exc:  # noqa: BLE001 — a failed load is reportable
        return {"attempted": True, "ok": False,
                "error": f"{type(exc).__name__}: {exc}",
                "elapsed_ms": int((_time.monotonic() - t0) * 1000)}
    body = res
    if isinstance(res, str):
        import json as _json
        try:
            body = _json.loads(res)
        except ValueError:
            body = {"ok": False, "error": res[:400]}
    ok = bool(isinstance(body, dict) and body.get("ok"))
    out = {"attempted": True, "ok": ok,
           "elapsed_ms": int((_time.monotonic() - t0) * 1000)}
    if isinstance(body, dict):
        for k in ("driver_state", "driver_present", "driver_version",
                  "method", "kind", "error", "hint"):
            if k in body:
                out[k] = body[k]
    return out
