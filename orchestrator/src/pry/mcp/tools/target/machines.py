"""``target_manage`` machine registry verbs — ``machines_register``,
``machines_set``, ``machines_unregister``, ``machines``,
``machines_prune``.

The registry is persisted to ``artifacts/targets.json`` and is
hot-reloadable (no restart).  YAML aliases flow in as reviewed metadata;
``machines_set`` on a YAML alias only touches metadata unless the caller
passes ``force=True``.  ``machines_prune`` drops alias-only shells that
passive probes left behind (never YAML or shadow entries).
"""

from __future__ import annotations

from typing import Any

from ..common import *  # noqa: F401,F403 — closure helpers (_j, _guard, ...)


async def do_machines_prune(ctx, *, dry_run: bool) -> str:
    # PR#8: drop alias-only shells that passive-discovery
    # probes left behind. Pure orchestrator metadata — no
    # target traffic.
    sess_machines = {}
    try:
        sess_machines = dict(ctx.session.machines() or {})
    except Exception:  # noqa: BLE001 — best-effort snapshot
        sess_machines = {}
    report = ctx.registry.prune_empty_shells(
        session_machines=sess_machines,
        dry_run=bool(dry_run))
    return _j({"ok": True, "action": "machines_prune",
               **report,
               "hint": ("re-run with dry_run=false to apply"
                        if report.get("dry_run")
                        else "artifacts/targets.json rewritten "
                             "with the shells removed")})


async def do_machines_link(ctx, *, machine: str, primary: str,
                           unlink: bool = False) -> str:
    """Record (or drop) a ``same_box_as`` link between two registrations
    of one physical machine.

    Two entries for one box — the reported case was ``desktop-0qqhnkh``
    and ``desktop-0qqhnkh-agent2``, same ``computer_name`` — made every
    bare target call fail with ``ambiguous_target``. A link makes the
    collapse explicit rather than inferred.
    """
    if not machine:
        return _j({"ok": False, "kind": "bad_arg",
                   "error": "link: machine= is required",
                   "hint": "machines_manage(action='link', "
                           "machine='<second entry>', "
                           "primary='<canonical entry>')"})
    try:
        if unlink:
            dropped = ctx.registry.unlink_same_box(machine)
            return _j({"ok": True, "action": "machines_unlink",
                       "machine": machine, "unlinked": bool(dropped),
                       "note": ("the entry carried no same_box_as link"
                                if not dropped else
                                "bare calls will treat it as its own "
                                "machine again")})
        if not primary:
            return _j({"ok": False, "kind": "bad_arg",
                       "error": "link: primary= is required",
                       "hint": "primary is the canonical alias bare calls "
                               "should land on"})
        res = ctx.registry.link_same_box(machine, primary)
        return _j({"ok": True, "action": "machines_link", **res,
                   "note": ("bare target calls now resolve to "
                            f"{res['same_box_as']!r} instead of failing "
                            "with ambiguous_target while both are "
                            "connected")})
    except ValueError as exc:
        return _j({"ok": False, "kind": "bad_arg", "error": str(exc)})
    except Exception as exc:  # noqa: BLE001 — registry may be read-only
        # RegistryReadOnly and friends: the link was not persisted.
        return _j({"ok": False, "kind": "write_failed", "error": str(exc),
                   "hint": "artifacts/targets.json could not be written — "
                           "check machines_manage(action='list') for the "
                           "registry's read-only reason"})


async def do_machines_cmd(ctx, *, action: str, name: str, machine: str,
                           host: str, port: int, user_port: int, token: str,
                           trust: str, purpose: str, note: str,
                           operator: str, tags: str,
                           computer_name: str,
                           alt_hosts: list[str] | None,
                           force: bool) -> str:
    # machine registry — persisted in
    # artifacts/targets.json, hot-reloadable, no restart.
    # computer_name + alt_hosts underpin the DHCP-flapping /
    # NIC-change recovery recipe. computer_name is the Windows NetBIOS
    # name the agent reports in its phone-home beacon; storing it on
    # the entry lets the beacon land under the operator's alias
    # instead of minting a split-brain shell. alt_hosts widens the
    # probe set used by wait_agent / rediscover.
    reg = ctx.registry
    alias = (machine or name or "").strip()
    tag_list = [t.strip() for t in tags.split(",") if t.strip()]
    alt_hosts_list: list[str] = []
    if isinstance(alt_hosts, list):
        alt_hosts_list = [str(h).strip() for h in alt_hosts if str(h).strip()]
    cn = str(computer_name or "").strip()
    if action == "machines":
        rows: list[dict] = []
        seen: set[str] = set()

        def _row(a: str) -> dict:
            r = reg.describe(a, cfg=ctx.cfg) or {"machine": a}
            r["connected_views"] = sorted(
                ctx.session.machines().get(
                    str(r.get("machine") or a), []))
            return r

        for a in list(reg.all().keys()) + list(
                (getattr(ctx.cfg, "machines", None) or {}).keys()):
            if a.lower() not in seen:
                seen.add(a.lower())
                rows.append(_row(a))
        for m in sorted(ctx.session.machines()):
            if m.lower() not in seen:
                seen.add(m.lower())
                rows.append(_row(m))
        if not rows and getattr(ctx.cfg.target, "host", ""):
            rows.append(_row("default"))
        return _j({"ok": True, "count": len(rows),
                   "machines": rows,
                   "min_trust_actuator": getattr(
                       ctx.cfg.security, "min_trust_actuator",
                       "untrusted")})
    if not alias and action == "machines_set":
        # empty selector annotates the caller's machine
        try:
            alias = ctx.session.machine_of(
                ctx.session.resolve_view_name(""))
        except Exception:
            alias = "default"
    if not alias:
        return _j({"ok": False, "kind": "bad_arg",
                   "error": f"{action}: machine= (alias) "
                            "is required"})
    # alias hygiene. If the caller registers
    # a machine whose alias looks like an IPv4 (or ends in a
    # digit cluster that matches a live view's computer_name
    # suffix), warn: this is the k205/k207/k206 litter — the
    # same box ends up with multiple aliases because the IP
    # changed between runs. The call still succeeds; the
    # response's warnings[] names the live alias instead.
    dup_hint: str | None = None
    if action == "machines_register":
        def _looks_like_ip(s: str) -> bool:
            parts = s.split(".")
            return (len(parts) == 4
                    and all(p.isdigit() and 0 <= int(p) <= 255
                            for p in parts))
        def _digit_tail(s: str) -> str:
            i = len(s)
            while i > 0 and s[i - 1].isdigit():
                i -= 1
            return s[i:]
        live_label: str | None = None
        tail = _digit_tail(alias)
        for key in ctx.session.clients:
            mi = ctx.session.machine_label(key)
            # Not ``cn``: that is the caller's, and it gets stored below.
            live_cn = str(mi.get("computer_name") or "")
            m_label = str(mi.get("machine") or "")
            if not live_cn:
                continue
            if _looks_like_ip(alias) and alias in (
                    getattr(ctx.session.clients[key],
                            "endpoint", "") or ""):
                live_label = m_label
                break
            if tail and len(tail) >= 2 and live_cn.lower().endswith(
                    tail.lower()):
                live_label = m_label
                break
        if live_label and live_label.lower() != alias.lower():
            dup_hint = (f"alias {alias!r} looks like it points "
                        f"at a machine already known as "
                        f"{live_label!r}; consider "
                        f"machines_manage(action='set', "
                        f"machine={live_label!r}, host=...) "
                        "instead of a fresh alias — multiple "
                        "aliases for one box fragment history")
    # Same-box warning: an entry whose identity matches one already
    # registered. Never a refusal — the operator may genuinely want two
    # entries (a second agent service on one rig is the reported case) —
    # but it names action='link' so bare calls do not start failing with
    # ambiguous_target once both are connected.
    same_box_hint = ""
    if action == "machines_register":
        try:
            cands = reg.same_box_candidates(alias, computer_name=cn,
                                            host=host, port=port)
        except Exception:  # noqa: BLE001 — advisory only
            cands = []
        if cands:
            same_box_hint = (
                f"{alias!r} looks like the same physical box as "
                f"{', '.join(repr(c) for c in cands)} (matching "
                "computer_name or endpoint). That is fine, but while two "
                "of them are connected every bare target call would fail "
                "with ambiguous_target — run machines_manage("
                f"action='link', machine={alias!r}, primary="
                f"{cands[0]!r}) to make bare calls resolve to "
                f"{cands[0]!r}")
    try:
        if action == "machines_register":
            info = reg.register(
                alias, host=host, kernel_port=port,
                user_port=user_port, token=token,
                trust=trust, purpose=purpose, note=note,
                operator=operator, tags=tag_list,
                computer_name=cn,
                alt_hosts=alt_hosts_list or None,
                force=bool(force))
        elif action == "machines_set":
            info = reg.set(
                alias, host=host or None,
                kernel_port=port or None,
                user_port=user_port or None,
                token=token or None,
                trust=trust or None, purpose=purpose or None,
                note=note or None, operator=operator or None,
                tags=tag_list if tags else None,
                computer_name=cn if cn else None,
                alt_hosts=alt_hosts_list if alt_hosts_list else None,
                force=bool(force))
        else:
            removed = reg.unregister(alias, force=bool(force))
            return _j({"ok": bool(removed), "machine": alias,
                       "removed": removed})
    except ValueError as exc:
        return _j({"ok": False, "kind": "bad_arg",
                   "error": str(exc)})
    out: dict[str, Any] = {"ok": True, "machine_info": info}
    warnings = [w for w in (dup_hint, same_box_hint) if w]
    if warnings:
        out["warnings"] = warnings
    return _j(out)
