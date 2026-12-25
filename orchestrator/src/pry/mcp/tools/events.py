"""Event tool registration for the pry MCP server.

``event_manage`` — the agent's "ears": target-originated kernel events
(process create/exit, thread create/exit, image load incl. driver
loads) delivered as they happen instead of by polling.

MCP clients cannot hold a gRPC stream, so the orchestrator owns it:
``subscribe`` starts a background consumer task that drains the agent's
Events.Stream into a bounded per-subscription buffer; ``poll`` re-serves
it with honest gap/drop accounting. Unsubscribe cancels the consumer and
unregisters the driver callbacks (when it is the last subscription).
"""

from __future__ import annotations

import asyncio
import time
from typing import Any

from . import events_presets as _presets
from .common import *  # noqa: F401,F403 — closures rely on module-scope helpers
from .context import Context

EVENT_ACTIONS = ["subscribe", "poll", "unsubscribe", "list", "stats",
                 # SI #10: private kernel ETW session verbs.
                 # ETW is driver-free so these answer against both the
                 # agent and the umagent (``name=`` picks the view).
                 # ``etw_sessions`` renamed to ``etw_trace_sessions``
                 # (SI #10 private-session roster from the agent view)
                 # so the canonical ``etw_sessions`` can take over the
                 # box-wide QueryAllTraces reading moved from
                 # ``device_manage`` (taxonomy brief §5.11).
                 "etw_start", "etw_stop", "etw_trace_sessions", "etw_tail",
                 "etw_events", "etw_stats",
                 # ETW consolidation: canonical home for ETW
                 # inventory. Handlers move from ``device_manage``.
                 "etw_providers", "etw_sessions",
                 # named provider/keyword/level bundles, so a trace does
                 # not have to start from a raw uint64 keyword guess.
                 "etw_presets",
                 "actions"]

#: Rows a decoded-ETW response can carry.
_ETW_ROW_FIELDS = ("events", "rows", "items")


def _eff_pid_filter(ctx, view: str, session: str,
                    explicit: list[int] | None) -> list[int]:
    """The pid filter for a tail/events call.

    An explicit ``pid_filter=`` on the call wins; otherwise the one the
    session was started with is reused, so a caller does not have to
    repeat it on every poll.
    """
    if explicit:
        return [int(p) for p in explicit]
    try:
        return list(ctx._etw_pid_filter.get((view, session)) or [])
    except Exception:  # noqa: BLE001 — a missing store is not an error
        return []


def _filter_rows(res, pids: list[int]):
    """Drop rows whose pid is not in *pids*, reporting the loss honestly.

    ``filtered_out`` is kept distinct from the response's ``dropped``:
    a row the caller asked us to hide is NOT a row the ring lost, and
    conflating the two would corrupt the loss accounting the ETW surface
    exists to provide.
    """
    if not pids or not isinstance(res, dict):
        return res
    want = {int(p) for p in pids}
    removed = 0
    for field in _ETW_ROW_FIELDS:
        rows = res.get(field)
        if not isinstance(rows, list):
            continue
        kept = [r for r in rows
                if not isinstance(r, dict) or int(r.get("pid") or 0) in want]
        removed += len(rows) - len(kept)
        res[field] = kept
    res["pid_filter"] = sorted(want)
    res["pid_filter_applied"] = "client"
    res["filtered_out"] = removed
    res["filter_note"] = ("filtered_out counts rows hidden by pid_filter; "
                          "it is NOT ring loss — see dropped/events_lost "
                          "for that")
    return res


async def _note_drain_limit(c, session_name: str, res, limit: int) -> None:
    """Say whether a drain left events buffered. The drain reply has no field
    for it, so one that hit *limit* is followed by a Stats read. No version
    field tells an agent that keeps the rest (etw_consumer.cpp
    SpscRing::Drain) from an older one that discards it: the note covers
    both."""
    if not (isinstance(res, dict) and res.get("ok")):
        return
    if limit <= 0 or len(res.get("events") or []) < limit:
        res["has_more"] = False
        return
    res["limit_reached"] = True
    res["limit_note"] = (
        "events beyond the limit stay buffered for the next call; an older "
        "agent discards them instead, without counting them in dropped")
    try:
        stats = await c.etw_stats(session_name)
    except Exception:  # noqa: BLE001 — the drain itself succeeded
        return
    if stats.get("ok"):
        res["ring_used"] = int(stats.get("ring_used") or 0)
        res["has_more"] = res["ring_used"] > 0


# per-verb help for action='actions'.
_EVENT_ACTION_HELP = {
    "actions": {"one_liner": "this list — per-verb help",
                "key_args": "none",
                "example": "event_manage(action='actions')"},
    "subscribe": {"one_liner": "start consuming kernel notify events "
                               "(proc/thread/image load/bp_hit); needs "
                               "security.allow_event_stream; bit 6 "
                               "(bp_hit) also needs dangerous_ok",
                  "key_args": "kinds_mask, dangerous_ok",
                  "example": "event_manage(action='subscribe', kinds_mask=3)"},
    "poll": {"one_liner": "buffered events after since_seq, oldest first; "
                          "pass last_seq back as since_seq while has_more; "
                          "dropped/gap fields are honest loss accounting",
             "key_args": "subscription_id, since_seq, limit",
             "example": "event_manage(action='poll', "
                        "subscription_id='sub1', since_seq=0)"},
    "unsubscribe": {"one_liner": "stop a subscription and unregister its "
                                 "kernel callbacks",
                    "key_args": "subscription_id",
                    "example": "event_manage(action='unsubscribe', "
                               "subscription_id='sub1')"},
    "list": {"one_liner": "list active subscriptions",
             "key_args": "none",
             "example": "event_manage(action='list')"},
    "stats": {"one_liner": "driver ring snapshot: buffered/dropped/seq + "
                           "registered classes",
              "key_args": "none",
              "example": "event_manage(action='stats')"},
    # SI #10 private kernel ETW session verbs (ETW is user-mode; both
    # the agent and the umagent host EtwTrace).
    "etw_start": {"one_liner": "start a private kernel ETW session + "
                                "ProcessTrace consumer; providers may be "
                                "friendly names (image/process/thread/...), "
                                "GUID strings, or a MANIFEST name "
                                "('Microsoft-Windows-Win32k') resolved "
                                "against the target. etw_preset= expands "
                                "a vetted providers/keywords/level bundle "
                                "instead of guessing a keyword bitmask",
                   "key_args": ("etw_session_name, etw_preset, "
                                "etw_providers, etw_keywords_any, "
                                "etw_level, etw_ring_capacity, "
                                "pid_filter, name"),
                   "example": ("event_manage(action='etw_start', "
                               "etw_session_name='pry-win', "
                               "etw_preset='window', pid_filter=[7312])")},
    "etw_stop": {"one_liner": "stop a private ETW session; returns "
                                "events_total/events_dropped tally",
                   "key_args": "etw_session_name, name",
                   "example": ("event_manage(action='etw_stop', "
                               "etw_session_name='pry-img')")},
    "etw_trace_sessions": {"one_liner": "list THIS agent's private ETW "
                                        "sessions (SI #10 private-session "
                                        "roster from the agent view). "
                                        "Renamed from the older "
                                        "``etw_sessions`` verb.",
                            "key_args": "name",
                            "example": ("event_manage(action="
                                        "'etw_trace_sessions')")},
    "etw_presets": {"one_liner": "named (providers, keywords, level) "
                                 "bundles for etw_start, each with a "
                                 "VOLUME note — read the note before "
                                 "starting one; 'window' / 'ui_input' "
                                 "cover UI events and want a pid_filter; "
                                 "clr_* cover .NET: assemblies loaded "
                                 "(clr_loader), methods compiled (clr_jit), "
                                 "exceptions, garbage collections (clr_gc) "
                                 "and what was there before the trace "
                                 "(clr_rundown)",
                    "key_args": "none",
                    "example": "event_manage(action='etw_presets')"},
    "etw_providers": {"one_liner": "list registered ETW providers "
                                   "(canonical home — moved from "
                                   "device_manage)",
                      "key_args": "name_filter",
                      "example": "event_manage(action='etw_providers')"},
    "etw_sessions": {"one_liner": "list active ETW trace sessions on the "
                                  "box (QueryAllTraces; canonical home — "
                                  "moved from device_manage). For "
                                  "THIS agent's private SI #10 sessions "
                                  "use ``etw_trace_sessions``.",
                     "key_args": "name_filter",
                     "example": "event_manage(action='etw_sessions')"},
    "etw_tail": {"one_liner": "drain decoded events since since_seq from "
                                "the session's SPSC ring; non-blocking. "
                                "Events beyond etw_limit stay buffered "
                                "(has_more; an older agent discards them; "
                                "0 = no limit). "
                                "pid_filter=[...] keeps only those pids "
                                "(reported as filtered_out, which is NOT "
                                "ring loss); the session's start-time "
                                "filter is reused when omitted",
                   "key_args": ("etw_session_name, etw_since_seq, "
                                "etw_limit, pid_filter, name"),
                   "example": ("event_manage(action='etw_tail', "
                               "etw_session_name='pry-img', "
                               "etw_since_seq=0, etw_limit=256)")},
    "etw_events": {"one_liner": "pull up to etw_max_events (default 256), "
                                 "blocking up to etw_timeout_ms for data; "
                                 "has_more says the rest is still buffered "
                                 "(an older agent discards it)",
                    "key_args": ("etw_session_name, etw_max_events, "
                                 "etw_timeout_ms, name"),
                    "example": ("event_manage(action='etw_events', "
                                "etw_session_name='pry-img', "
                                "etw_max_events=256, etw_timeout_ms=500)")},
    "etw_stats": {"one_liner": "SPSC ring + ETW buffer-loss snapshot "
                                 "(events_total/dropped/lost, "
                                 "buffers_written/lost, ring_used)",
                    "key_args": "etw_session_name, name",
                    "example": ("event_manage(action='etw_stats', "
                                "etw_session_name='pry-img')")},
}

# EventsKind bitmask values (proto enum values, bit = 1 << kind)
_CLASS_PROC = (1 << 1) | (1 << 2)          # proc create + exit
_CLASS_IMAGE = 1 << 3                      # image load (incl. drivers)
_CLASS_THREAD = (1 << 4) | (1 << 5)        # thread create + exit
_CLASS_BP = 1 << 6                         # HW-BP hits (int1 hook)
_CLASS_ALL = _CLASS_PROC | _CLASS_IMAGE | _CLASS_THREAD | _CLASS_BP

_SUB_CAP = 4096      # per-subscription buffered events (overwrite-oldest)
_SUBS: dict[str, dict[str, Any]] = {}
_SEQ = [0]


def register(mcp, ctx: Context) -> None:
    """Register the ``event_manage`` tool on *mcp*, using *ctx* for state."""

    @mcp.tool(annotations=READONLY_FALSE, output_schema=None)
    async def event_manage(action: Annotated[str, Field(json_schema_extra={"enum": EVENT_ACTIONS})],
                           kinds_mask: int = 0,
                           since_seq: int = 0,
                           limit: int = 256,
                           subscription_id: str = "",
                           dangerous_ok: bool = False,
                           # SI #10 ETW verbs: use dedicated kwargs so
                           # the driver-notify subscribe surface stays
                           # exactly as it was.
                           etw_session_name: str = "",
                           etw_providers: list[str] | None = None,
                           etw_keywords_any: int = 0,
                           etw_keywords_all: int = 0,
                           etw_level: int = 0,
                           etw_buffer_size_kb: int = 0,
                           etw_min_buffers: int = 0,
                           etw_max_buffers: int = 0,
                           etw_ring_capacity: int = 0,
                           etw_since_seq: int = 0,
                           etw_limit: int = 0,
                           etw_max_events: int = 0,
                           etw_timeout_ms: int = 0,
                           # named bundle of providers/keywords/level;
                           # explicit etw_* args override it field by
                           # field. event_manage(action='etw_presets')
                           # lists them with their volume notes.
                           etw_preset: str = "",
                           # keep only these pids. Applied to the rows
                           # returned by etw_tail / etw_events; see the
                           # response's pid_filter_applied for whether a
                           # session-level (kernel-side) filter was
                           # possible for the providers in play.
                           pid_filter: list[int] | None = None,
                           name_filter: str = "",
                           name: str = "") -> str:
        """Kernel event stream (process/thread/image-load notify + bp_hit):
        subscribe/poll/unsubscribe/list/stats - registers driver callbacks,
        gated by security.allow_event_stream; kinds_mask bit 6 (bp_hit)
        installs the int1 hook and needs dangerous_ok=true. Private kernel
        ETW sessions (etw_start / etw_stop / etw_tail / etw_events /
        etw_stats / etw_trace_sessions) and the box-wide ETW inventory
        (etw_providers / etw_sessions) are driver-free and answer on both
        views; name= picks the view.

        Volume control: etw_preset='window'|'ui_input'|'proc_life'|
        'file'|'net'|'registry', or for .NET 'clr_loader'|'clr_jit'|
        'clr_exceptions'|'clr_gc'|'clr_rundown', expands to a vetted
        (providers, keywords, level) bundle with a volume note, instead
        of guessing a raw keyword bitmask; pid_filter=[pid, ...] keeps
        only those pids on etw_tail / etw_events. A provider may also be
        named by its MANIFEST name ('Microsoft-Windows-Win32k') — it is
        resolved to a GUID against the target at start time. Per-verb
        help: event_manage(action='actions', verb='<verb>')."""
        args = {"action": action, "subscription_id": subscription_id,
                "etw_session_name": etw_session_name}

        async def run() -> Any:
            if action not in EVENT_ACTIONS:
                return _unknown_action("event_manage", action, EVENT_ACTIONS, _EVENT_ACTION_HELP)
            if action == "actions":
                return _actions_help("event_manage", _EVENT_ACTION_HELP)
            c = ctx.session.require_client(name)

            if action == "subscribe":
                if c.events is None:
                    return _j({"ok": False, "kind": "agent_version",
                               "error": ("events: agent < v11 (Events "
                                         "service missing)"),
                               "hint": ("rebuild + redeploy the agent "
                                        "(scripts/update_target.py "
                                        "--component agent)")})
                if not getattr(ctx.cfg.security, "allow_event_stream", False):
                    return _j({"ok": False, "kind": "not_allowed",
                               "error": ("event subscribe is disabled "
                                         "(security.allow_event_stream=false) — "
                                         "it registers kernel notify callbacks"),
                               "hint": ("enable security.allow_event_stream in "
                                        "the orchestrator config once the "
                                        "target is known-good")})
                mask = int(kinds_mask) & 0xFFFFFFFF
                if mask & _CLASS_BP and not dangerous_ok:
                    return _j({"ok": False, "kind": "not_allowed",
                               "error": ("kinds_mask bit 6 (bp_hit) installs "
                                         "the driver's int1 hook"),
                               "hint": ("resend with dangerous_ok=true "
                                        "(PatchGuard-sensitive, lab-only)")})
                sid = f"ev{_SEQ[0]:04d}"
                _SEQ[0] += 1
                state: dict[str, Any] = {"id": sid, "events": [], "task": None,
                                         "kinds_mask": mask,
                                         "dropped_total": 0, "gap": False,
                                         "last_seq": 0, "evicted_seq": 0,
                                         "target": ctx.session.resolve_view_name(name)}

                async def _consume() -> None:
                    try:
                        stream = c.events_stream(kinds_mask=mask,
                                                 dangerous_ok=dangerous_ok)
                        async for chunk in stream:
                            if chunk.dropped > state["dropped_total"]:
                                state["dropped_total"] = int(chunk.dropped)
                                state["gap"] = True
                            ts = int(time.time() * 1000)
                            for e in chunk.events:
                                state["events"].append({
                                    "seq": int(e.seq), "ts_ms": ts,
                                    "kind": int(e.kind), "pid": int(e.pid),
                                    "parent_pid": int(e.parent_pid),
                                    "tid": int(e.tid),
                                    "image": str(e.image),
                                    "dropped": bool(e.dropped),
                                    # BP_HIT payload (0 for other kinds)
                                    "address": int(getattr(e, "address", 0)),
                                    "dr6": int(getattr(e, "dr6", 0)),
                                    "bp_id": int(getattr(e, "bp_id", 0)),
                                    "slot": int(getattr(e, "slot", 0)),
                                    "access": int(getattr(e, "access", 0)),
                                    "irql": int(getattr(e, "irql", 0))})
                                state["last_seq"] = int(e.seq)
                            over = len(state["events"]) - _SUB_CAP
                            if over > 0:
                                state["evicted_seq"] = state["events"][over - 1]["seq"]
                                del state["events"][:over]
                                state["gap"] = True
                            if chunk.done:
                                break
                    except asyncio.CancelledError:
                        raise
                    except Exception as exc:
                        state["gap"] = True
                        state["error"] = str(exc)

                state["task"] = asyncio.create_task(
                    _consume(), name=f"pry-events-{sid}")
                _SUBS[sid] = state
                return _j({"ok": True, "subscription_id": sid,
                           "kinds_mask": mask,
                           "note": ("orchestrator consumes the stream in the "
                                    "background; poll with "
                                    "event_manage(action='poll', "
                                    "subscription_id=...)")})

            if action == "poll":
                if not subscription_id:
                    return _j({"ok": False, "kind": "bad_arg",
                               "error": "poll: subscription_id= is required"})
                state = _SUBS.get(subscription_id)
                if not state:
                    return _j({"ok": False, "kind": "not_found",
                               "error": f"unknown subscription {subscription_id!r}"})
                events = state["events"]
                start = 0
                if since_seq:
                    start = next((k for k, e in enumerate(events)
                                  if e["seq"] > since_seq), len(events))
                batch = events[start:start + max(1, limit)]
                remaining = len(events) - start - len(batch)
                return _j({"ok": True, "subscription_id": subscription_id,
                           "events": batch,
                           # the caller's next since_seq: the last one
                           # RETURNED, never past what it has not seen.
                           "last_seq": batch[-1]["seq"] if batch else since_seq,
                           "newest_seq": (events[-1]["seq"] if events
                                          else state["last_seq"]),
                           "has_more": remaining > 0,
                           "remaining": remaining,
                           "dropped": state["dropped_total"],
                           "gap": (state["gap"]
                                   or since_seq < state.get("evicted_seq", 0)),
                           "stream_error": state.get("error", ""),
                           "buffered": len(events)})

            if action == "unsubscribe":
                if not subscription_id:
                    return _j({"ok": False, "kind": "bad_arg",
                               "error": "unsubscribe: subscription_id= is required"})
                state = _SUBS.pop(subscription_id, None)
                if not state:
                    return _j({"ok": False, "kind": "not_found",
                               "error": f"unknown subscription {subscription_id!r}"})
                if state["task"]:
                    state["task"].cancel()
                # last subscription gone -> unregister the kernel notify
                # callbacks (kernel-visible state must not outlive the
                # orchestrator's interest). They live on the view the
                # subscription was created on — not necessarily the
                # caller's current focus.
                try:
                    c_sub = ctx.session.require_client(
                        state.get("target") or name)
                except Exception:
                    c_sub = None
                if not _SUBS and c_sub is not None and c_sub.events is not None:
                    try:
                        await c_sub.events_disable()
                    except Exception as exc:
                        pass  # driver may already be gone; unload cleans up
                return _j({"ok": True, "subscription_id": subscription_id,
                           "events_buffered": len(state["events"])})

            if action == "list":
                rows = [{"subscription_id": sid,
                         "kinds_mask": st["kinds_mask"],
                         "buffered": len(st["events"]),
                         "dropped_total": st["dropped_total"],
                         "gap": st["gap"],
                         "target": st["target"]}
                        for sid, st in _SUBS.items()]
                return _j({"ok": True, "subscriptions": rows,
                           "count": len(rows)})

            if action == "stats":
                if c.events is None:
                    return _j({"ok": False, "kind": "agent_version",
                               "error": ("events: agent < v11 (Events service "
                                         "missing)")})
                return _j(await c.events_stats())

            # ---------------- canonical ETW inventory --------
            # etw_providers / etw_sessions move here from device_manage
            # per taxonomy brief §5.11. Both answer against the agent /
            # umagent view; neither is a private-session verb.
            if action == "etw_providers":
                return _j(await c.etw_providers(name_filter=name_filter))
            if action == "etw_sessions":
                return _j(await c.etw_sessions(name_filter=name_filter))

            # ---------------- SI #10 private kernel ETW session -----
            if action == "etw_presets":
                # Pure compute — no view needed.
                return _j({"ok": True, "presets": _presets.describe_presets(),
                           "count": len(_presets.ETW_PRESETS),
                           "hint": ("event_manage(action='etw_start', "
                                    "etw_session_name='s', "
                                    "etw_preset='window', "
                                    "pid_filter=[<pid>]) — read the note "
                                    "field before starting a high-volume "
                                    "preset")})
            if action in ("etw_start", "etw_stop", "etw_trace_sessions",
                          "etw_tail", "etw_events", "etw_stats"):
                # Stable per-view key for the remembered pid filter.
                try:
                    view = ctx.session.resolve_view_name(name)
                except Exception:  # noqa: BLE001 — falls back to the
                    # raw selector; the filter store is keyed either way.
                    view = name or ""
                if getattr(c, "etw", None) is None:
                    return _j({"ok": False, "kind": "agent_version",
                               "error": ("etw: this agent predates the ETW service "
                                         "(EtwTrace service missing)"),
                               "hint": ("rebuild + redeploy the agent "
                                        "(SI #10 adds EtwTrace)")})
                if action == "etw_start":
                    if not etw_session_name:
                        return _j({"ok": False, "kind": "bad_arg",
                                   "error": ("etw_start: etw_session_name= "
                                             "is required")})
                    eff: dict[str, Any] = {}
                    if etw_preset:
                        try:
                            eff = _presets.apply_preset(
                                etw_preset, providers=etw_providers,
                                keywords_any=etw_keywords_any,
                                keywords_all=etw_keywords_all,
                                level=etw_level)
                        except _presets.PresetError as exc:
                            return _j({"ok": False, "kind": "bad_arg",
                                       "error": str(exc),
                                       "valid_presets": exc.valid})
                        provs = eff["providers"]
                        kw_any = eff["keywords_any"]
                        kw_all = eff["keywords_all"]
                        lvl = eff["level"]
                    else:
                        provs = list(etw_providers or [])
                        kw_any, kw_all = etw_keywords_any, etw_keywords_all
                        lvl = etw_level
                    if not provs:
                        return _j({"ok": False, "kind": "bad_arg",
                                   "error": ("etw_start: etw_providers= "
                                             "requires at least one entry "
                                             "(or pass etw_preset=)"),
                                   "hint": ("event_manage(action="
                                            "'etw_presets') lists the "
                                            "named bundles")})
                    # Manifest-name resolution: a token that is neither an
                    # agent friendly-name alias nor a GUID is looked up on
                    # the TARGET, so the GUID is the one that machine
                    # actually registered rather than one baked in here.
                    unresolved = _presets.needs_name_resolution(provs)
                    resolved_map: dict[str, str] = {}
                    if unresolved:
                        for tok in unresolved:
                            got = await c.etw_providers(name_filter=tok)
                            rows = (got or {}).get("providers") or []
                            exact = [r for r in rows
                                     if str(r.get("name", "")).lower()
                                     == tok.lower()]
                            pick = (exact or rows)
                            if not pick:
                                return _j({
                                    "ok": False, "kind": "not_found",
                                    "error": (f"etw_start: provider {tok!r} "
                                              "is not registered on this "
                                              "target and is not a known "
                                              "alias or GUID"),
                                    "hint": ("event_manage(action="
                                             f"'etw_providers', "
                                             f"name_filter='{tok[:24]}') "
                                             "shows what this box has"),
                                })
                            resolved_map[tok] = str(pick[0].get("guid") or "")
                        provs = [resolved_map.get(t, t) for t in provs]
                    # Classify providers for the pid filter. Classic
                    # NT-Kernel-Logger providers ignore scope filters, so
                    # only non-classic ones can be filtered in the kernel;
                    # the rest fall back to the client-side row filter.
                    orig_provs = (eff.get("providers") if eff
                                  else list(etw_providers or []))
                    classic = _presets.has_classic_provider(orig_provs)
                    non_classic = [p for p in orig_provs if p not in classic]
                    # Does this agent honour EtwStartRequest.pid_filter?
                    session_capable = False
                    if pid_filter and non_classic:
                        try:
                            st = await c.status()
                            session_capable = int(
                                (st or {}).get("etw_pid_filter_version")
                                or 0) >= 1
                        except Exception:  # noqa: BLE001
                            session_capable = False
                    if pid_filter and len(pid_filter) > 8 and session_capable:
                        return _j({"ok": False, "kind": "bad_arg",
                                   "error": ("etw_start: session-level "
                                             "pid_filter accepts at most 8 "
                                             "pids (EVENT_FILTER_TYPE_PID "
                                             f"limit); got {len(pid_filter)}"),
                                   "hint": ("drop some pids, or omit them "
                                            "and filter client-side on "
                                            "etw_tail (no such cap there)")})
                    send_filter = (list(pid_filter)
                                   if pid_filter and session_capable
                                   else None)
                    r = await c.etw_start(
                        session_name=etw_session_name,
                        providers=provs,
                        keywords_any=kw_any,
                        keywords_all=kw_all,
                        level=lvl,
                        buffer_size_kb=etw_buffer_size_kb,
                        min_buffers=etw_min_buffers,
                        max_buffers=etw_max_buffers,
                        ring_capacity=etw_ring_capacity,
                        pid_filter=send_filter)
                    if isinstance(r, dict):
                        if eff:
                            r["effective"] = eff["effective"]
                        if resolved_map:
                            r["resolved_providers"] = resolved_map
                        if pid_filter:
                            r["pid_filter"] = list(pid_filter)
                            # session: dropped in the kernel before the
                            # ring. client: dropped on etw_tail, after the
                            # ring. mixed: session for the manifest
                            # providers, client for the classic ones.
                            if send_filter and not classic:
                                applied = "session"
                            elif send_filter and classic:
                                applied = "mixed"
                            else:
                                applied = "client"
                            r["pid_filter_applied"] = applied
                            notes = []
                            if applied in ("session", "mixed"):
                                notes.append(
                                    "non-classic providers are filtered in "
                                    "the kernel (EVENT_FILTER_TYPE_PID), "
                                    "before the ring")
                            if applied in ("client", "mixed"):
                                why = (f"{', '.join(classic)} are classic "
                                       "kernel providers that ignore scope "
                                       "filters" if classic else
                                       "this agent predates "
                                       "EtwStartRequest.pid_filter")
                                notes.append(
                                    f"rows are filtered on etw_tail / "
                                    f"etw_events, after the ring ({why})")
                            r["pid_filter_note"] = "; ".join(notes)
                        # Always register the client-side filter: it is a
                        # no-op on rows the kernel already dropped, and it
                        # covers the classic providers in a mixed session.
                        ctx._etw_pid_filter[
                            (view, etw_session_name)] = list(pid_filter or [])
                    return _j(r)
                if action == "etw_stop":
                    if not etw_session_name:
                        return _j({"ok": False, "kind": "bad_arg",
                                   "error": ("etw_stop: etw_session_name= "
                                             "is required")})
                    return _j(await c.etw_stop(etw_session_name))
                if action == "etw_trace_sessions":
                    return _j(await c.etw_trace_sessions())
                if action == "etw_tail":
                    if not etw_session_name:
                        return _j({"ok": False, "kind": "bad_arg",
                                   "error": ("etw_tail: etw_session_name= "
                                             "is required")})
                    res = await c.etw_tail(etw_session_name,
                                           since_seq=etw_since_seq,
                                           limit=etw_limit)
                    # the agent answers last_seq=0 when it has nothing new;
                    # keep the caller's cursor.
                    if res.get("ok") and not res.get("events"):
                        res["last_seq"] = etw_since_seq
                    await _note_drain_limit(c, etw_session_name, res,
                                            etw_limit)
                    return _j(_filter_rows(
                        res, _eff_pid_filter(ctx, view, etw_session_name,
                                             pid_filter)))
                if action == "etw_events":
                    if not etw_session_name:
                        return _j({"ok": False, "kind": "bad_arg",
                                   "error": ("etw_events: etw_session_name= "
                                             "is required")})
                    res = await c.etw_events(etw_session_name,
                                             max_events=etw_max_events,
                                             timeout_ms=etw_timeout_ms)
                    await _note_drain_limit(c, etw_session_name, res,
                                            etw_max_events or 256)
                    return _j(_filter_rows(
                        res, _eff_pid_filter(ctx, view, etw_session_name,
                                             pid_filter)))
                if action == "etw_stats":
                    if not etw_session_name:
                        return _j({"ok": False, "kind": "bad_arg",
                                   "error": ("etw_stats: etw_session_name= "
                                             "is required")})
                    return _j(await c.etw_stats(etw_session_name))

            return _unknown_action("event_manage", action, EVENT_ACTIONS, _EVENT_ACTION_HELP)

        return await _guard(ctx, "event_manage", action, args, run)
