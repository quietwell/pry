"""``target_manage`` crash/health watch — fix-13 (plan §13.2).

Modelled on ``tools/follow.py``: one asyncio task per watch, a bounded
ring of health events, ``poll``/``stop`` verbs and a blocking
``health_wait``. Every ``interval_s`` the pump runs four detectors over
the watched view:

1. **Boot identity** — ``client.status()`` through the session's
   ``note_boot_identity`` classifier (the boot monitor's detector, shared
   on purpose). A ``new_boot`` / ``agent_restart`` change is recorded in
   the ring and parked in ``session.pending_boot_notices`` so the
   fix-13 ``alerts`` surface can deliver it on the next response.
2. **Reachability** — three consecutive ``status()`` failures record one
   ``unreachable`` event; the next success records ``reachable``.
3. **Crash dumps** (``check_dumps``) — ``C:\\Windows\\Minidump`` plus
   ``C:\\Windows\\MEMORY.DMP``, only when the view (or its fix-05
   fallback sibling) serves ``Files``. A new name or a grown mtime is a
   ``new_dump`` event.
4. **Event log** (``check_event_log``) — System events 41 / 1001 / 6008
   via ``wevtutil qe`` over ``run_shell``; unseen ``(id, time)`` records
   become ``eventlog`` events.

Event rows are ``{"seq", "at", "kind", ...}`` in a 256-entry ring;
``health_watch_poll`` returns them by ``since_seq``. Watches stop with
their view: ``Context._on_view_released`` (the session's disconnect /
release hook) cancels them, and orchestrator shutdown cancels every
remaining one.
"""

from __future__ import annotations

import re
from collections import deque
from typing import Any

from ..common import *  # noqa: F401,F403 — closure helpers (_j, ...)
from ..._artifacts import listing_leaf


# ---------------------------------------------------------------- clock seam --
# Injectable time source: tests swap ``_now`` / ``_sleep`` for a fake
# clock so poll/wait behavior is deterministic and instant.

def _now() -> float:
    import time as _time
    return _time.time()


async def _sleep(delay: float) -> None:
    await asyncio.sleep(delay)


def _iso(ts: float) -> str:
    import time as _time
    return _time.strftime("%Y-%m-%dT%H:%M:%SZ", _time.gmtime(ts))


# Ring bound per watch (follow.py keeps its ring capped the same way).
_RING_CAP = 256

#: Plan §13.2: ``health_watch_start(..., interval_s=30)``. The shared
#: ``target_manage`` ``interval_s`` param defaults to 0 ("per-action
#: default") so wait_agent keeps its 1 s cadence.
DEFAULT_INTERVAL_S = 30.0

#: ``health_wait`` stays under the MCP host's ~60 s request deadline.
HEALTH_WAIT_MAX_S = 55.0

_MINIDUMP_DIR = r"C:\Windows\Minidump"
_WINDOWS_DIR = r"C:\Windows"
_KERNEL_DUMP_NAME = "MEMORY.DMP"


def _watch_key(ctx) -> str:
    ctx._health_next += 1
    return f"h{ctx._health_next:06d}"


def _new_watch(ctx, view: str, *, interval_s: float,
               check_event_log: bool, check_dumps: bool,
               watch_id: str = "") -> dict[str, Any]:
    """The per-watch state row (shared by start and the tests)."""
    import time as _time
    return {
        "watch_id": watch_id or _watch_key(ctx),
        "view": view,
        "interval_s": float(interval_s),
        "check_event_log": bool(check_event_log),
        "check_dumps": bool(check_dumps),
        "owner": current_client_id(),
        "started_ts": _time.time(),
        "ring": deque(maxlen=_RING_CAP),
        "seq": 0,
        "polls": 0,
        "last_poll_ts": 0.0,
        "last_event_ts": _now(),
        "last_error": "",
        "task": None,
        "stopped": False,
        "stopped_reason": "",
        # detector internals
        "_fails": 0,
        "_fail_started": 0.0,
        "_unreachable": False,
        "_dumps": None,      # {name: mtime_unix} — seeded on first dump poll
        "_seen_log": set(),  # (event_id, time) dedupe across polls
    }


def _append_event(state: dict[str, Any], event: dict[str, Any]) -> dict[str, Any]:
    state["seq"] += 1
    ev = dict(event)
    ev["seq"] = state["seq"]
    ev["at"] = _iso(_now())
    state["ring"].append(ev)
    state["last_event_ts"] = _now()
    return ev


def _watch_state(ctx, watch_id: str) -> dict[str, Any] | None:
    return ctx._health_watches.get(str(watch_id or ""))


def _latest_watch_for(ctx, view: str) -> dict[str, Any] | None:
    """Newest non-stopped watch on ``view`` (dicts are insertion-ordered)."""
    state = None
    for st in ctx._health_watches.values():
        if st.get("view") == view and not st.get("stopped"):
            state = st
    return state


# ------------------------------------------------------------------ detectors --

def _files_client(client):
    """The client that serves ``Files`` for the dump check — the view
    itself, or its fix-05 linked fallback sibling. None when neither
    serves Files. Clients without a stub map (test fakes, pre-fix-05
    agents) are tried as-is."""
    stubs = getattr(client, "_stub_by_service", None)
    if not isinstance(stubs, dict) or not stubs:
        return client
    if stubs.get("Files") is not None:
        return client
    fb = getattr(client, "fallback", None)
    if fb is not None and isinstance(getattr(fb, "_stub_by_service", None),
                                     dict):
        if fb._stub_by_service.get("Files") is not None:
            return fb
    return None


def _wevtutil_command(interval_s: float) -> str:
    """Plan §13.2d — System events 41/1001/6008 (crash / clean
    bugcheck / dirty shutdown) over a 2x-interval window, text form."""
    window_ms = max(1, int(float(interval_s) * 1000 * 2))
    return (
        "wevtutil qe System "
        '/q:"*[System[(EventID=41 or EventID=1001 or EventID=6008) '
        f"and TimeCreated[timediff(@SystemTime) <= {window_ms}]]]\" "
        "/f:text /c:5"
    )


_EVENT_DATE_RE = re.compile(r"^\s*Date:\s*(.+?)\s*$")
_EVENT_ID_RE = re.compile(r"^\s*Event ID:\s*(\d+)\s*$")


def _parse_wevtutil(text: str) -> list[tuple[int, str]]:
    """Pair each ``Event ID:`` line with its block's ``Date:`` line —
    wevtutil /f:text renders one of each per ``Event[n]:`` record."""
    out: list[tuple[int, str]] = []
    date = ""
    for line in (text or "").splitlines():
        m = _EVENT_DATE_RE.match(line)
        if m:
            date = m.group(1)
            continue
        m = _EVENT_ID_RE.match(line)
        if m:
            out.append((int(m.group(1)), date))
            date = ""
    return out


async def _check_boot(ctx, state: dict[str, Any], client) -> bool:
    """Boot identity + reachability. Returns True when status() answered."""
    view = state["view"]
    try:
        st = await client.status()
    except asyncio.CancelledError:
        raise
    except Exception as exc:  # noqa: BLE001 — a dead/wedged view IS the signal
        state["_fails"] += 1
        if state["_fails"] == 1:
            state["_fail_started"] = _now()
        state["last_error"] = f"status: {type(exc).__name__}: {exc}"
        if state["_fails"] >= 3 and not state["_unreachable"]:
            state["_unreachable"] = True
            _append_event(state, {
                "kind": "unreachable", "view": view,
                "since": _iso(state["_fail_started"] or _now()),
                "error": f"{type(exc).__name__}: {exc}"})
        return False
    state["_fails"] = 0
    state["_fail_started"] = 0.0
    if state["_unreachable"]:
        state["_unreachable"] = False
        _append_event(state, {"kind": "reachable", "view": view})
    change = ctx.session.note_boot_identity(view, st)
    if change is not None and change.get("kind") in ("new_boot",
                                                     "agent_restart"):
        _append_event(state, dict(change))
        # The shared detector fired here, so do what the boot monitor
        # would have done for the alert surface: sweep the orphaned
        # per-view state and park the notice (status()/wait_boot_change
        # still pop it; the guard's alerts deliver it meanwhile).
        change.setdefault("source", "health_watch")
        try:
            change["swept"] = await ctx.sweep_view_state(view)
        except Exception:  # noqa: BLE001 — sweep is best-effort
            pass
        pending = ctx.session.pending_boot_notices
        if view not in pending:
            pending[view] = change
    return True


async def _check_dumps(state: dict[str, Any], client) -> bool:
    """New/grown crash dumps — minidumps plus MEMORY.DMP. The first
    successful poll seeds the seen map (existing dumps are history);
    every unseen name or grown mtime afterwards is a ``new_dump`` event.
    Returns False when both listings failed (a missing Minidump dir on
    an otherwise healthy box is normal, hence the per-list swallow)."""
    client = _files_client(client)
    if client is None:
        return True  # the view serves no Files — nothing to watch
    entries: list[tuple[str, str, int]] = []  # (path, name, mtime)
    errors = 0
    for path, want in ((_MINIDUMP_DIR, ".dmp"), (_WINDOWS_DIR, "memory.dmp")):
        try:
            rows = await client.file_list_dir(path, recursive=False)
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001 — missing dir is normal on a healthy box
            errors += 1
            continue
        for r in rows or []:
            # the agent names each entry by its full path; the dir + name join below needs the leaf
            name = listing_leaf(r.get("name"))
            if r.get("dir") or not name:
                continue
            if want == ".dmp":
                if not name.lower().endswith(".dmp"):
                    continue
            elif name.upper() != _KERNEL_DUMP_NAME:
                continue
            entries.append((path.rstrip("\\/") + "\\" + name, name,
                            int(r.get("mtime_unix") or 0)))
    if errors == 2:
        state["last_error"] = "dumps: both dump listings failed"
        return False
    if state["_dumps"] is None:
        state["_dumps"] = {name: mt for _p, name, mt in entries}
        return True
    for path, name, mtime in entries:
        prev = state["_dumps"].get(name)
        if prev is None or mtime > prev:
            state["_dumps"][name] = mtime
            _append_event(state, {"kind": "new_dump", "view": state["view"],
                                  "path": path, "mtime": mtime})
    return True


async def _check_event_log(state: dict[str, Any], client) -> None:
    """System events 41/1001/6008 via wevtutil; dedupe by (id, time)."""
    cmd = _wevtutil_command(state["interval_s"])
    res = await client.run_shell(cmd, shell="cmd")
    text = str((res or {}).get("output") or "")
    for ev_id, when in _parse_wevtutil(text):
        key = (ev_id, when)
        if key in state["_seen_log"]:
            continue
        state["_seen_log"].add(key)
        if len(state["_seen_log"]) > 512:  # bounded dedupe table
            state["_seen_log"] = set(list(state["_seen_log"])[-256:])
        _append_event(state, {"kind": "eventlog", "view": state["view"],
                              "id": ev_id, "time": when})


async def _poll_once(ctx, state: dict[str, Any]) -> None:
    """One detector pass — the pump body factored out so tests can drive
    polls deterministically without a task or a real clock."""
    state["polls"] += 1
    state["last_poll_ts"] = _now()
    view = state["view"]
    client = ctx.session.clients.get(view)
    if client is None:
        # The view disconnected — its watches stop with it (plan §13.4).
        state["stopped"] = True
        state["stopped_reason"] = "view_disconnected"
        ctx._health_watches.pop(state["watch_id"], None)
        return
    poll_errors = 0
    if not await _check_boot(ctx, state, client):
        poll_errors += 1
    if state["check_dumps"]:
        try:
            if not await _check_dumps(state, client):
                poll_errors += 1
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001
            state["last_error"] = f"dumps: {type(exc).__name__}: {exc}"
            poll_errors += 1
    if state["check_event_log"]:
        try:
            await _check_event_log(state, client)
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001
            state["last_error"] = f"eventlog: {type(exc).__name__}: {exc}"
            poll_errors += 1
    if not poll_errors:
        state["last_error"] = ""


async def _health_pump(ctx, state: dict[str, Any]) -> None:
    try:
        while not state.get("stopped"):
            await _sleep(float(state["interval_s"]))
            if state.get("stopped"):
                break
            await _poll_once(ctx, state)
    except asyncio.CancelledError:
        state["stopped"] = True
        state["stopped_reason"] = state.get("stopped_reason") or "cancelled"
        raise


# ------------------------------------------------------------------- actions --

async def do_health_watch_start(ctx, *, name: str, interval_s: float = 0.0,
                                check_event_log: bool = True,
                                check_dumps: bool = True) -> str:
    view = ctx.session.resolve_view_name(name)
    ctx.session.require_client(view)
    interval = float(interval_s) if interval_s and interval_s > 0 \
        else DEFAULT_INTERVAL_S
    state = _new_watch(ctx, view, interval_s=interval,
                       check_event_log=bool(check_event_log),
                       check_dumps=bool(check_dumps))
    wid = state["watch_id"]
    from ....caller import spawn_background
    state["task"] = spawn_background(
        _health_pump(ctx, state), name=f"pry-healthwatch-{wid}",
        owner="orchestrator:health_watch")
    ctx._health_watches[wid] = state
    return _j({
        "ok": True, "watch_id": wid, "view": view,
        "interval_s": interval,
        "check_event_log": bool(check_event_log),
        "check_dumps": bool(check_dumps),
        "next": {
            "poll": {"tool": "target_manage", "action": "health_watch_poll",
                     "args": {"action": "health_watch_poll",
                              "watch_id": wid}},
            "stop": {"tool": "target_manage", "action": "health_watch_stop",
                     "args": {"action": "health_watch_stop",
                              "watch_id": wid}},
        },
        "hint": ("events land in a bounded ring — poll with "
                 "target_manage(action='health_watch_poll', watch_id='"
                 + wid + "'), block on the next one with "
                 "target_manage(action='health_wait'), stop with "
                 "health_watch_stop"),
    })


async def do_health_watch_poll(ctx, *, watch_id: str,
                               since_seq: int = 0) -> str:
    state = _watch_state(ctx, watch_id)
    if state is None:
        return _j({"ok": False, "kind": "no_watch",
                   "error": f"health_watch_poll: unknown watch_id {watch_id!r}",
                   "hint": ("start one with "
                            "target_manage(action='health_watch_start') — "
                            "the response carries the watch_id")})
    events = [e for e in list(state["ring"]) if e["seq"] > int(since_seq)]
    return _j({"ok": True, "watch_id": state["watch_id"], "view": state["view"],
               "events": events, "seq": state["seq"],
               "quiet_since_s": round(max(0.0, _now() - state["last_event_ts"]),
                                      1),
               "polls": state["polls"], "last_error": state["last_error"]})


async def do_health_watch_stop(ctx, *, watch_id: str) -> str:
    state = _watch_state(ctx, watch_id)
    if state is None:
        return _j({"ok": False, "kind": "no_watch",
                   "error": f"health_watch_stop: unknown watch_id {watch_id!r}",
                   "hint": "list what you started via health_watch_poll ids"})
    task = state.get("task")
    if task is not None and not task.done():
        task.cancel()
        try:
            await asyncio.wait_for(task, timeout=2.0)
        except (asyncio.CancelledError, asyncio.TimeoutError):
            pass
    state["stopped"] = True
    state["stopped_reason"] = state.get("stopped_reason") or "stopped_by_caller"
    ctx._health_watches.pop(state["watch_id"], None)
    return _j({"ok": True, "watch_id": state["watch_id"], "view": state["view"],
               "polls": state["polls"], "final_seq": state["seq"],
               "stopped_reason": state["stopped_reason"]})


async def do_health_wait(ctx, *, name: str, timeout_s: float = 15.0) -> str:
    # Block until the view's health watch records anything — the
    # loop-friendly companion to health_watch_poll (see wait_connectable
    # for the MCP-deadline discipline: stay under ~60 s and re-call).
    view = ctx.session.resolve_view_name(name)
    state = _latest_watch_for(ctx, view)
    if state is None:
        return _j({"ok": False, "kind": "no_watch", "view": view,
                   "error": f"health_wait: no active health watch on {view!r}",
                   "hint": ("start one first: "
                            "target_manage(action='health_watch_start', "
                            "name=...)")})
    want = float(timeout_s or 15.0)
    capped = min(want, HEALTH_WAIT_MAX_S)
    deadline = _now() + capped
    started = _now()
    base = state["seq"]
    while True:
        events = [e for e in list(state["ring"]) if e["seq"] > base]
        if events:
            return _j({"ok": True, "changed": True, "view": view,
                       "watch_id": state["watch_id"], "events": events,
                       "elapsed_s": round(_now() - started, 3)})
        remaining = deadline - _now()
        if remaining <= 0:
            break
        await _sleep(min(0.2, remaining))
    out = {"ok": True, "changed": False, "view": view,
           "watch_id": state["watch_id"], "events": [],
           "elapsed_s": round(_now() - started, 3), "timeout_s": capped}
    if capped < want:
        out["note"] = (f"timeout_s={want:g} clamped to {capped:g} — the MCP "
                       "host's request deadline kills longer calls; loop "
                       "instead")
    return _j(out)


__all__ = [
    "DEFAULT_INTERVAL_S",
    "HEALTH_WAIT_MAX_S",
    "do_health_wait",
    "do_health_watch_poll",
    "do_health_watch_start",
    "do_health_watch_stop",
]
