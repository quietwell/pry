"""Trace session manager: lifecycle, lease heartbeats, adoption after a restart.

Two places hold state. The target (the agent's Trace service) knows whether a
session is armed, holds its store and its profiles. This orchestrator keeps a
:class:`~pry.trace.models.SessionRecord` per session it owns and a ``meta.json``
under ``artifacts/trace/<session>/``. The target is the source of truth for
whether a session is armed.

Invariants (each one is a test in tests/proc_trace):

* A heartbeat is the only thing that extends a lease, and it runs only while the
  session is ``running``. Stop cancels the heartbeat task and waits for it
  BEFORE asking the target to stop, so no heartbeat can land after the stop.
* Heartbeat failures are counted. After ``max_heartbeat_failures`` in a row the
  session becomes ``lease_lost`` and its loop exits; it is never heartbeated
  again by this process. The target disarms when the lease lapses.
* Stopping without reaching the target leaves ``stopped_unverified``: no
  heartbeat is running, so the driver lease disarms the trace by itself.
* After an orchestrator restart, sessions the target still runs are adopted and
  heartbeated again (the operator's trace resumes). A session whose meta says a
  stop was under way is stopped, not resumed.
* Nothing here raises into the caller. Failures are dicts with ``ok: False``, a
  ``class`` and a ``kind``.

Everything external (the target client, the clock, the sleep used by the
heartbeat loop, the gate) is injectable so the state machine is testable.
"""

from __future__ import annotations

import asyncio
import calendar
import contextlib
import json
import logging
import os
import re
import shutil
import time
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any

from ..agent_client._errors import AgentRpcError
from .models import (ALL_CLASSES, CAPTURE_KINDS, CLASSES, DEFAULT_CLASSES,
                     DRIVER_STATS_KIND, FILE_CAPTURE_DRIVER_MAX,
                     LOSS_COUNTERS, SYSCALL_CLASSES, SYSCALL_COST, SYSCALL_REFUSALS,
                     TERMINAL_STATES, SessionRecord, filetime_to_iso,
                     driver_stats_hint, is_driver_stats_unavailable, session_loss, utc_iso)

log = logging.getLogger("pry.trace.session")

__all__ = [
    "LEASE_MAX_MS",
    "LEASE_MIN_MS",
    "TraceSessionManager",
    "clamp_lease",
    "json_text",
    "parse_classes",
    "parse_target",
    "payload_ceiling",
    "refusal",
    "resolve_capture",
    "resolve_classes",
    "transport_failure",
    "valid_session_id",
]

#: Driver lease bounds (PRY_TRACE_START_IN.LeaseMs: min 2000, max 600000).
LEASE_MIN_MS = 2000
LEASE_MAX_MS = 600000
MAX_IMAGE_GLOBS = 4          # driver PRY_TRACE_MAX_GLOBS
MAX_PIDS = 16                # driver PRY_TRACE_MAX_PIDS
GLOB_MAX_CHARS = 127         # driver PRY_TRACE_GLOB_CCH minus the NUL
_SID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
_TARGET_KEYS = frozenset({"image", "pids", "follow_children", "match_existing"})
_ACTIVE_STATES = frozenset({"running", "lease_lost", "stopping"})
#: Agent answers meaning "no such session on the target".
_GONE_KINDS = frozenset({"not_found", "not_running", "unknown_session"})


def valid_session_id(session_id: Any) -> bool:
    """Agent session ids are ``trc-…`` style words. They name a local directory,
    so only letters, digits, '_' and '-' get through (no separators, no dots)."""
    return bool(_SID_RE.match(str(session_id or "")))


def refusal(cls: str, kind: str, message: str, hint: str = "", **extra: Any) -> dict[str, Any]:
    """A failed result: ``class`` is the coarse error class, ``kind`` the fine one."""
    out: dict[str, Any] = {"ok": False, "class": cls, "kind": kind, "error": message}
    if hint:
        out["hint"] = hint
    out.update(extra)
    return out


def json_text(raw: Any, name: str = "") -> tuple[Any, str]:
    """A structured argument that arrived as JSON text, parsed.

    A client holding a stale tool schema sends dicts and lists as text. Text whose first
    character is ``{`` or ``[`` is parsed; anything else comes back unchanged. Text that
    does not parse is ``(None, problem)``, with the problem worded for the caller to
    prefix with the argument name (``name`` only labels the error when given)."""
    if not isinstance(raw, str):
        return raw, ""
    text = raw.strip()
    if not text or text[0] not in "{[":
        return raw, ""
    try:
        return json.loads(text), ""
    except ValueError as exc:
        label = f"{name} " if name else ""
        return None, f"{label}is not valid JSON ({exc})"


def parse_target(target: Any) -> tuple[dict[str, Any] | None, str]:
    """Validate a start target. Returns (normalised target, "") or (None, problem).

    The target may also arrive as JSON text (see :func:`json_text`)."""
    target, problem = json_text(target, "target")
    if problem:
        return None, problem
    if not isinstance(target, dict) or not target:
        return None, ("target must be an object such as {'image': ['notepad*.exe']} "
                      "or {'pids': [1234]}")
    unknown = sorted(set(target) - _TARGET_KEYS)
    if unknown:
        return None, f"unknown target key(s): {', '.join(unknown)}"
    raw_globs = target.get("image", [])
    if isinstance(raw_globs, str):
        raw_globs = [raw_globs]
    if not isinstance(raw_globs, list):
        return None, "target.image must be a glob string or a list of globs"
    if len(raw_globs) > MAX_IMAGE_GLOBS:
        return None, f"at most {MAX_IMAGE_GLOBS} image globs per session"
    globs: list[str] = []
    for glob in raw_globs:
        if not isinstance(glob, str) or not glob.strip():
            return None, "image globs must be non-empty strings"
        if len(glob) > GLOB_MAX_CHARS:
            return None, f"an image glob is longer than {GLOB_MAX_CHARS} characters"
        if any(ord(ch) < 32 for ch in glob):
            return None, "image globs must not contain control characters"
        globs.append(glob.strip())
    raw_pids = target.get("pids", [])
    if not isinstance(raw_pids, list):
        return None, "target.pids must be a list of process ids"
    if len(raw_pids) > MAX_PIDS:
        return None, f"at most {MAX_PIDS} pids per session"
    pids: list[int] = []
    for pid in raw_pids:
        if isinstance(pid, bool) or not isinstance(pid, int) or not 1 <= pid <= 0xFFFFFFFF:
            return None, "pids must be integers 1..4294967295"
        pids.append(pid)
    if not globs and not pids:
        return None, "target needs at least one image glob or one pid"
    follow = target.get("follow_children", True)
    match = target.get("match_existing", True)
    if not isinstance(follow, bool) or not isinstance(match, bool):
        return None, "follow_children and match_existing must be true or false"
    return {"image": globs, "pids": pids, "follow_children": follow,
            "match_existing": match}, ""


#: resolve_classes modes. default: the caller named none; all: classes='all'; explicit:
#: a named list. Only the first two drop a class the agent lacks (with a warning).
CLASS_MODE_DEFAULT = "default"
CLASS_MODE_ALL = "all"
CLASS_MODE_EXPLICIT = "explicit"


def resolve_classes(raw: Any) -> tuple[tuple[str, ...] | None, str, str]:
    """Requested event classes as (classes, problem, mode).

    No classes: the default set (:data:`DEFAULT_CLASSES`). ``'all'`` (a string or
    a list holding it): every class the orchestrator knows. A named list is
    taken as written. Unknown names are a problem, never silently dropped. A list
    may also arrive as JSON text, e.g. ``'["proc", "file"]'``."""
    raw, problem = json_text(raw, "classes")
    if problem:
        return None, problem, ""
    if raw is None or (isinstance(raw, (str, list, tuple)) and len(raw) == 0):
        return DEFAULT_CLASSES, "", CLASS_MODE_DEFAULT
    if isinstance(raw, str):
        if raw.strip().lower() == "all":
            return ALL_CLASSES, "", CLASS_MODE_ALL
        raw = [raw]
    if not isinstance(raw, (list, tuple)):
        return None, "classes must be a list of class names, or 'all'", ""
    out: list[str] = []
    for cls in raw:
        name = str(cls).strip().lower()
        if name == "all":
            return ALL_CLASSES, "", CLASS_MODE_ALL
        if name not in CLASSES:
            return None, f"unknown class {cls!r}; valid: {', '.join(CLASSES)}, or 'all'", ""
        if name not in out:
            out.append(name)
    return tuple(out), "", CLASS_MODE_EXPLICIT


def parse_classes(raw: Any) -> tuple[tuple[str, ...] | None, str]:
    """(classes, problem) for a requested class list; see :func:`resolve_classes`."""
    classes, problem, _mode = resolve_classes(raw)
    return classes, problem


def payload_ceiling(cfg: Any) -> int:
    """Largest payload one event may carry, in bytes: the retrieval cap
    (trace.max_payload_bytes) under the hard ceiling (trace.hard_max_payload_bytes)."""
    return max(1, min(int(cfg.max_payload_bytes), int(cfg.hard_max_payload_bytes)))


def resolve_capture(raw: Any, cfg: Any) -> tuple[dict[str, int], str, list[str]]:
    """``capture=`` as ``({kind: bytes}, problem, warnings)``; kinds that are off are absent.

    Accepted: nothing (off); ``'file_write'`` or a list of kind names (on, default
    size); ``{'file_write': True}`` (on, default size); ``{'file_write': N}`` (N
    bytes; 0 or False is off). Every size is clamped to :func:`payload_ceiling` and to
    the driver's own cap per write, and a clamp is reported in the warnings. The
    dict form may also arrive as JSON text, e.g. ``'{"file_write": 4096}'``."""
    raw, problem = json_text(raw, "capture")
    if problem:
        return {}, problem, []
    if raw is None or raw is False or raw == "" or raw == {} or raw == []:
        return {}, "", []
    spec: dict[str, Any] = {}
    if isinstance(raw, str):
        text = raw.strip().lower()
        if text in ("off", "none", "0"):
            return {}, "", []
        for part in text.split(","):
            if part.strip():
                spec[part.strip()] = True
    elif isinstance(raw, (list, tuple)):
        for part in raw:
            spec[str(part).strip().lower()] = True
    elif isinstance(raw, dict):
        for key, value in raw.items():
            spec[str(key).strip().lower()] = value
    else:
        return {}, "capture must be 'file_write', a list of kinds, or {'file_write': <bytes>}", []
    unknown = sorted(k for k in spec if k not in CAPTURE_KINDS)
    if unknown:
        return {}, (f"unknown capture kind(s) {', '.join(unknown)}; supported: "
                    f"{', '.join(CAPTURE_KINDS)} (registry data and process arguments are "
                    "not captured yet)"), []
    ceiling = min(payload_ceiling(cfg), FILE_CAPTURE_DRIVER_MAX)
    out: dict[str, int] = {}
    warnings: list[str] = []
    for kind, value in spec.items():
        if value is None or value is True:
            size = ceiling
        elif value is False:
            continue
        elif isinstance(value, bool):
            continue
        else:
            try:
                asked = int(str(value).strip())
            except ValueError:
                return {}, f"capture {kind} must be true or a byte count", []
            if asked < 0:
                return {}, f"capture {kind} must be a byte count of 0 or more", []
            if asked == 0:
                continue
            size = min(asked, ceiling)
            if asked > ceiling:
                warnings.append(f"capture {kind}: {asked} bytes clamped to {size} (trace."
                                f"max_payload_bytes={cfg.max_payload_bytes}, hard_max_payload_"
                                f"bytes={cfg.hard_max_payload_bytes}, driver cap "
                                f"{FILE_CAPTURE_DRIVER_MAX})")
        out[kind] = size
    return out, "", warnings


def _epoch_of(text: Any) -> float | None:
    """Unix seconds for an ISO ``YYYY-MM-DDTHH:MM:SSZ`` string written by utc_iso."""
    try:
        when = time.strptime(str(text), "%Y-%m-%dT%H:%M:%SZ")
    except (TypeError, ValueError):
        return None
    return float(calendar.timegm(when))


def _agent_class(res: dict[str, Any]) -> str:
    """Coarse class of an agent-side failure: a missing Trace service, or a class the
    agent does not provide, is unavailable; a malformed argument the agent refused is
    ``bad_arg`` (e.g. an unknown store name); anything else failed."""
    kind = res.get("agent_kind") or res.get("kind") or ""
    if kind in ("agent_version", "classes_unavailable"):
        return "unavailable"
    if kind in ("bad_arg", "bad_argument", "invalid_argument"):
        return "bad_arg"
    return "failed"


def driver_stats_refusal(res: dict[str, Any], machine: str = "") -> dict[str, Any] | None:
    """The agent's "driver stats unavailable: <status>" answer as a retryable refusal, or None.

    It is its own kind, never ``classes_unavailable``: the agent could not read the driver's
    capability or stats, so no class was checked. A class the agent really lacks is still
    reported as classes_unavailable."""
    if not is_driver_stats_unavailable(res):
        return None
    message = str(res.get("error") or "").strip() or "driver stats unavailable"
    extra: dict[str, Any] = {"retryable": True}
    if machine:
        extra["machine"] = machine
    return refusal("transient", DRIVER_STATS_KIND, message, driver_stats_hint(message), **extra)


def _start_refusal(res: dict[str, Any], machine: str) -> dict[str, Any]:
    """The agent's refusal of a start. The syscall source's refusal kinds (vbs_hvci_on,
    kernel_debugger, build_not_allowlisted, calibration_failed, logger_or_pmc_busy, ...)
    keep their kind and get the class and hint :data:`SYSCALL_REFUSALS` gives them."""
    stats = driver_stats_refusal(res, machine)
    if stats is not None:
        return stats
    kind = str(res.get("agent_kind") or res.get("kind") or "start_refused")
    message = res.get("error") or "the target refused to start the trace"
    if kind in SYSCALL_REFUSALS:
        cls, hint = SYSCALL_REFUSALS[kind]
        return refusal(cls, kind, str(message), hint, machine=machine,
                       **({"retryable": True} if cls == "transient" else {}))
    return refusal(_agent_class(res), kind, message, machine=machine)


def clamp_lease(requested: int, default: int) -> int:
    """Heartbeat lease in ms: the requested value (0 = the configured default)
    clamped to the driver's range."""
    value = int(requested or default)
    return max(LEASE_MIN_MS, min(LEASE_MAX_MS, value))


def transport_failure(exc: BaseException) -> dict[str, Any]:
    """A failure to reach the agent (not an answer from it)."""
    if isinstance(exc, AgentRpcError) and exc.kind == "not_supported":
        return {"ok": False, "transport": True, "class": "unavailable",
                "kind": "agent_version", "error": "the agent has no Trace service",
                "hint": "rebuild and redeploy the agent with the proc_trace service"}
    text = str(getattr(exc, "error_text", "") or exc) or type(exc).__name__
    return {"ok": False, "transport": True, "class": "transient", "kind": "unreachable",
            "error": text, "retryable": True,
            "hint": "the target did not answer; retry, or check target_manage(action='status')"}


def _session_view(s: dict[str, Any], rec: SessionRecord | None) -> dict[str, Any]:
    caps = s.get("caps") or {}
    # A running session's lease is known only when the agent says so. Zero (or no field) from
    # a running session means the agent did not report it, for example because its driver
    # stats read failed: that is unknown, never a zero lease. A stopped session's zero is real.
    lease_raw = int(s.get("lease_remaining_ms") or 0)
    lease: int | None = lease_raw
    if str(s.get("state") or "") == "running" and lease_raw <= 0:
        lease = None
    out: dict[str, Any] = {
        "session": s.get("session_id", ""),
        "state": s.get("state", ""),
        "label": s.get("label", ""),
        "events_stored": int(s.get("events_stored") or 0),
        "bytes_stored": int(s.get("bytes_stored") or 0),
        "dropped": int(s.get("dropped") or 0),
        "gaps": int(s.get("gaps") or 0),
        "tracked_pids": int(s.get("tracked_pids") or 0),
        "classes_registered": list(s.get("classes_registered") or []),
        "started_filetime": int(s.get("start_time") or 0),
        "started_utc": filetime_to_iso(s.get("start_time")),
        "lease_remaining_ms": lease,
        "lease_known": lease is not None,
        "reason_stopped": s.get("reason_stopped", ""),
        "caps": {k: int(v or 0) for k, v in caps.items()},
        "driver_session": int(s.get("driver_session") or 0),
        "start_seq": int(s.get("start_seq") or 0),
        "last_seq": int(s.get("last_seq") or 0),
        "events_emitted": int(s.get("events_emitted") or 0),
        "events_filtered": int(s.get("events_filtered") or 0),
    }
    # the loss fields are newer than the rest; an agent without them reports zero
    loss = session_loss(s)
    out.update({k: loss[k] for k in LOSS_COUNTERS})
    out["informer_dropped_by"] = loss["informer_dropped_by"]
    out["coverage_notes"] = loss["coverage_notes"]
    out["driver"] = loss["driver"]
    syscall = dict(loss["syscall"])
    # the cost is stated for every session that asked for the syscall source, even one the
    # target did not report on (the cost is paid by the request, not by the answer)
    requested = rec is not None and any(c in SYSCALL_CLASSES for c in rec.classes)
    syscall["requested"] = requested
    if requested:
        syscall["cost"] = SYSCALL_COST
    out["syscall"] = syscall
    if rec is not None:
        out.update(machine=rec.machine, view=rec.view, local_state=rec.state,
                   heartbeat_failures=rec.heartbeat_failures, adopted=rec.adopted,
                   verified=rec.verified, capture=dict(rec.capture))
    return out


class TraceSessionManager:
    """One per orchestrator: every trace session this process has started or adopted."""

    def __init__(self, *, cfg: Any, base_dir: Path,
                 client_for: Callable[[str], Any] | None = None,
                 gate: Callable[[str], dict[str, Any] | None] | None = None,
                 on_event: Callable[[str, dict[str, Any]], Any] | None = None,
                 clock: Callable[[], float] = time.time,
                 sleep: Callable[[float], Awaitable[Any]] = asyncio.sleep,
                 max_heartbeat_failures: int = 3) -> None:
        self.cfg = cfg                      # TraceConfig
        self.base_dir = Path(base_dir)
        self._client_for = client_for or (lambda _view: None)
        self._gate = gate
        self._on_event = on_event
        self._clock = clock
        self._sleep = sleep
        self._max_failures = max(1, int(max_heartbeat_failures))
        self._sessions: dict[str, SessionRecord] = {}
        self._locks: dict[str, asyncio.Lock] = {}

    # ------------------------------------------------------------ plumbing --

    def _lock(self, key: str) -> asyncio.Lock:
        return self._locks.setdefault(key, asyncio.Lock())

    def _event(self, event: str, /, **payload: Any) -> None:
        """Ledger / op-log hook. Payloads carry ids, counts and categories, never values."""
        if self._on_event is None:
            return
        try:
            self._on_event(event, payload)
        except Exception:  # noqa: BLE001 - auditing must not break the state machine
            log.exception("trace on_event hook failed")

    def _now(self) -> str:
        return utc_iso(self._clock())

    def _safe_client(self, view: str) -> Any:
        try:
            return self._client_for(view)
        except Exception:  # noqa: BLE001 - an unresolvable view is just "not connected"
            return None

    def get(self, session_id: str) -> SessionRecord | None:
        return self._sessions.get(session_id)

    def running_count(self, machine: str) -> int:
        return sum(1 for r in self._sessions.values()
                   if r.machine == machine and r.state in _ACTIVE_STATES)

    # --------------------------------------------------- local bookkeeping --

    def _meta_path(self, session_id: str) -> Path:
        return self.base_dir / session_id / "meta.json"

    def session_dir(self, session_id: str) -> Path:
        """artifacts/trace/<session> for a valid session id (ValueError otherwise)."""
        if not valid_session_id(session_id):
            raise ValueError("invalid session id")
        return self.base_dir / session_id

    def _persist(self, rec: SessionRecord) -> None:
        try:
            directory = self.session_dir(rec.session_id)
            directory.mkdir(parents=True, exist_ok=True)
            tmp = directory / "meta.json.tmp"
            tmp.write_text(json.dumps(rec.meta(), indent=2, sort_keys=True), encoding="utf-8")
            os.replace(tmp, directory / "meta.json")
        except (OSError, ValueError):
            log.warning("could not persist trace meta for %s", rec.session_id)

    def _touch(self, rec: SessionRecord) -> None:
        rec.updated_utc = self._now()
        self._persist(rec)

    def load_meta(self, session_id: str) -> dict[str, Any] | None:
        if not valid_session_id(session_id):
            return None
        try:
            data = json.loads(self._meta_path(session_id).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        return data if isinstance(data, dict) else None

    def list_local(self) -> list[SessionRecord]:
        """Sessions this process knows: in memory, plus every meta.json on disk."""
        known: dict[str, SessionRecord] = dict(self._sessions)
        if self.base_dir.is_dir():
            for entry in self.base_dir.iterdir():
                if not entry.is_dir() or entry.name in known:
                    continue
                meta = self.load_meta(entry.name)
                if meta and meta.get("session_id") == entry.name:
                    known[entry.name] = SessionRecord.from_meta(meta)
        return sorted(known.values(), key=lambda r: (r.started_utc, r.session_id),
                      reverse=True)

    def sweep_local(self, *, retention_days: float | None = None) -> dict[str, Any]:
        """Delete local directories of finished sessions older than retention."""
        days = float(self.cfg.retention_days if retention_days is None else retention_days)
        cutoff = self._clock() - 86400.0 * days
        removed: list[str] = []
        if not self.base_dir.is_dir():
            return {"removed": removed}
        for entry in self.base_dir.iterdir():
            if not entry.is_dir() or not valid_session_id(entry.name):
                continue
            live = self._sessions.get(entry.name)
            if live is not None and live.state in _ACTIVE_STATES:
                continue
            meta = self.load_meta(entry.name)
            if not meta or meta.get("state") not in TERMINAL_STATES:
                continue
            updated = _epoch_of(meta.get("updated_utc"))
            if updated is None:
                try:
                    updated = self._meta_path(entry.name).stat().st_mtime
                except OSError:
                    continue
            if updated >= cutoff:
                continue
            shutil.rmtree(entry, ignore_errors=True)
            self._sessions.pop(entry.name, None)
            removed.append(entry.name)
        return {"removed": removed}

    # ---------------------------------------------------------- heartbeats --

    def _heartbeat_alive(self, rec: SessionRecord) -> bool:
        return rec.task is not None and not rec.task.done()

    def _start_heartbeat(self, rec: SessionRecord) -> None:
        rec.task = asyncio.ensure_future(self._heartbeat_loop(rec))

    async def _cancel_heartbeat(self, rec: SessionRecord) -> None:
        task = rec.task
        rec.task = None
        if task is None or task is asyncio.current_task():
            return
        if not task.done():
            task.cancel()
        with contextlib.suppress(asyncio.CancelledError, Exception):
            await task

    async def _heartbeat_loop(self, rec: SessionRecord) -> None:
        """Keep one session's lease alive every lease_ms/3 while it is running.

        Re-checks the state after every await, so a stop that began while a
        heartbeat was in flight is never followed by another heartbeat."""
        interval = max(0.5, rec.lease_ms / 3000.0)
        try:
            while True:
                await self._sleep(interval)
                if rec.stop_requested or rec.state != "running":
                    return
                client = self._safe_client(rec.view)
                if client is None:
                    res: dict[str, Any] = {"ok": False, "transport": True,
                                           "error": "view not connected"}
                else:
                    res = await self._rpc(client.trace_heartbeat(rec.session_id,
                                                                 lease_ms=rec.lease_ms))
                if rec.stop_requested or rec.state != "running":
                    return
                if res.get("ok"):
                    rec.heartbeat_failures = 0
                    rec.lease_remaining_ms = int(res.get("remaining_ms") or 0)
                    continue
                if not res.get("transport") and res.get("agent_kind") in _GONE_KINDS:
                    rec.state = "gone"
                    rec.verified = True
                    rec.reason_stopped = f"target: {res.get('agent_kind')}"
                    self._touch(rec)
                    self._event("trace_session_gone", session_id=rec.session_id,
                                machine=rec.machine)
                    return
                rec.heartbeat_failures += 1
                if rec.heartbeat_failures >= self._max_failures:
                    rec.state = "lease_lost"
                    rec.verified = False
                    self._touch(rec)
                    self._event("trace_lease_lost", session_id=rec.session_id,
                                machine=rec.machine, failures=rec.heartbeat_failures)
                    return
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001 - a heartbeat must never take the orchestrator down
            log.exception("trace heartbeat for %s stopped unexpectedly", rec.session_id)
            if rec.state == "running":
                rec.state = "lease_lost"
                rec.verified = False
                self._touch(rec)

    async def _rpc(self, awaitable: Awaitable[Any]) -> dict[str, Any]:
        """Await one client call; transport failures become dicts, never raise."""
        try:
            return await awaitable
        except asyncio.CancelledError:
            raise
        except (AgentRpcError, Exception) as exc:  # noqa: BLE001
            return transport_failure(exc)

    async def call(self, awaitable: Awaitable[Any]) -> dict[str, Any]:
        """Public form of :meth:`_rpc` for the tool layer's unary calls."""
        return await self._rpc(awaitable)

    async def profile_set(self, client: Any, profile: dict[str, Any]) -> dict[str, Any]:
        return await self._rpc(client.trace_profile_set(profile))

    async def profile_list(self, client: Any) -> dict[str, Any]:
        return await self._rpc(client.trace_profile_list())

    async def profile_delete(self, client: Any, name: str) -> dict[str, Any]:
        return await self._rpc(client.trace_profile_delete(name))

    # ------------------------------------------------------------- start --

    async def start(self, *, view: str, client: Any, machine: str, target: Any,
                    classes: Any = None, lease_ms: int = 0, max_events: int = 0,
                    max_bytes: int = 0, label: str = "", profile: str = "",
                    capture: Any = None,
                    options: dict[str, str] | None = None) -> dict[str, Any]:
        """Arm a trace. Starts on one machine are serialised so the session cap
        cannot be overrun by two calls that both count the same armed sessions.
        ``options`` are extra agent start options (the syscall source's), merged with
        the capture option; the caller has already validated them."""
        async with self._lock(f"start:{machine}"):
            return await self._start(view=view, client=client, machine=machine, target=target,
                                     classes=classes, lease_ms=lease_ms, max_events=max_events,
                                     max_bytes=max_bytes, label=label, profile=profile,
                                     capture=capture, options=options)

    async def _start_once(self, client: Any, spec: dict[str, Any], classes: list[str], *,
                          lease: int, events_cap: int, bytes_cap: int, label: str,
                          options: dict[str, str] | None) -> dict[str, Any]:
        return await self._rpc(client.trace_start(
            image_globs=spec["image"], pids=spec["pids"], classes=classes,
            follow_children=spec["follow_children"], match_existing=spec["match_existing"],
            lease_ms=lease, ring_mib=int(self.cfg.ring_mib), max_events=max(1, events_cap),
            max_bytes=max(1, bytes_cap), retention_days=int(self.cfg.retention_days),
            label=label, options=options))

    async def _start(self, *, view: str, client: Any, machine: str, target: Any,
                     classes: Any = None, lease_ms: int = 0, max_events: int = 0,
                     max_bytes: int = 0, label: str = "", profile: str = "",
                     capture: Any = None,
                     options: dict[str, str] | None = None) -> dict[str, Any]:
        if self._gate is None:
            return refusal("denied", "gate_missing",
                           "no trace gate is configured for this orchestrator",
                           "trace starts are gated by security.allow_trace; the "
                           "orchestrator wires the gate")
        gated = self._gate(machine)
        if gated:
            return gated
        if client is None:
            return refusal("unavailable", "not_connected",
                           f"target view {view!r} is not connected",
                           f"target_manage(action='connect', name={view!r})")
        spec, problem = parse_target(target)
        if spec is None:
            return refusal("bad_arg", "bad_arg", problem,
                           "trace_manage(action='actions', verb='start') shows the shape")
        cls_tuple, problem, mode = resolve_classes(classes)
        if cls_tuple is None:
            return refusal("bad_arg", "bad_arg", problem)
        caps, problem, warnings = resolve_capture(capture, self.cfg)
        if problem:
            return refusal("bad_arg", "bad_arg", problem,
                           "trace_manage(action='actions', verb='start') shows capture=")
        if caps and "file" not in cls_tuple:
            return refusal("bad_arg", "bad_arg",
                           "capture 'file_write' needs the file class: add 'file' to classes=")
        for name, value in (("lease_ms", lease_ms), ("max_events", max_events),
                            ("max_bytes", max_bytes)):
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                return refusal("bad_arg", "bad_arg", f"{name} must be a non-negative integer")
        armed = self.running_count(machine)
        if armed >= int(self.cfg.max_sessions):
            return refusal("denied", "too_many_sessions",
                           f"{armed} trace session(s) already active on {machine!r} "
                           f"(trace.max_sessions={self.cfg.max_sessions})",
                           "stop one first: trace_manage(action='list')")
        lease = clamp_lease(lease_ms, int(self.cfg.lease_ms))
        events_cap = min(int(max_events or self.cfg.max_events), int(self.cfg.max_events))
        bytes_cap = min(int(max_bytes or self.cfg.max_session_bytes),
                        int(self.cfg.hard_max_session_bytes))
        label_text = str(label or "")[:200]
        merged: dict[str, str] = {}
        if caps.get("file_write"):
            merged["capture_file_write"] = str(caps["file_write"])
        merged.update({str(k): str(v) for k, v in (options or {}).items()})
        options = merged or None
        attempt = list(cls_tuple)
        dropped: list[str] = []
        res = await self._start_once(client, spec, attempt, lease=lease, events_cap=events_cap,
                                     bytes_cap=bytes_cap, label=label_text, options=options)
        if res.get("transport"):
            return {**res, "machine": machine, "view": view}
        if not res.get("ok"):
            return _start_refusal(res, machine)
        unavailable = [str(c) for c in (res.get("classes_unavailable") or [])]
        stats = driver_stats_refusal(res, machine) if unavailable else None
        if stats is not None:
            # The agent could not read its driver stats, so 'unavailable' is not a verdict on
            # the classes: undo the armed start and say so with the retryable kind instead.
            sid_stats = str(res.get("session_id") or "")
            rolled = await self._rollback(client, sid_stats) if sid_stats else {"ok": True}
            stats["rolled_back"] = bool(rolled.get("ok"))
            stats["residue"] = [] if rolled.get("ok") or not sid_stats else [sid_stats]
            return stats
        if unavailable:
            # The first start armed whatever the agent could provide. Undo it, then
            # either start again without the unavailable defaults (or 'all' extras),
            # or refuse: a named class is never dropped silently.
            sid0 = str(res.get("session_id") or "")
            rolled = await self._rollback(client, sid0) if sid0 else {"ok": True}
            residue = [] if rolled.get("ok") or not sid0 else [sid0]
            left = [c for c in attempt if c not in unavailable]
            can_drop = (mode != CLASS_MODE_EXPLICIT and bool(left) and bool(rolled.get("ok"))
                        and not (caps and "file" in unavailable))
            if not can_drop:
                if not rolled.get("ok"):
                    hint = "the first start could not be undone: trace_manage(action='audit') shows what is left"
                elif mode == CLASS_MODE_EXPLICIT:
                    hint = ("drop them from classes= (the default is proc, thread, image, file, "
                            "reg, handle)")
                elif caps and "file" in unavailable:
                    hint = "capture= needs the file class, which this agent lacks: start without capture="
                else:
                    hint = "no class this agent provides is left to trace: name the classes it has"
                return refusal("unavailable", "classes_unavailable",
                               f"this agent cannot trace: {', '.join(unavailable)}", hint,
                               classes_unavailable=unavailable,
                               classes_registered=list(res.get("classes_registered") or []),
                               rolled_back=bool(rolled.get("ok")), residue=residue)
            dropped = unavailable
            attempt = left
            if mode == CLASS_MODE_ALL:
                warnings.append("classes='all': left out " + ", ".join(dropped)
                                + " (this agent does not provide them)")
            else:
                warnings.append("default classes this agent does not provide were left out: "
                                + ", ".join(dropped) + f"; tracing {', '.join(attempt)}")
            res = await self._start_once(client, spec, attempt, lease=lease,
                                         events_cap=events_cap, bytes_cap=bytes_cap,
                                         label=label_text, options=options)
            if res.get("transport"):
                return {**res, "machine": machine, "view": view}
            if not res.get("ok"):
                return _start_refusal(res, machine)
            again = [str(c) for c in (res.get("classes_unavailable") or [])]
            stats2 = driver_stats_refusal(res, machine) if again else None
            if stats2 is not None:
                sid2 = str(res.get("session_id") or "")
                rolled = await self._rollback(client, sid2) if sid2 else {"ok": True}
                stats2["rolled_back"] = bool(rolled.get("ok"))
                stats2["residue"] = [] if rolled.get("ok") or not sid2 else [sid2]
                return stats2
            if again:
                sid1 = str(res.get("session_id") or "")
                rolled = await self._rollback(client, sid1) if sid1 else {"ok": True}
                return refusal("unavailable", "classes_unavailable",
                               f"this agent cannot trace: {', '.join(again)}",
                               classes_unavailable=again,
                               rolled_back=bool(rolled.get("ok")),
                               residue=[] if rolled.get("ok") or not sid1 else [sid1])
        sid = str(res.get("session_id") or "")
        if not valid_session_id(sid) or sid in self._sessions:
            rolled = await self._rollback(client, sid) if sid else {"ok": True}
            return refusal("failed", "bad_agent_reply",
                           "the agent returned an unusable session id",
                           residue=[] if rolled.get("ok") or not sid else [sid])
        now = self._now()
        rec = SessionRecord(
            session_id=sid, machine=machine, view=view, label=label_text, classes=tuple(attempt),
            target=spec, lease_ms=lease, state="running", profile=str(profile or ""),
            started_utc=now, updated_utc=now,
            driver_session=int(res.get("driver_session") or 0),
            start_seq=int(res.get("start_seq") or 0), adopted=False, capture=dict(caps))
        self._sessions[sid] = rec
        self._persist(rec)
        self._start_heartbeat(rec)
        self._event("trace_started", session_id=sid, machine=machine,
                    classes=list(attempt), lease_ms=lease, capture=sorted(caps),
                    adopted_existing=int(res.get("adopted_existing") or 0))
        return {
            "ok": True, "session": sid, "state": "running", "machine": machine, "view": view,
            "label": label_text, "target": spec, "classes": list(attempt),
            "classes_requested": list(cls_tuple), "mode": mode,
            "classes_registered": list(res.get("classes_registered") or []),
            "classes_unavailable": dropped, "adopted_existing": int(res.get("adopted_existing") or 0),
            "capture": dict(caps), "warnings": warnings,
            "driver_session": rec.driver_session, "start_seq": rec.start_seq,
            "lease": {"lease_ms": lease, "heartbeat_every_ms": lease // 3},
            "caps": {"max_events": max(1, events_cap), "max_bytes": max(1, bytes_cap),
                     "retention_days": int(self.cfg.retention_days),
                     "ring_mib": int(self.cfg.ring_mib)},
        }

    def capture_for(self, session_id: str) -> dict[str, int] | None:
        """Payload capture a session was started with: {} when it was off, None when
        this orchestrator has no record of the session at all."""
        rec = self._sessions.get(session_id)
        if rec is not None:
            return dict(rec.capture)
        if not valid_session_id(session_id):
            return None
        meta = self.load_meta(session_id)
        if meta is None or meta.get("session_id") != session_id:
            return None
        return {str(k): int(v or 0) for k, v in (meta.get("capture") or {}).items()
                if int(v or 0) > 0}

    async def _rollback(self, client: Any, session_id: str) -> dict[str, Any]:
        """Undo a start the orchestrator refuses to keep (no heartbeat ever ran)."""
        stop = await self._rpc(client.trace_stop(session_id, keep_ring=False,
                                                 reason="classes_unavailable"))
        purge = await self._rpc(client.trace_purge(session_id))
        return {"ok": bool(stop.get("ok")) and bool(purge.get("ok"))}

    # -------------------------------------------------------------- stop --

    def _unverified(self, rec: SessionRecord | None, session_id: str, why: str) -> dict[str, Any]:
        lease = rec.lease_ms if rec is not None else int(self.cfg.lease_ms)
        if rec is not None:
            rec.state = "stopped_unverified"
            rec.verified = False
            rec.reason_stopped = "stop requested; target not reached"
            self._touch(rec)
        self._event("trace_stop_unverified", session_id=session_id,
                    machine=rec.machine if rec is not None else "")
        return refusal("transient", "unreachable",
                       f"could not reach the target to stop {session_id}: {why}",
                       f"no heartbeat is running, so the driver lease ({lease} ms) lapses "
                       "and disarms the trace; check target_manage(action='status') then "
                       "trace_manage(action='audit')",
                       session=session_id, state="stopped_unverified", verified=False,
                       retryable=True)

    async def stop(self, *, session_id: str, client: Any | None, keep: bool = True,
                   reason: str = "user") -> dict[str, Any]:
        if not valid_session_id(session_id):
            return refusal("bad_arg", "bad_arg", "session_id is required (for example trc-...)")
        async with self._lock(session_id):
            rec = self._sessions.get(session_id)
            if rec is not None:
                rec.stop_requested = True
                await self._cancel_heartbeat(rec)      # nothing may extend the lease now
                rec.state = "stopping"
                self._touch(rec)
            if client is None:
                return self._unverified(rec, session_id, "target view is not connected")
            res = await self._rpc(client.trace_stop(session_id, keep_ring=True, reason=reason))
            if res.get("transport"):
                return self._unverified(rec, session_id, str(res.get("error") or "unreachable"))
            if not res.get("ok"):
                if res.get("agent_kind") in _GONE_KINDS:
                    if rec is not None:
                        rec.state = "gone"
                        rec.verified = True
                        rec.reason_stopped = f"target: {res.get('agent_kind')}"
                        self._touch(rec)
                    return {"ok": True, "session": session_id, "state": "gone",
                            "verified": True, "kept": keep, "purged": False,
                            "note": "the target has no such session; nothing was armed"}
                if rec is not None:
                    rec.state = "stopped_unverified"
                    rec.verified = False
                    self._touch(rec)
                return refusal(_agent_class(res), res.get("agent_kind") or res.get("kind") or "stop_refused",
                               res.get("error") or "the target refused to stop the trace",
                               session=session_id, state="stopped_unverified", verified=False)
            reason_stopped = str(res.get("reason_stopped") or reason)
            if rec is not None:
                rec.state = "stopped"
                rec.verified = True
                rec.reason_stopped = reason_stopped
            out: dict[str, Any] = {
                "ok": True, "session": session_id, "state": "stopped", "verified": True,
                "reason_stopped": reason_stopped,
                "events_stored": int(res.get("events_stored") or 0),
                "bytes_stored": int(res.get("bytes_stored") or 0),
                "dropped": int(res.get("dropped") or 0),
                "tracked_at_stop": int(res.get("tracked_at_stop") or 0),
                "kept": bool(keep), "purged": False,
            }
            if not keep:
                purge = await self._rpc(client.trace_purge(session_id))
                if purge.get("ok"):
                    out["purged"] = True
                    if rec is not None:
                        rec.state = "purged"
                else:
                    out["ok"] = False
                    out["class"] = "failed"
                    out["kind"] = purge.get("agent_kind") or "purge_failed"
                    out["error"] = (f"stopped, but the stored data could not be purged: "
                                    f"{purge.get('error') or 'purge refused'}")
                    out["residue"] = [session_id]
            if rec is not None:
                self._touch(rec)
            self._event("trace_stopped", session_id=session_id,
                        machine=rec.machine if rec is not None else "", kept=bool(keep))
            return out

    # ------------------------------------------------------------- purge --

    async def purge(self, *, session_id: str, client: Any | None) -> dict[str, Any]:
        """Delete stopped sessions' stored data on the target. An empty id asks the
        target to purge every stopped session past retention; the target never
        purges a running one."""
        if session_id and not valid_session_id(session_id):
            return refusal("bad_arg", "bad_arg", "session_id must look like trc-...")
        if client is None:
            return refusal("unavailable", "not_connected", "target view is not connected",
                           "target_manage(action='connect')")
        async with self._lock(session_id or "*"):
            rec = self._sessions.get(session_id) if session_id else None
            if rec is not None and rec.state in _ACTIVE_STATES and self._heartbeat_alive(rec):
                return refusal("denied", "active_session",
                               f"session {session_id} is still armed by this orchestrator",
                               f"trace_manage(action='stop', session_id={session_id!r}) first")
            res = await self._rpc(client.trace_purge(session_id))
            if res.get("transport"):
                return refusal("transient", "unreachable", str(res.get("error") or ""),
                               retryable=True)
            if not res.get("ok"):
                return refusal(_agent_class(res), res.get("agent_kind") or res.get("kind") or "purge_refused",
                               res.get("error") or "the target refused to purge",
                               session=session_id)
            removed = [str(s) for s in (res.get("session_ids") or [])]
            for sid in removed:
                mem = self._sessions.get(sid)
                if mem is not None:
                    mem.state = "purged"
                    self._touch(mem)
                elif valid_session_id(sid):
                    meta = self.load_meta(sid)
                    if meta:
                        meta["state"] = "purged"
                        meta["updated_utc"] = self._now()
                        with contextlib.suppress(OSError):
                            self._meta_path(sid).write_text(json.dumps(meta, indent=2,
                                                                       sort_keys=True),
                                                            encoding="utf-8")
            self._event("trace_purged", session_ids=removed)
            return {"ok": True, "session_ids": removed,
                    "bytes_freed": int(res.get("bytes_freed") or 0),
                    "blobs_removed": int(res.get("blobs_removed") or 0),
                    "dry_run": False}

    # ------------------------------------------------------------ status --

    async def status(self, *, view: str, client: Any | None, session_id: str = "") -> dict[str, Any]:
        local = {r.session_id: r for r in self._sessions.values() if r.view == view}
        if client is None:
            return refusal("unavailable", "not_connected", f"target view {view!r} is not connected",
                           "target_manage(action='connect')",
                           local=[_session_view(r.meta(), r) for r in local.values()])
        res = await self._rpc(client.trace_status(session_id))
        if res.get("transport"):
            return refusal("transient", "unreachable", str(res.get("error") or ""),
                           retryable=True)
        if not res.get("ok"):
            stats = driver_stats_refusal(res)
            if stats is not None:
                return stats
            return refusal(_agent_class(res), res.get("agent_kind") or res.get("kind") or "status_failed",
                           res.get("error") or "the target could not report its trace state")
        listed = list(res.get("sessions") or [])
        if session_id and not listed:
            return refusal("not_found", "not_found", f"no trace session {session_id!r} on the target",
                           "trace_manage(action='list') shows what this orchestrator knows")
        seen = {str(s.get("session_id")) for s in listed}
        views = [_session_view(s, local.get(str(s.get("session_id")))) for s in listed]
        if not session_id:
            for rec in local.values():
                if rec.session_id in seen or rec.state not in _ACTIVE_STATES:
                    continue
                rec.state = "gone"
                rec.verified = True
                rec.reason_stopped = "target no longer lists the session"
                self._touch(rec)
                views.append(_session_view({"session_id": rec.session_id, "state": "absent",
                                            "reason_stopped": rec.reason_stopped}, rec))
        return {"ok": True, "sessions": views,
                "ring": {"capacity_bytes": int(res.get("ring_capacity_bytes") or 0),
                         "used_bytes": int(res.get("ring_used_bytes") or 0),
                         "dropped_records_total": int(res.get("dropped_records_total") or 0),
                         "dropped_bytes_total": int(res.get("dropped_bytes_total") or 0),
                         "next_seq": int(res.get("next_seq") or 0)}}

    # --------------------------------------------------- restart / reconcile --

    async def reconcile(self, *, view: str, machine: str, client: Any | None) -> dict[str, Any]:
        """First contact per process: adopt what the target still runs, retire
        local records the target no longer has. Run by the tool before a view's
        first target verb."""
        if client is None:
            return {"action": "none", "ok": False, "kind": "not_connected"}
        res = await self._rpc(client.trace_status(""))
        if res.get("transport") or not res.get("ok"):
            return {"action": "audit_failed", "ok": False,
                    "kind": res.get("agent_kind") or res.get("kind") or "unreachable"}
        listed = {str(s.get("session_id")): s for s in (res.get("sessions") or [])}
        adopted: list[str] = []
        resumed: list[str] = []
        finished: list[dict[str, Any]] = []
        for sid, s in listed.items():
            if s.get("state") != "running":
                continue
            rec = self._sessions.get(sid)
            if rec is not None:
                if rec.state == "lease_lost" and not rec.stop_requested and not self._heartbeat_alive(rec):
                    rec.state = "running"
                    rec.heartbeat_failures = 0
                    self._touch(rec)
                    self._start_heartbeat(rec)
                    resumed.append(sid)
                continue
            meta = self.load_meta(sid) or {}
            if meta.get("state") == "stopping":
                stop = await self._rpc(client.trace_stop(sid, keep_ring=True,
                                                         reason="orchestrator_restart"))
                ok = bool(stop.get("ok"))
                finished.append({"session": sid, "ok": ok})
                if ok and meta:
                    meta["state"] = "stopped"
                    meta["updated_utc"] = self._now()
                    with contextlib.suppress(OSError):
                        self._meta_path(sid).write_text(json.dumps(meta, indent=2, sort_keys=True),
                                                        encoding="utf-8")
                continue
            if meta.get("session_id") == sid:
                rec = SessionRecord.from_meta(meta)
            else:
                caps = s.get("caps") or {}
                rec = SessionRecord(session_id=sid, machine=machine, view=view,
                                    label=str(s.get("label") or ""),
                                    lease_ms=int(caps.get("lease_ms") or self.cfg.lease_ms),
                                    started_utc=filetime_to_iso(s.get("start_time")) or self._now())
            rec.view = view
            rec.machine = machine
            rec.state = "running"
            rec.adopted = True
            rec.stop_requested = False
            rec.heartbeat_failures = 0
            rec.lease_ms = clamp_lease(rec.lease_ms, int(self.cfg.lease_ms))
            self._sessions[sid] = rec
            self._touch(rec)
            self._start_heartbeat(rec)
            adopted.append(sid)
            self._event("trace_adopted", session_id=sid, machine=machine)
        stale: list[str] = []
        for rec in list(self._sessions.values()):
            if rec.view != view or rec.session_id in adopted or rec.session_id in resumed:
                continue
            if rec.state not in _ACTIVE_STATES:
                continue
            t = listed.get(rec.session_id)
            if t is not None and t.get("state") == "running":
                continue
            rec.state = "gone" if t is None else "stopped"
            rec.verified = True
            rec.reason_stopped = str((t or {}).get("reason_stopped") or "no longer running on target")
            await self._cancel_heartbeat(rec)
            self._touch(rec)
            stale.append(rec.session_id)
        # meta files this process never loaded: a session the previous process left
        # active that the target no longer runs is retired here, not left "running"
        if self.base_dir.is_dir():
            for entry in self.base_dir.iterdir():
                if not entry.is_dir() or not valid_session_id(entry.name) or entry.name in self._sessions:
                    continue
                meta = self.load_meta(entry.name) or {}
                if meta.get("view") != view or meta.get("state") not in _ACTIVE_STATES:
                    continue
                t = listed.get(entry.name)
                if t is not None and t.get("state") == "running":
                    continue
                rec = SessionRecord.from_meta(meta)
                rec.state = "gone" if t is None else "stopped"
                rec.verified = True
                rec.reason_stopped = str((t or {}).get("reason_stopped") or "no longer running on target")
                self._persist(rec)
                stale.append(rec.session_id)
        return {"action": "reconciled", "ok": True, "adopted": adopted, "resumed": resumed,
                "stopped_on_restart": finished, "stale": stale}

    # ------------------------------------------------------------- audit --

    async def audit(self, *, view: str, client: Any | None) -> dict[str, Any]:
        """Residue report. ``clean`` is true only when the target answered in full
        and nothing is armed or stored. An unreadable target is never clean."""
        local = [r for r in self._sessions.values() if r.view == view]
        local_view = [_session_view(r.meta(), r) for r in local]
        if client is None:
            return {"ok": False, "clean": False, "kind": "not_connected",
                    "coverage": "unknown", "residue": [], "local": local_view,
                    "hint": "connect the view, then run audit again"}
        st = await self._rpc(client.trace_status(""))
        if st.get("transport") or not st.get("ok"):
            return {"ok": False, "clean": False, "kind": st.get("agent_kind") or st.get("kind") or "unreachable",
                    "coverage": "unknown", "residue": ["audit could not read the target"],
                    "local": local_view, "error": st.get("error", "")}
        dry = await self._rpc(client.trace_purge("", dry_run=True))
        sessions = list(st.get("sessions") or [])
        residue: list[str] = []
        armed: list[str] = []
        stores: list[dict[str, Any]] = []
        for s in sessions:
            sid = str(s.get("session_id"))
            if s.get("state") == "running":
                armed.append(sid)
                residue.append(f"armed:{sid}")
            elif int(s.get("bytes_stored") or 0) > 0 or int(s.get("events_stored") or 0) > 0:
                stores.append({"session": sid, "bytes_stored": int(s.get("bytes_stored") or 0),
                               "events_stored": int(s.get("events_stored") or 0)})
                residue.append(f"store:{sid}")
        for rec in local:
            if rec.state in ("lease_lost", "stopped_unverified"):
                residue.append(f"unverified:{rec.session_id} ({rec.state})")
        coverage = "unknown" if (dry.get("transport") or not dry.get("ok")) else "complete"
        if coverage == "unknown":
            residue.append("purge preview unavailable")
        clean = not residue and coverage == "complete"
        return {"ok": True, "clean": clean, "coverage": coverage, "residue": residue,
                "armed": armed, "stores": stores,
                "purge_candidates": [str(x) for x in (dry.get("session_ids") or [])]
                if coverage == "complete" else [],
                "ring": {"capacity_bytes": int(st.get("ring_capacity_bytes") or 0),
                         "used_bytes": int(st.get("ring_used_bytes") or 0),
                         "dropped_records_total": int(st.get("dropped_records_total") or 0)},
                "sessions": len(sessions), "local": local_view}

    # ----------------------------------------------------------- shutdown --

    async def shutdown(self) -> None:
        """Orchestrator exit: stop heartbeating. No RPC is made, so the driver
        lease lapses and disarms every session this process owned."""
        for rec in list(self._sessions.values()):
            await self._cancel_heartbeat(rec)
