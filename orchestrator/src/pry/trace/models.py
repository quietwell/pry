"""Shared row, session and envelope shapes for the trace package.

The shapes mirror the Trace proto messages (docs/plans/2026-12-01-proc-trace-contracts.md,
sections 3 and 5). Responses are plain dicts; the dataclass here is the state the
orchestrator keeps for each session it knows about.
"""

from __future__ import annotations

import datetime as _dt
import re
from dataclasses import dataclass, field
from typing import Any

#: Event classes the proto names (TraceFilter.classes / TraceRule.cls).
CLASSES: tuple[str, ...] = ("proc", "thread", "image", "file", "reg", "handle",
                            "object", "syscall")
#: What start asks for when the caller names no classes: the informers that exist
#: today. The target may still lack one (``classes_unavailable``); the manager then
#: starts with the rest and says so in ``warnings``.
DEFAULT_CLASSES: tuple[str, ...] = ("proc", "thread", "image", "file", "reg", "handle")
#: The two classes only the hal_etw syscall source produces. The tool accepts them only with
#: ``syscall=...`` (see :data:`SYSCALL_COST`).
SYSCALL_CLASSES: tuple[str, ...] = ("syscall", "object")
#: ``classes='all'``: every class that needs no syscall source. 'all' never includes
#: :data:`SYSCALL_CLASSES`, so it can never switch on the machine-wide syscall cost.
ALL_CLASSES: tuple[str, ...] = tuple(c for c in CLASSES if c not in SYSCALL_CLASSES)

#: The syscall source (``syscall=``). hal_etw is the only one shipped; the instrumentation
#: callback source is a separate feasibility study (docs/specs/PROC_TRACE.md, Q15).
SYSCALL_SOURCE = "hal_etw"
SYSCALL_PRESETS: tuple[str, ...] = ("standard", "injection", "all", "custom")
SYSCALL_PRESET_DEFAULT = "standard"
#: What each preset stores. Everything not stored is counted per process and syscall.
SYSCALL_PRESET_TEXT: dict[str, str] = {
    "standard": ("process, thread, virtual memory, section, handle duplication, token, job, "
                 "object (mutant, pipe, ALPC) and driver or service calls are stored; "
                 "file and registry calls are counted, not stored; wait and yield noise is "
                 "counted"),
    "injection": ("the calls injection and tampering use are stored: remote virtual memory "
                  "allocate, write, protect and map, remote thread and APC creation, "
                  "section mapping, debug calls; everything else is counted"),
    "all": ("every syscall is stored (lab only; hard-capped by the ring, so drops are "
            "expected under load)"),
    "custom": "exactly the syscall names given in store=; everything else is counted",
}
#: Shown with every syscall start and in status. The hook is machine-wide, not per target.
SYSCALL_COST = ("about +240 ns per syscall on EVERY process while the session runs (the hook "
                "is system-wide, not limited to the traced process); lab-only and experimental; "
                "pinned to Windows build 26200.9457; needs VBS/HVCI off and no kernel debugger")
#: Refusals of the syscall source: kind -> (class, hint). The orchestrator's own kinds
#: (``syscall_disabled``, ``syscall_cost_not_accepted``, ``build_not_allowlisted``,
#: ``build_unknown``, ``syscall_source_required``) and the agent/driver kinds passed
#: through verbatim (``vbs_hvci_on``, ``kernel_debugger``, ``build_not_allowlisted``,
#: ``calibration_failed``, ``logger_or_pmc_busy``, ``hal_etw_disabled``, ``cost_not_accepted``).
SYSCALL_REFUSALS: dict[str, tuple[str, str]] = {
    "syscall_disabled": (
        "denied",
        "the hal_etw syscall source is off: set trace.allow_hal_etw: true in the lab config "
        "(experimental; lab VMs you own only)"),
    "syscall_cost_not_accepted": (
        "denied",
        "the syscall source costs " + SYSCALL_COST + ". Pass accept_cost=true inside "
        "syscall={'profile': ..., 'accept_cost': True} to start it anyway"),
    "cost_not_accepted": (
        "denied",
        "the target refused: the operator did not accept the system-wide cost ("
        + SYSCALL_COST + "); pass accept_cost=true in syscall={...}"),
    "vbs_hvci_on": (
        "denied",
        "VBS or HVCI (Memory Integrity) is on the target; the hal_etw source only runs with "
        "both off: turn them off on this lab VM and reboot, or do not trace syscalls there"),
    "kernel_debugger": (
        "denied",
        "a kernel debugger is attached to the target; detach it before starting the syscall "
        "source"),
    "build_not_allowlisted": (
        "denied",
        "the target's Windows build is not on trace.syscall_build_allowlist; the hal_etw "
        "source is pinned to build 26200.9457 and refuses other builds"),
    "build_unknown": (
        "unavailable",
        "the target's Windows build could not be read, so trace.syscall_build_allowlist "
        "cannot be checked; retry when the agent answers host_info"),
    "hal_etw_disabled": (
        "denied",
        "the hal_etw source is disabled on this agent: start the agent with --allow-hal-etw "
        "(lab machines only)"),
    "pmc_source_missing": (
        "unavailable",
        "the PMC profile source the trigger uses is not listed on this machine, so the source "
        "cannot run here"),
    "unknown": (
        "failed",
        "the agent could not classify the syscall source's refusal; check the agent log"),
    "calibration_failed": (
        "failed",
        "the syscall hook's self-calibration did not match this build's layout; nothing was "
        "armed; do not retry on this build"),
    "logger_or_pmc_busy": (
        "transient",
        "the ETW system logger or its PMC trigger is in use by something else; retry when it "
        "is free (trace_manage(action='audit') shows what is left)"),
    "syscall_source_required": (
        "bad_arg",
        "classes 'syscall' and 'object' come only with syscall={...} (the hal_etw source); "
        "add it, or drop those classes"),
}
#: Syscall status fields the agent reports on a session status (additive; absent from an
#: older agent, which the block says).
SYSCALL_FIELDS: tuple[str, ...] = ("syscall_state", "syscall_refuse_reason",
                                   "syscall_events_stored", "syscall_counted_total",
                                   "syscall_kmode_dropped", "syscall_ring_dropped",
                                   "syscall_toctou")
#: The label for a syscall slot nothing has armed (the agent's empty syscall_state).
SYSCALL_STATE_DISARMED = "disarmed"
#: Agent states that mean the source was armed, or was armed and went away.
SYSCALL_STATE_ARMED = "armed"
#: The label when the target's syscall slot cannot be read (no session, or an older agent).
SYSCALL_STATE_UNKNOWN = "unknown"
#: The agent's typed answer when its driver capability or stats query failed (its message reads
#: "driver stats unavailable: <status>"). It says nothing about the classes, which were never
#: checked, so it is never reported as classes_unavailable.
DRIVER_STATS_KIND = "driver_stats_unavailable"
#: The agent's message wording for the same failure, matched case-insensitively at the start:
#: "driver capability query failed (TRACE_STATS): <comm error with nt=/gle=>" (a start refusal,
#: kind "unavailable") and "driver stats unavailable (TRACE_STATS): ..." (a status coverage note).
DRIVER_STATS_PREFIXES: tuple[str, ...] = ("driver stats unavailable",
                                          "driver capability query failed")
DRIVER_STATS_HINT = ("the agent could not read the driver's capability or stats (its message "
                     "says why); the classes were not checked, so nothing was refused for "
                     "them. Retry when the agent answers; the lease and syscall state are "
                     "unknown until then")
#: The agent's own detail in its message: the NTSTATUS (nt=) and the Win32 error (gle=).
_AGENT_DETAIL_RE = re.compile(r"(?i)\b(nt|gle)=([^\s,;)]+)")


def driver_stats_message(text: Any) -> bool:
    """True when a message (an error text or a coverage note) is the driver-stats failure."""
    lowered = " ".join(str(text or "").split()).lower()
    return any(lowered.startswith(prefix) for prefix in DRIVER_STATS_PREFIXES)


def driver_stats_hint(message: Any) -> str:
    """The driver-stats hint, with the agent's nt= and gle= detail from its message appended."""
    details = [f"{key.lower()}={value}"
               for key, value in _AGENT_DETAIL_RE.findall(str(message or ""))]
    if not details:
        return DRIVER_STATS_HINT
    return f"{DRIVER_STATS_HINT}. Agent detail: {', '.join(details)}"


def is_driver_stats_unavailable(res: Any) -> bool:
    """True for the agent's driver-stats answer, by its kind or by its message text (whatever
    kind it came with: the start refusal is kind "unavailable" with the capability wording)."""
    if not isinstance(res, dict):
        return False
    kind = str(res.get("agent_kind") or res.get("kind") or "")
    return kind == DRIVER_STATS_KIND or driver_stats_message(res.get("error"))
#: Payload capture kinds (``capture=`` on start). Each maps to one agent option.
CAPTURE_KINDS: tuple[str, ...] = ("file_write",)
#: The driver's own cap on one captured file write (agent kFilePayloadCaptureMax).
FILE_CAPTURE_DRIVER_MAX = 4 * 1024**2
#: Ceiling of one reconstructed file image (agent kReconstructHardMaxBytes).
RECONSTRUCT_IMAGE_MAX = 16 * 1024**2
BUILTIN_PROFILES: tuple[str, ...] = ("overview", "full", "persistence", "injection",
                                     "ransomware")
#: What each built-in profile is for. The rules themselves are defined by the agent
#: (profile_list reports how many); these lines state the intent, not the exact rules.
PROFILE_PRESETS: dict[str, str] = {
    "overview": ("default view: collapses repeated rows and hides handle closes, loader "
                 "noise and benign reads; never hides failures, writes, creates and "
                 "deletes, process or thread events, image loads or registry sets"),
    "full": "every stored event, unfiltered (the baseline diff_profile compares against)",
    "persistence": ("autostart and persistence locations: Run/RunOnce keys, services, "
                    "scheduled tasks, Winlogon, IFEO, AppInit, startup folders"),
    "injection": ("cross-process code injection signals: remote thread creation, process "
                  "handles opened with VM write or create-thread access, image loads "
                  "from unusual places; with syscall tracing on, the remote memory write, "
                  "protect and map calls and remote APC or thread creation as well (those "
                  "rows exist only for sessions started with syscall=)"),
    "ransomware": "mass file writes, renames and deletes across many paths in a short time",
}
#: Row columns shown by default (contract section 5).
COMPACT_FIELDS: tuple[str, ...] = ("id", "t", "pid", "tid", "cls", "op", "res", "path",
                                   "repeat")
#: Every column a row can carry; ``verbosity='full'`` shows them all. ``path`` is the
#: class-aware display line (:mod:`pry.trace.view`); ``path2`` keeps the raw second
#: path and ``brief`` the structured per-class fields.
ALL_ROW_FIELDS: tuple[str, ...] = (
    "id", "t", "time_100ns", "pid", "tid", "proc_create_time", "cls", "op", "status",
    "res", "path", "path2", "detail", "flags", "repeat", "last_t", "has_payload",
    "payload_len", "preview_text", "preview_hex", "stack", "brief")
#: Loss counters a session status may carry beyond ``dropped`` and ``gaps``. The agent
#: reports them as TraceSessionStatus fields; an absent field counts as zero.
LOSS_COUNTERS: tuple[str, ...] = ("unknown_records", "payload_dropped", "informer_dropped")
#: ``informer_dropped`` is a repeated counter indexed by informer (the agent's order).
INFORMER_NAMES: tuple[str, ...] = ("file", "reg", "handle", "object")
#: The agent's loss counters are driver-wide and cumulative, not per session.
LOSS_SCOPE = "driver-wide, cumulative counters: they can include records of other sessions"
COVERAGE_NOTES_MAX = 20
#: TraceSessionStatus fields the driver reports (newer than the loss counters). A status
#: without any of them comes from an older agent: the driver block says so.
DRIVER_FIELDS: tuple[str, ...] = (
    "irql_skips", "locked_fallbacks", "informer_partial_mask", "supported_class_mask",
    "active_informer_mask", "proc_variant")
#: Per-session ring counters an agent may send; the proto has the driver-wide ring counters
#: on TraceStatusResponse instead, which the status verb uses when these are absent.
RING_FIELDS: tuple[str, ...] = ("ring_dropped_records", "ring_dropped_bytes", "ring_capacity",
                                "ring_used")
#: Record class value to name. A ClassMask (and every informer mask) has bit (1 << value).
CLASS_BY_VALUE: dict[int, str] = {1: "proc", 2: "thread", 3: "image", 4: "file", 5: "reg",
                                  6: "handle", 7: "object", 8: "syscall", 9: "meta"}
#: proc_variant codes: which process-notify callback the driver registered.
PROC_VARIANTS: dict[int, str] = {0: "none", 1: "Ex", 2: "classic"}
#: Coverage note the driver's above-APC_LEVEL skips produce (events are lost).
IRQL_WARNING = "WARN: driver hooks ran above APC_LEVEL: events lost"
#: Columns the target can de-duplicate on (TraceProfile.dedupe_keys).
DEDUPE_COLUMNS: tuple[str, ...] = ("cls", "op", "pid", "tid", "path", "path2", "result",
                                   "status")
#: TraceFilter fields a caller may set through ``filter=`` (JSON object form).
FILTER_KEYS: tuple[str, ...] = ("classes", "ops", "path_globs", "path_excludes", "pids",
                                "tids", "results", "from_seq", "to_seq", "from_time",
                                "to_time", "text")

COVERAGE_VALUES: tuple[str, ...] = ("complete", "partial", "unknown")

#: Session states the orchestrator tracks (``state`` in every session dict).
#: running: armed and heartbeated by this process (or adopted after a restart).
#: lease_lost: heartbeats failed repeatedly; the target disarms when the lease lapses.
#: stopping / stopped / stopped_unverified / gone / purged: terminal bookkeeping.
TERMINAL_STATES: frozenset[str] = frozenset({"stopped", "stopped_unverified", "gone",
                                             "purged"})

_EPOCH = _dt.datetime(1601, 1, 1, tzinfo=_dt.timezone.utc)


def filetime_to_iso(ft: Any) -> str:
    """FILETIME (100 ns since 1601-01-01 UTC) as ``YYYY-MM-DDTHH:MM:SS.mmmZ``.

    Returns "" for zero, negative, non-numeric or out-of-range values, so an
    unset time never shows up as a plausible-looking date."""
    try:
        value = int(ft)
    except (TypeError, ValueError):
        return ""
    if value <= 0:
        return ""
    try:
        when = _EPOCH + _dt.timedelta(microseconds=value // 10)
    except OverflowError:
        return ""
    return when.strftime("%Y-%m-%dT%H:%M:%S.") + f"{when.microsecond // 1000:03d}Z"


def utc_iso(epoch: float) -> str:
    """Unix seconds as ``YYYY-MM-DDTHH:MM:SSZ`` (orchestrator bookkeeping times)."""
    return _dt.datetime.fromtimestamp(float(epoch), tz=_dt.timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ")


def _count(value: Any) -> int:
    try:
        return max(0, int(value or 0))
    except (TypeError, ValueError):
        return 0


def _informers(value: Any) -> tuple[int, dict[str, int]]:
    """``informer_dropped`` as (total, per informer). Accepts the repeated field (a list,
    indexed by INFORMER_NAMES) or a single number."""
    if isinstance(value, (list, tuple)):
        counts = [_count(x) for x in value]
    elif value is None:
        counts = []
    else:
        counts = [_count(value)]
    by = {name: counts[i] for i, name in enumerate(INFORMER_NAMES) if i < len(counts)}
    return sum(counts), by


def decode_class_mask(mask: Any) -> list[str]:
    """Class names of the bits set in a driver mask (bit c = class value c)."""
    bits = _count(mask)
    return [name for value, name in sorted(CLASS_BY_VALUE.items()) if bits & (1 << value)]


def driver_block(status: Any) -> dict[str, Any]:
    """The driver's own state for a session status, decoded for people.

    ``reported`` is false when the status carries none of the driver fields (an older
    agent, or a proto that has not gained them): the other keys are then absent of
    meaning and must not be read as zero. ``informer_partial`` lists only classes the
    session registered, since the mask is driver-wide."""
    if not isinstance(status, dict) or not any(k in status for k in DRIVER_FIELDS):
        return {"reported": False, "notes": []}
    variant = _count(status.get("proc_variant"))
    registered = [str(c).strip().lower() for c in (status.get("classes_registered") or [])]
    partial = decode_class_mask(status.get("informer_partial_mask"))
    if registered:
        partial = [name for name in partial if name in registered]
    notes: list[str] = []
    if variant == 0 and str(status.get("state") or "") == "running":
        notes.append("driver reports no process-notify variant (proc_variant 0) while this "
                     "session runs: process create and exit records may be missing")
    # ring counters: per session only if an agent sends them there; otherwise None, and the
    # caller fills them from the status response (driver-wide)
    ring = None
    if any(k in status for k in RING_FIELDS):
        ring = {"dropped_records": _count(status.get("ring_dropped_records")),
                "dropped_bytes": _count(status.get("ring_dropped_bytes")),
                "capacity": _count(status.get("ring_capacity")),
                "used": _count(status.get("ring_used"))}
    return {
        "reported": True,
        "irql_skips": _count(status.get("irql_skips")),
        "locked_fallbacks": _count(status.get("locked_fallbacks")),
        "ring": ring,
        "proc_variant": {"code": variant, "name": PROC_VARIANTS.get(variant, f"unknown({variant})")},
        "supported_classes": decode_class_mask(status.get("supported_class_mask")),
        "active_informers": decode_class_mask(status.get("active_informer_mask")),
        "informer_partial": partial,
        "notes": notes,
    }


def syscall_block(status: Any) -> dict[str, Any]:
    """The syscall source's state for a session status, decoded for people.

    ``reported`` is false when the status carries none of the syscall fields (an older
    agent, or a proto that has not gained them): nothing is then known, and the block
    must not be read as "no syscall events". Counted and stored totals stay apart: a
    counted call is never a stored event."""
    if not isinstance(status, dict) or not any(k in status for k in SYSCALL_FIELDS):
        return {"reported": False, "state": SYSCALL_STATE_UNKNOWN}
    reason = str(status.get("syscall_refuse_reason") or "")
    out: dict[str, Any] = {
        "reported": True,
        # the agent sends an empty state for a session that did not ask for the source (and
        # for a slot nothing has armed): that is the disarmed label, not a blank
        "state": str(status.get("syscall_state") or "") or SYSCALL_STATE_DISARMED,
        "refuse_reason": reason,
        "events_stored": _count(status.get("syscall_events_stored")),
        "counted_total": _count(status.get("syscall_counted_total")),
        "kmode_dropped": _count(status.get("syscall_kmode_dropped")),
        "ring_dropped": _count(status.get("syscall_ring_dropped")),
        "toctou": _count(status.get("syscall_toctou")),
    }
    if reason:
        out["refuse_hint"] = SYSCALL_REFUSALS.get(reason, ("", ""))[1]
    registered = [str(c).strip().lower() for c in (status.get("classes_registered") or [])]
    if any(c in SYSCALL_CLASSES for c in registered):
        out["cost"] = SYSCALL_COST
    return out


def syscall_notes(block: dict[str, Any]) -> list[str]:
    """Coverage notes for a syscall block: TOCTOU, drops and counted-not-stored calls.

    Each one demotes coverage (any coverage note does), so a syscall session never reads
    as complete while any of these is nonzero. ``ring_dropped`` and ``kmode_dropped`` are
    driver-wide counters: the same value appears on every session's status.

    The wording follows the agent's proto: a TOCTOU count is the STORE events with an
    unresolved handle or buffer (the captured register arguments are exact, the decoded
    buffer and handle fields of those rows are not); kernel-mode nested calls are counted
    and deliberately not emitted as process syscalls."""
    if not block.get("reported"):
        return []
    notes: list[str] = []
    if block.get("toctou"):
        notes.append(f"syscall: {block['toctou']} stored call(s) had an unresolved handle or "
                     "buffer, or a user buffer that may have changed before its decode "
                     "(TOCTOU): their decoded fields are NOT evidence of what the call used")
    if block.get("ring_dropped"):
        notes.append(f"syscall: {block['ring_dropped']} stored call(s) refused by the syscall "
                     "staging ring (driver-wide): they are not in the record")
    if block.get("kmode_dropped"):
        notes.append(f"syscall: {block['kmode_dropped']} nested kernel-mode call(s) counted and "
                     "not emitted (driver-wide, by design: they are not process syscalls)")
    if block.get("counted_total"):
        notes.append(f"syscall: {block['counted_total']} call(s) counted, not stored "
                     "(count-only syscalls): the stored record does NOT include them")
    return notes


def syscall_slot(sessions: list[dict[str, Any]]) -> dict[str, Any]:
    """The target's syscall slot, from the per-session syscall blocks of one status answer.

    The agent reports the slot on each session, so this answers for the target as a whole:
    the block is present whenever a status is answered, even when no session asked for the
    source and the driver still reports an armed slot. ``reported`` is false when no session
    carried the syscall fields (no session, or an older agent); with no session at all the
    slot is disarmed, and an older agent's slot is unknown."""
    armed: list[str] = []
    reported: list[tuple[str, dict[str, Any]]] = [
        (str(s.get("session") or ""), s.get("syscall") or {})
        for s in sessions if (s.get("syscall") or {}).get("reported")]
    if not sessions:
        state = SYSCALL_STATE_DISARMED
    elif not reported:
        state = SYSCALL_STATE_UNKNOWN
    else:
        states = [(sid, str(b.get("state") or SYSCALL_STATE_DISARMED)) for sid, b in reported]
        armed = [sid for sid, st in states if st == SYSCALL_STATE_ARMED]
        others = [st for _, st in states if st not in (SYSCALL_STATE_DISARMED,
                                                       SYSCALL_STATE_UNKNOWN)]
        state = SYSCALL_STATE_ARMED if armed else (others[0] if others
                                                   else SYSCALL_STATE_DISARMED)
    out: dict[str, Any] = {"reported": bool(reported), "state": state,
                           "armed_sessions": armed, "session_count": len(sessions)}
    refusing = [b for _, b in reported if b.get("refuse_reason")]
    if refusing:
        out["refuse_reason"] = refusing[0]["refuse_reason"]
        out["refuse_hint"] = refusing[0].get("refuse_hint", "")
    return out


def empty_loss() -> dict[str, Any]:
    """The loss block for a session whose status could not be read."""
    out: dict[str, Any] = {k: 0 for k in LOSS_COUNTERS}
    out["informer_dropped_by"] = {}
    out["coverage_notes"] = []
    out["driver"] = driver_block(None)
    out["syscall"] = syscall_block(None)
    return out


def session_loss(status: Any) -> dict[str, Any]:
    """The loss block of one session status (a ``Status`` reply as a dict).

    The newer TraceSessionStatus fields are read defensively: a status without
    them (an older agent, or a proto that has not gained them yet) reports zero
    loss and no notes. Zero is then only what the target said, and the coverage
    word of the answer it rode with still applies."""
    if not isinstance(status, dict):
        return empty_loss()
    out: dict[str, Any] = {"unknown_records": _count(status.get("unknown_records")),
                           "payload_dropped": _count(status.get("payload_dropped"))}
    total, by = _informers(status.get("informer_dropped"))
    out["informer_dropped"] = total
    out["informer_dropped_by"] = by
    driver = driver_block(status)
    syscall = syscall_block(status)
    notes: list[str] = []
    # driver and syscall warnings first: the note cap must never cut them
    if driver["reported"] and driver["irql_skips"] > 0:
        notes.append(IRQL_WARNING)
    if driver["reported"] and driver["informer_partial"]:
        notes.append("driver reports partial coverage for: " + ", ".join(driver["informer_partial"]))
    notes.extend(syscall_notes(syscall))
    for note in status.get("coverage_notes") or []:
        if note is None:
            continue
        text = " ".join(str(note).split())[:200]
        if text and text not in notes:
            notes.append(text)
    out["coverage_notes"] = notes[:COVERAGE_NOTES_MAX]
    out["driver"] = driver
    out["syscall"] = syscall
    return out


def loss_count(loss: dict[str, Any] | None) -> int:
    """Records the target lost or could not decode, not counting ring overwrite."""
    if not loss:
        return 0
    return sum(int(loss.get(k) or 0) for k in LOSS_COUNTERS)


def coverage_status(status: Any, *, dropped: int = 0, gaps: int = 0,
                    loss: dict[str, Any] | None = None) -> tuple[str, list[str]]:
    """Map the agent's coverage word onto the envelope vocabulary.

    Loss always demotes ``complete``: ring overwrite (``dropped``), recorded gap
    ranges, unknown or dropped informer records, dropped payloads and any coverage
    note all mean the stored record is not the whole of what happened. An unknown
    or missing word is ``unknown``, never ``complete``."""
    word = str(status or "").strip().lower()
    if word not in COVERAGE_VALUES:
        word = "unknown"
    limits: list[str] = []
    if word == "unknown":
        limits.append("coverage_not_established")
    if int(dropped or 0) > 0:
        limits.append("ring_overwrite")
        if word == "complete":
            word = "partial"
    if int(gaps or 0) > 0:
        limits.append("gaps_recorded")
        if word == "complete":
            word = "partial"
    if loss_count(loss) > 0:
        limits.append("records_lost")
        if word == "complete":
            word = "partial"
    if loss and loss.get("coverage_notes"):
        limits.append("coverage_notes")
        if word == "complete":
            word = "partial"
    return word, limits


def coverage_hint(status: str, *, dropped: int = 0, gaps: list[dict] | None = None,
                  loss: dict[str, Any] | None = None) -> str:
    """Plain-language statement of what a non-complete coverage means.

    Empty when coverage is complete. Never uses the word "complete" to describe
    a partial or unknown result."""
    if status == "complete":
        return ""
    if status == "unknown":
        return ("coverage could not be established: an empty or short result does NOT "
                "prove that nothing happened")
    parts = ["coverage is partial: the stored record is NOT the whole of what happened"]
    if dropped:
        parts.append(f"{int(dropped)} record(s) were lost to ring overwrite")
    if gaps:
        ranges = ", ".join(f"seq {g.get('from_seq')}-{g.get('to_seq')}" for g in gaps[:5])
        parts.append(f"gaps: {ranges}")
    if loss_count(loss):
        parts.append(f"{loss_count(loss)} record(s) the target could not decode or keep "
                     f"(unknown_records, payload_dropped, informer_dropped; {LOSS_SCOPE})")
    if loss and loss.get("coverage_notes"):
        parts.append("the target reports: " + "; ".join(loss["coverage_notes"][:5]))
    return "; ".join(parts)


@dataclass
class SessionRecord:
    """Orchestrator-side bookkeeping for one agent trace session.

    The target is the source of truth for whether a session is armed; this
    record says what this process knows about it: which view it lives on, its
    lease, and whether a heartbeat loop is keeping the lease alive."""

    session_id: str
    machine: str
    view: str
    label: str = ""
    classes: tuple[str, ...] = DEFAULT_CLASSES
    target: dict[str, Any] = field(default_factory=dict)
    lease_ms: int = 30000
    state: str = "running"
    profile: str = ""
    started_utc: str = ""
    updated_utc: str = ""
    driver_session: int = 0
    start_seq: int = 0
    adopted: bool = False
    reason_stopped: str = ""
    verified: bool = True
    heartbeat_failures: int = 0
    lease_remaining_ms: int = 0
    stop_requested: bool = False
    #: payload capture the session was started with, bytes per kind ({} = off)
    capture: dict[str, int] = field(default_factory=dict)
    # runtime only: never written to meta.json
    task: Any = field(default=None, repr=False, compare=False)

    def meta(self) -> dict[str, Any]:
        """The persisted form (artifacts/trace/<session>/meta.json). Holds no
        captured data and no secrets: only what the operator needs to find the
        session again."""
        return {
            "session_id": self.session_id,
            "machine": self.machine,
            "view": self.view,
            "label": self.label,
            "classes": list(self.classes),
            "target": dict(self.target),
            "lease_ms": int(self.lease_ms),
            "state": self.state,
            "profile": self.profile,
            "started_utc": self.started_utc,
            "updated_utc": self.updated_utc,
            "driver_session": int(self.driver_session),
            "start_seq": int(self.start_seq),
            "adopted": bool(self.adopted),
            "reason_stopped": self.reason_stopped,
            "verified": bool(self.verified),
            "capture": {str(k): int(v) for k, v in self.capture.items()},
        }

    @classmethod
    def from_meta(cls, data: dict[str, Any]) -> "SessionRecord":
        return cls(
            session_id=str(data.get("session_id") or ""),
            machine=str(data.get("machine") or ""),
            view=str(data.get("view") or ""),
            label=str(data.get("label") or ""),
            classes=tuple(str(c) for c in (data.get("classes") or DEFAULT_CLASSES)),
            target=dict(data.get("target") or {}),
            lease_ms=int(data.get("lease_ms") or 30000),
            state=str(data.get("state") or "stopped"),
            profile=str(data.get("profile") or ""),
            started_utc=str(data.get("started_utc") or ""),
            updated_utc=str(data.get("updated_utc") or ""),
            driver_session=int(data.get("driver_session") or 0),
            start_seq=int(data.get("start_seq") or 0),
            adopted=bool(data.get("adopted")),
            reason_stopped=str(data.get("reason_stopped") or ""),
            verified=bool(data.get("verified", True)),
            capture={str(k): int(v or 0) for k, v in (data.get("capture") or {}).items()},
        )


def project_row(row: dict[str, Any], fields: tuple[str, ...] | list[str]) -> dict[str, Any]:
    """Keep only *fields* (plus ``id``, the handle for drilling in)."""
    keep = set(fields) | {"id"}
    return {k: v for k, v in row.items() if k in keep}
