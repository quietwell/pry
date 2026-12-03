"""In-process fake of the agent's ``pry.Trace`` service (proc_trace M3 tests).

The real service does not exist yet (another worker builds it), so the tests
drive the production :class:`AgentClient` against this fake over a real grpc.aio
channel. The fake keeps sessions, stores canned events, and answers every RPC
with the shapes the contract pins. Knobs let a test make the agent lose
heartbeats, refuse classes, report partial coverage, send bad chunk offsets or
hostile export names, or die mid-session.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Any

import grpc

from pry.agent_client import AgentClient
from pry.generated import pry_pb2 as pb
from pry.generated import pry_pb2_grpc as pbg

TOKEN = "trace-test-token"
#: FILETIME for 2026-12-01T00:00:00Z-ish; events add offsets in 100 ns units.
FT_BASE = 133_780_000_000_000_000
DEFAULT_CLASSES = ["proc", "thread", "image"]
BUILTIN = ["overview", "full", "persistence", "injection", "ransomware"]


@dataclass
class FakeEvent:
    seq: int
    cls: str
    op: str
    path: str = ""
    path2: str = ""
    detail: str = ""
    pid: int = 4242
    tid: int = 1
    status: int = 0
    result: str = ""
    t_offset: int = 0          # seconds after FT_BASE
    payload: bytes | None = None
    preview: bytes = b""
    repeat: int = 1
    offset: int = 0           # file write: byte offset of the captured write
    blob_missing: bool = False  # file write: the captured bytes were lost
    flags: int = 0              # row flag bits (syscall: 0x800 = TOCTOU or unresolved)

    @property
    def time_100ns(self) -> int:
        return FT_BASE + self.t_offset * 10_000_000


@dataclass
class FakeSession:
    sid: str
    classes: list[str]
    state: str = "running"
    reason: str = ""
    label: str = ""
    lease_ms: int = 30000
    heartbeats: int = 0
    coverage: str = "complete"
    dropped: int = 0
    gaps: list[tuple[int, int, int]] = field(default_factory=list)
    events: list[FakeEvent] = field(default_factory=list)
    purged: bool = False
    capture_file_write: int = 0
    #: loss fields the agent reports in Status (informer_dropped is indexed FILE, REG,
    #: HANDLE, OBJECT, as the proto says)
    unknown_records: int = 0
    payload_dropped: int = 0
    informer_dropped: list[int] = field(default_factory=list)
    coverage_notes: list[str] = field(default_factory=list)
    #: driver fields (irql_skips, proc_variant, masks, ring_*, ...): written to Status only
    #: once the proto has them, so the same fake serves the agent before and after
    driver: dict[str, int] = field(default_factory=lambda: {"proc_variant": 1})
    #: syscall fields (syscall_state, syscall_toctou, ...): same rule as ``driver``
    syscall: dict[str, Any] = field(default_factory=dict)
    #: syscall_counts_top for Summary (written only when the proto has the field)
    syscall_counts_top: list[tuple[str, int]] = field(default_factory=list)
    #: the agent did not report the lease (its driver stats read failed): 0 while running
    lease_unknown: bool = False


#: start options the syscall source travels as (the agent refuses any other unknown option)
SYSCALL_OPTIONS = frozenset({"syscall_source", "syscall_profile", "syscall_accept_cost",
                             "syscall_ssn_store"})


class FakeTraceAgent(pbg.TraceServicer):
    """The Trace service, with knobs for the failure modes the tests need."""

    def __init__(self) -> None:
        self.sessions: dict[str, FakeSession] = {}
        self.calls: list[tuple[str, Any]] = []          # (method, key detail)
        self.start_requests: list[Any] = []
        self.query_requests: list[Any] = []
        self.heartbeat_log: list[tuple[str, int]] = []  # (session id, lease_ms sent)
        self.profiles: dict[str, dict[str, Any]] = {}
        self.unavailable_classes: set[str] = set()
        self.fail_heartbeats = 0        # next N heartbeats abort UNAVAILABLE
        self.heartbeat_refuse_as_gone = False
        self.dead = False               # every RPC aborts UNAVAILABLE while True
        self.page_cap = 500             # the server's own ceiling per page
        self.payload_chunk = 4096
        self.corrupt_offsets = False    # send a payload chunk at a wrong offset
        self.export_files: dict[str, bytes] = {}
        self.export_names: dict[str, str] = {}   # format -> name override for chunks
        self.stall_payload = False
        self.purge_error = ""           # non-empty: every Purge answers ok=false with this text
        self.ring_used = 0              # driver-wide ring counters on the Status reply
        self.ring_dropped = 0
        self.start_options: list[dict[str, str]] = []   # options sent with each Start
        self.reconstruct_requests: list[Any] = []
        #: the agent provides the syscall and object classes (hal_etw is built and loadable)
        self.syscall_available = False
        #: non-empty: a Start that asks for the syscall source is refused with this kind
        self.syscall_refuse = ""
        #: non-empty: the driver capability/stats query failed with this status; Start and
        #: Status answer "driver stats unavailable: <status>" (kind driver_stats_unavailable)
        self.driver_stats_fail = ""
        #: with driver_stats_fail: answer Start with kind classes_unavailable instead (an
        #: agent that folds the failure into the class answer; the orchestrator must not)
        self.driver_stats_as_classes = False
        #: non-empty (kind, error): Start and Status answer exactly this, the agent's own
        #: wording for the failure (for example kind "unavailable", the capability message)
        self.driver_stats_reply: tuple[str, str] | tuple[()] = ()
        self._next = 1

    # ----------------------------------------------------------- helpers --

    def add_session(self, sid: str = "", *, state: str = "running", events: list[FakeEvent] | None = None,
                    classes: list[str] | None = None, lease_ms: int = 30000, label: str = "",
                    coverage: str = "complete", dropped: int = 0) -> FakeSession:
        if not sid:
            sid = f"trc-{self._next:04d}"
            self._next += 1
        sess = FakeSession(sid=sid, classes=list(classes or DEFAULT_CLASSES), state=state,
                           lease_ms=lease_ms, label=label, coverage=coverage, dropped=dropped,
                           events=list(events or []))
        self.sessions[sid] = sess
        return sess

    def methods(self) -> list[str]:
        return [m for m, _ in self.calls]

    async def _gate(self, context: Any, method: str, detail: Any = None) -> None:
        self.calls.append((method, detail))
        if self.dead:
            await context.abort(grpc.StatusCode.UNAVAILABLE, "agent died")

    # ------------------------------------------------------------ lifecycle --

    async def Start(self, request, context):
        await self._gate(context, "Start", request.label)
        self.start_requests.append(request)
        options = dict(request.options)
        self.start_options.append(options)
        # like the agent: unknown option keys are refused, and capture needs the file class
        bad = sorted(k for k in options if k != "capture_file_write" and k not in SYSCALL_OPTIONS)
        if bad:
            return pb.TraceStartResponse(status=pb.OpStatus(
                ok=False, error=f"unknown option(s): {', '.join(bad)}", kind="bad_arg"))
        if self.driver_stats_reply:
            kind, error = self.driver_stats_reply
            return pb.TraceStartResponse(status=pb.OpStatus(ok=False, error=error, kind=kind))
        if self.driver_stats_fail:
            kind = ("classes_unavailable" if self.driver_stats_as_classes
                    else "driver_stats_unavailable")
            return pb.TraceStartResponse(status=pb.OpStatus(
                ok=False, error=f"driver stats unavailable: {self.driver_stats_fail}", kind=kind),
                classes_unavailable=list(request.classes) or list(DEFAULT_CLASSES))
        syscall_on = "syscall_source" in options
        if syscall_on:
            if options["syscall_source"] != "hal_etw":
                return pb.TraceStartResponse(status=pb.OpStatus(
                    ok=False, error="unknown syscall source", kind="bad_arg"))
            if options.get("syscall_accept_cost") != "true":
                return pb.TraceStartResponse(status=pb.OpStatus(
                    ok=False, error="syscall cost not accepted", kind="cost_not_accepted"))
            if self.syscall_refuse:
                return pb.TraceStartResponse(status=pb.OpStatus(
                    ok=False, error=f"the syscall source refused: {self.syscall_refuse}",
                    kind=self.syscall_refuse))
        classes = list(request.classes) or list(DEFAULT_CLASSES)
        syscall_ok = syscall_on and self.syscall_available
        unavailable = [c for c in classes if c in self.unavailable_classes
                       or (c in ("object", "syscall") and not syscall_ok)]
        registered = [c for c in classes if c not in unavailable]
        capture = int(options.get("capture_file_write") or 0)
        if capture and "file" in unavailable:
            return pb.TraceStartResponse(status=pb.OpStatus(
                ok=False, error="capture_file_write needs the file class", kind="classes_unavailable"))
        sess = self.add_session(classes=registered, lease_ms=int(request.lease_ms or 30000),
                                label=request.label)
        sess.capture_file_write = capture
        return pb.TraceStartResponse(
            status=pb.OpStatus(ok=True), session_id=sess.sid, driver_session=1, start_seq=1,
            adopted_existing=0, classes_registered=registered,
            classes_unavailable=unavailable)

    async def Stop(self, request, context):
        await self._gate(context, "Stop", request.session_id)
        sess = self.sessions.get(request.session_id)
        if sess is None:
            return pb.TraceStopResponse(status=pb.OpStatus(ok=False, error="no such session",
                                                           kind="not_found"),
                                        session_id=request.session_id)
        if sess.state != "running":
            return pb.TraceStopResponse(status=pb.OpStatus(ok=False, error="not running",
                                                           kind="not_running"),
                                        session_id=sess.sid)
        sess.state = "stopped"
        sess.reason = request.reason or "user"
        return pb.TraceStopResponse(
            status=pb.OpStatus(ok=True), session_id=sess.sid,
            events_stored=len(sess.events), bytes_stored=sum(len(e.payload or b"") + 64
                                                            for e in sess.events),
            dropped=sess.dropped, tracked_at_stop=0, reason_stopped=sess.reason)

    async def Heartbeat(self, request, context):
        await self._gate(context, "Heartbeat", request.session_id)
        self.heartbeat_log.append((request.session_id, int(request.lease_ms)))
        if self.fail_heartbeats > 0:
            self.fail_heartbeats -= 1
            await context.abort(grpc.StatusCode.UNAVAILABLE, "injected heartbeat loss")
        sess = self.sessions.get(request.session_id)
        if sess is None or sess.state != "running":
            kind = "not_found" if self.heartbeat_refuse_as_gone or sess is None else "not_running"
            return pb.TraceHeartbeatResponse(status=pb.OpStatus(ok=False, error="gone", kind=kind),
                                             session_id=request.session_id)
        sess.heartbeats += 1
        return pb.TraceHeartbeatResponse(status=pb.OpStatus(ok=True), session_id=sess.sid,
                                         remaining_ms=sess.lease_ms)

    async def Status(self, request, context):
        await self._gate(context, "Status", request.session_id)
        if self.driver_stats_reply:
            kind, error = self.driver_stats_reply
            return pb.TraceStatusResponse(status=pb.OpStatus(ok=False, error=error, kind=kind))
        if self.driver_stats_fail:
            return pb.TraceStatusResponse(status=pb.OpStatus(
                ok=False, error=f"driver stats unavailable: {self.driver_stats_fail}",
                kind="driver_stats_unavailable"))
        sessions = [self.sessions[request.session_id]] if request.session_id in self.sessions \
            else ([] if request.session_id else list(self.sessions.values()))
        out = []
        for s in sessions:
            st = pb.TraceSessionStatus(
                session_id=s.sid, label=s.label, state=s.state,
                events_stored=len(s.events),
                bytes_stored=sum(len(e.payload or b"") + 64 for e in s.events),
                dropped=s.dropped, gaps=len(s.gaps), tracked_pids=2,
                classes_registered=s.classes, start_time=FT_BASE,
                lease_remaining_ms=0 if (s.lease_unknown or s.state != "running") else s.lease_ms,
                reason_stopped=s.reason, driver_session=1, start_seq=1,
                last_seq=max((e.seq for e in s.events), default=0),
                events_emitted=len(s.events), events_filtered=0)
            st.caps.max_events = 5_000_000
            st.caps.max_bytes = 2 * 1024**3
            st.caps.retention_days = 7
            st.caps.lease_ms = s.lease_ms
            st.caps.ring_mib = 16
            st.unknown_records = s.unknown_records
            st.payload_dropped = s.payload_dropped
            st.informer_dropped.extend(s.informer_dropped)
            st.coverage_notes.extend(s.coverage_notes)
            for name, value in {**s.driver, **s.syscall}.items():
                if name in st.DESCRIPTOR.fields_by_name:
                    setattr(st, name, value)
            out.append(st)
        return pb.TraceStatusResponse(status=pb.OpStatus(ok=True), sessions=out,
                                      ring_capacity_bytes=16 * 1024**2,
                                      ring_used_bytes=self.ring_used,
                                      dropped_records_total=self.ring_dropped,
                                      dropped_bytes_total=0, next_seq=1)

    # ---------------------------------------------------------------- queries --

    def _visible(self, sess: FakeSession, profile: str, flt: Any) -> tuple[list[FakeEvent], dict[str, int]]:
        suppressed: dict[str, int] = {}
        rows: list[FakeEvent] = []
        rules = self.profiles.get(profile, {}).get("rules", [])
        for e in sess.events:
            if flt is not None:
                if flt.from_seq and e.seq < flt.from_seq:
                    continue
                if flt.to_seq and e.seq > flt.to_seq:
                    continue
                if flt.classes and e.cls not in list(flt.classes):
                    continue
                if flt.text and flt.text.lower() not in (e.path + e.path2 + e.detail).lower():
                    continue
            reason = ""
            if profile in ("overview", "") and e.cls == "handle" and e.op == "close":
                reason = "handle-benign"
            if profile == "overview" and e.cls == "image" and e.op == "load" and e.path.lower().endswith("ntdll.dll"):
                reason = "loader-noise"
            for rule in rules:
                if rule.get("action") == "exclude" and rule.get("cls") == e.cls:
                    reason = rule.get("reason") or "custom-exclude"
            if reason:
                suppressed[reason] = suppressed.get(reason, 0) + 1
                continue
            rows.append(e)
        return rows, suppressed

    def _row(self, e: FakeEvent) -> pb.TraceRow:
        return pb.TraceRow(
            id=e.seq, time_100ns=e.time_100ns, pid=e.pid, tid=e.tid, proc_create_time=FT_BASE,
            cls=e.cls, op=e.op, status=e.status, result=e.result or ("SUCCESS" if e.status == 0 else ""),
            path=e.path, path2=e.path2, detail_json=e.detail, flags=e.flags, repeat=e.repeat,
            last_time_100ns=e.time_100ns, has_payload=e.payload is not None,
            payload_len=len(e.payload or b""), preview=e.preview)

    async def _query_common(self, sid: str, profile: str, flt: Any, cursor: str,
                            limit: int, summary_only: bool, context: Any, method: str) -> Any:
        sess = self.sessions.get(sid)
        if sess is None:
            return pb.TraceQueryResponse(status=pb.OpStatus(ok=False, error="no such session",
                                                            kind="not_found"), session_id=sid)
        if cursor and not cursor.isdigit():
            return pb.TraceQueryResponse(status=pb.OpStatus(ok=False, error="malformed cursor",
                                                            kind="bad_arg"), session_id=sid)
        rows, suppressed = self._visible(sess, profile, flt)
        after = int(cursor) if cursor else 0          # the agent's cursor: the last seq sent
        later = [e for e in rows if e.seq > after]
        page = max(1, min(int(limit or 64), self.page_cap))
        window = later[:page]
        next_cursor = str(window[-1].seq) if len(later) > page and window else ""
        gaps = [pb.TraceGap(from_seq=a, to_seq=b, records=n) for a, b, n in sess.gaps]
        return pb.TraceQueryResponse(
            status=pb.OpStatus(ok=True), session_id=sid, shown=0 if summary_only else len(window),
            total_matching=len(rows), collapsed=0,
            suppressed=[pb.TraceSuppressed(reason=r, count=c) for r, c in suppressed.items()],
            dropped=sess.dropped, gaps=gaps, coverage=sess.coverage, classes_registered=sess.classes,
            next_cursor="" if summary_only else next_cursor,
            rows=[] if summary_only else [self._row(e) for e in window],
            profile_applied=profile or "overview")

    async def Query(self, request, context):
        await self._gate(context, "Query", request.session_id)
        self.query_requests.append(request)
        flt = request.filter if request.HasField("filter") else None
        profile = request.profile or "overview"
        if request.HasField("inline_profile") and request.inline_profile.name:
            self.profiles.setdefault(request.inline_profile.name, {"rules": [
                {"action": r.action, "cls": r.cls, "reason": r.reason}
                for r in request.inline_profile.rules]})
        return await self._query_common(request.session_id, profile, flt, request.cursor,
                                        request.limit, request.summary_only, context, "Query")

    async def Find(self, request, context):
        await self._gate(context, "Find", request.text)
        from pry.generated import pry_pb2 as _pb
        flt = _pb.TraceFilter(text=request.text)
        return await self._query_common(request.session_id, request.profile or "overview", flt,
                                        request.cursor, request.limit, False, context, "Find")

    async def Event(self, request, context):
        await self._gate(context, "Event", request.seq)
        sess = self.sessions.get(request.session_id)
        ev = next((e for e in (sess.events if sess else []) if e.seq == request.seq), None)
        if ev is None:
            return pb.TraceEventResponse(status=pb.OpStatus(ok=False, error="no such event",
                                                            kind="not_found"),
                                         session_id=request.session_id)
        sha = hashlib.sha256(ev.payload).hexdigest() if ev.payload is not None else ""
        proc = pb.TraceProcNode(pid=ev.pid, create_time=FT_BASE, parent_pid=4,
                                image=ev.path if ev.cls == "proc" else "C:\\app.exe",
                                cmdline=ev.detail if ev.cls == "proc" else "", start_time=FT_BASE)
        return pb.TraceEventResponse(status=pb.OpStatus(ok=True), session_id=request.session_id,
                                     row=self._row(ev), payload_sha256=sha, process=proc,
                                     integrity=0x3000, user_sid="S-1-5-18", image_sha256="")

    async def Summary(self, request, context):
        await self._gate(context, "Summary", request.session_id)
        sess = self.sessions.get(request.session_id)
        if sess is None:
            return pb.TraceSummaryResponse(status=pb.OpStatus(ok=False, error="no such session",
                                                              kind="not_found"))
        by_cls: dict[str, int] = {}
        paths: dict[str, int] = {}
        written: dict[str, int] = {}
        reg: dict[str, int] = {}
        for e in sess.events:
            by_cls[e.cls] = by_cls.get(e.cls, 0) + 1
            if e.path:
                paths[e.path] = paths.get(e.path, 0) + 1
            if e.cls == "file" and e.op == "write":
                written[e.path] = written.get(e.path, 0) + 1
            if e.cls == "reg" and e.op == "set":
                reg[e.path] = reg.get(e.path, 0) + 1

        def top(d: dict[str, int]) -> list[pb.TraceCount]:
            return [pb.TraceCount(key=k, count=v) for k, v in sorted(d.items(), key=lambda kv: -kv[1])]

        extra: dict[str, Any] = {}
        if "syscall_counts_top" in pb.TraceSummaryResponse.DESCRIPTOR.fields_by_name:
            extra["syscall_counts_top"] = [pb.TraceCount(key=k, count=v)
                                           for k, v in sess.syscall_counts_top]
        return pb.TraceSummaryResponse(
            status=pb.OpStatus(ok=True), session_id=sess.sid, total_events=len(sess.events),
            coverage=sess.coverage, dropped=sess.dropped,
            gaps=[pb.TraceGap(from_seq=a, to_seq=b, records=n) for a, b, n in sess.gaps],
            counts_by_class=top(by_cls), top_paths=top(paths), files_written=top(written),
            reg_writes=top(reg), modules_loaded=[], failures_by_status=[], child_processes=[],
            **extra)

    async def Tree(self, request, context):
        await self._gate(context, "Tree", request.session_id)
        sess = self.sessions.get(request.session_id)
        if sess is None:
            return pb.TraceTreeResponse(status=pb.OpStatus(ok=False, error="no such session",
                                                           kind="not_found"))
        nodes = {e.pid: pb.TraceProcNode(pid=e.pid, parent_pid=4, image=e.path, cmdline=e.detail,
                                         start_time=e.time_100ns)
                 for e in sess.events if e.cls == "proc" and e.op == "create"}
        roots = [n for n in nodes.values()]
        limit = int(request.max_nodes or 0)
        truncated = bool(limit) and len(roots) > limit
        return pb.TraceTreeResponse(status=pb.OpStatus(ok=True), session_id=sess.sid,
                                    roots=roots[:limit] if limit else roots,
                                    nodes=min(len(roots), limit) if limit else len(roots),
                                    truncated=truncated, coverage=sess.coverage, dropped=sess.dropped)

    async def Timeline(self, request, context):
        await self._gate(context, "Timeline", request.session_id)
        sess = self.sessions.get(request.session_id)
        if sess is None:
            return pb.TraceTimelineResponse(status=pb.OpStatus(ok=False, error="no such session",
                                                               kind="not_found"))
        buckets: dict[int, dict[str, int]] = {}
        for e in sess.events:
            start = (e.t_offset // 10) * 10 * 10_000_000 + FT_BASE
            buckets.setdefault(start, {})
            buckets[start][e.cls] = buckets[start].get(e.cls, 0) + 1
        out = [pb.TraceTimelineBucket(start=s, counts_by_class=[pb.TraceCount(key=k, count=v)
                                                                 for k, v in c.items()])
               for s, c in sorted(buckets.items())]
        return pb.TraceTimelineResponse(status=pb.OpStatus(ok=True), session_id=sess.sid,
                                        bucket_ms=10000, buckets=out, coverage=sess.coverage,
                                        dropped=sess.dropped)

    # ------------------------------------------------------------- streams --

    async def Payload(self, request, context):
        await self._gate(context, "Payload", request.seq)
        sess = self.sessions.get(request.session_id)
        ev = next((e for e in (sess.events if sess else []) if e.seq == request.seq), None)
        if ev is None or ev.payload is None:
            yield pb.TracePayloadChunk(status=pb.OpStatus(ok=False, error="no payload",
                                                          kind="not_found"), eof=True)
            return
        data = ev.payload[int(request.offset):]
        if request.length:
            data = data[:int(request.length)]
        step = self.payload_chunk
        name = hashlib.sha256(ev.payload).hexdigest()
        offsets = list(range(0, len(data), step)) or [0]
        for i, off in enumerate(offsets):
            off_sent = off + (7 if self.corrupt_offsets and i == 1 else 0)
            chunk = data[off: off + step]
            status = pb.OpStatus(ok=True) if i == 0 else None
            msg = pb.TracePayloadChunk(data=chunk, offset=off_sent, eof=(i == len(offsets) - 1),
                                       name=name)
            if status is not None:
                msg.status.CopyFrom(status)
            yield msg
            if self.stall_payload:
                import asyncio
                await asyncio.sleep(3600)

    async def Export(self, request, context):
        await self._gate(context, "Export", request.format)
        sess = self.sessions.get(request.session_id)
        if sess is None:
            yield pb.TracePayloadChunk(status=pb.OpStatus(ok=False, error="no such session",
                                                          kind="not_found"), eof=True)
            return
        if not self.export_files:
            rows = [{"id": e.seq, "cls": e.cls, "op": e.op, "path": e.path} for e in sess.events]
            import json
            text = "".join(json.dumps(r) + "\n" for r in rows).encode()
            self.export_files = {f"events.{request.format}": text}
        first = True
        for name, data in self.export_files.items():
            name = self.export_names.get(request.format, name)
            step = 64
            offsets = list(range(0, len(data), step)) or [0]
            for i, off in enumerate(offsets):
                msg = pb.TracePayloadChunk(data=data[off: off + step], offset=off,
                                           eof=(i == len(offsets) - 1), name=name)
                if first:
                    msg.status.CopyFrom(pb.OpStatus(ok=True))
                    first = False
                yield msg

    # ------------------------------------------------------------- profiles --

    async def ProfileSet(self, request, context):
        await self._gate(context, "ProfileSet", request.profile.name)
        name = request.profile.name
        if name in BUILTIN:
            return pb.OpStatus(ok=False, error="builtin profile name", kind="builtin")
        self.profiles[name] = {"rules": [{"action": r.action, "cls": r.cls, "reason": r.reason,
                                          "ops": list(r.ops), "path_glob": r.path_glob,
                                          "result": r.result} for r in request.profile.rules],
                               "collapse_window_ms": request.profile.collapse_window_ms,
                               "dedupe_keys": list(request.profile.dedupe_keys)}
        return pb.OpStatus(ok=True)

    async def ProfileList(self, request, context):
        await self._gate(context, "ProfileList")
        out = [pb.TraceProfile(name=b, builtin=True) for b in BUILTIN]
        for name, p in self.profiles.items():
            out.append(pb.TraceProfile(
                name=name, builtin=False, collapse_window_ms=p["collapse_window_ms"],
                dedupe_keys=p["dedupe_keys"],
                rules=[pb.TraceRule(action=r["action"], cls=r["cls"], reason=r["reason"])
                       for r in p["rules"]]))
        return pb.TraceProfileListResponse(status=pb.OpStatus(ok=True), profiles=out)

    async def ProfileDelete(self, request, context):
        await self._gate(context, "ProfileDelete", request.name)
        if request.name in BUILTIN:
            return pb.OpStatus(ok=False, error="builtin", kind="builtin")
        if self.profiles.pop(request.name, None) is None:
            return pb.OpStatus(ok=False, error="no such profile", kind="not_found")
        return pb.OpStatus(ok=True)

    # ------------------------------------------------------------ file rebuild --

    async def FileReconstruct(self, request, context):
        await self._gate(context, "FileReconstruct", request.path)
        self.reconstruct_requests.append(request)
        sess = self.sessions.get(request.session_id)
        if sess is None:
            return pb.TraceFileReconstructResponse(
                status=pb.OpStatus(ok=False, error="no such session", kind="not_found"))
        if not request.path:
            return pb.TraceFileReconstructResponse(
                status=pb.OpStatus(ok=False, error="path is required", kind="bad_arg"))
        want = request.path.lower()
        cap = int(request.max_bytes or 1024**2)
        cap = min(cap, 16 * 1024**2)
        writes = sorted((e for e in sess.events
                         if e.cls == "file" and e.op == "write" and e.path.lower() == want),
                        key=lambda e: e.seq)
        size = max((e.offset + len(e.payload or b"") for e in writes), default=0)
        limit = min(size, cap)
        image = bytearray(limit)
        covered = bytearray(limit)           # 1 where a captured write provides the byte
        segments = []
        missing = 0
        for e in writes:
            data = e.payload or b""
            if e.blob_missing or e.payload is None:
                missing += 1
                segments.append(pb.TraceFileSegment(seq=e.seq, offset=e.offset, length=len(data),
                                                    sha256="", blob_missing=True))
                continue
            digest = hashlib.sha256(data).hexdigest()
            segments.append(pb.TraceFileSegment(seq=e.seq, offset=e.offset, length=len(data),
                                                sha256=digest, blob_missing=False))
            for i, byte in enumerate(data):
                pos = e.offset + i
                if pos < limit:
                    image[pos] = byte
                    covered[pos] = 1
        holes = []
        i = 0
        while i < limit:
            if covered[i]:
                i += 1
                continue
            start = i
            while i < limit and not covered[i]:
                i += 1
            holes.append(pb.TraceFileHole(offset=start, length=i - start))
        partial = bool(holes) or missing > 0 or size > cap
        include = True if not request.HasField("include_bytes") else bool(request.include_bytes)
        return pb.TraceFileReconstructResponse(
            status=pb.OpStatus(ok=True), found=bool(writes), writes=len(writes), size=size,
            size_capped=size > cap, max_bytes=cap, data=bytes(image) if include else b"",
            segments=segments, holes=holes, missing_blobs=missing,
            coverage="partial" if partial else "complete")

    # ---------------------------------------------------------------- purge --

    async def Purge(self, request, context):
        await self._gate(context, "Purge", request.session_id)
        if self.purge_error:
            return pb.TracePurgeResponse(status=pb.OpStatus(ok=False, error=self.purge_error,
                                                            kind="internal"))
        if request.session_id:
            sess = self.sessions.get(request.session_id)
            if sess is None:
                return pb.TracePurgeResponse(status=pb.OpStatus(ok=False, error="no such session",
                                                                kind="not_found"))
            if sess.state == "running":
                return pb.TracePurgeResponse(status=pb.OpStatus(ok=False, error="session is running",
                                                                kind="active_session"))
            candidates = [sess]
        else:
            candidates = [s for s in self.sessions.values() if s.state != "running"]
        ids = [s.sid for s in candidates if not s.purged]
        if not request.dry_run:
            for s in candidates:
                s.purged = True
                s.events = []
        return pb.TracePurgeResponse(status=pb.OpStatus(ok=True), session_ids=ids,
                                     bytes_freed=0, blobs_removed=0, dry_run=bool(request.dry_run))


class TraceHarness:
    """Serve a :class:`FakeTraceAgent` on 127.0.0.1 and hand out real AgentClients."""

    def __init__(self, agent: FakeTraceAgent | None = None) -> None:
        self.agent = agent or FakeTraceAgent()
        self.server: grpc.aio.Server | None = None
        self.port = 0

    async def __aenter__(self) -> "TraceHarness":
        self.server = grpc.aio.server()
        pbg.add_TraceServicer_to_server(self.agent, self.server)
        self.port = self.server.add_insecure_port("127.0.0.1:0")
        await self.server.start()
        return self

    async def __aexit__(self, *exc: Any) -> None:
        assert self.server is not None
        await self.server.stop(grace=None)

    async def client(self, timeout_ms: int = 5000) -> AgentClient:
        c = AgentClient("127.0.0.1", self.port, TOKEN, timeout_ms=timeout_ms)
        await c.connect(timeout_s=5.0)
        return c


def ev(seq: int, cls: str, op: str, path: str = "", **kw: Any) -> FakeEvent:
    """Shorthand for a canned event."""
    return FakeEvent(seq=seq, cls=cls, op=op, path=path, t_offset=seq, **kw)
