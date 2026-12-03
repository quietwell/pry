"""proc_trace (M0b): Trace service proto surface.

Asserts the generated ``pry_pb2`` / ``pry_pb2_grpc`` carry the shape pinned by
docs/plans/2026-12-01-proc-trace-contracts.md section 3: the 16 RPCs with their
request/response types and stream flags, the key message fields, the
OpStatus-first convention on every response, and explicit presence for
follow_children / match_existing (proto3 bools cannot express the contract's
default-true without presence).

Pure import-time test, no agent / server contact. If this fails after a proto
regen, fix the proto against the contract rather than the test.
"""
from __future__ import annotations

import pytest

from pry.generated import pry_pb2 as pb
from pry.generated import pry_pb2_grpc as pbg

# (rpc, request, response, response_is_stream)
TRACE_RPCS = [
    ("Start", "TraceStartRequest", "TraceStartResponse", False),
    ("Stop", "TraceStopRequest", "TraceStopResponse", False),
    ("Heartbeat", "TraceHeartbeatRequest", "TraceHeartbeatResponse", False),
    ("Status", "TraceStatusRequest", "TraceStatusResponse", False),
    ("Query", "TraceQueryRequest", "TraceQueryResponse", False),
    ("Event", "TraceEventRequest", "TraceEventResponse", False),
    ("Summary", "TraceSummaryRequest", "TraceSummaryResponse", False),
    ("Tree", "TraceTreeRequest", "TraceTreeResponse", False),
    ("Timeline", "TraceTimelineRequest", "TraceTimelineResponse", False),
    ("Find", "TraceFindRequest", "TraceQueryResponse", False),
    ("Payload", "TracePayloadRequest", "TracePayloadChunk", True),
    ("FileReconstruct", "TraceFileReconstructRequest", "TraceFileReconstructResponse", False),
    ("ProfileSet", "TraceProfileSetRequest", "OpStatus", False),
    ("ProfileList", "TraceProfileListRequest", "TraceProfileListResponse", False),
    ("ProfileDelete", "TraceProfileDeleteRequest", "OpStatus", False),
    ("Purge", "TracePurgeRequest", "TracePurgeResponse", False),
    ("Export", "TraceExportRequest", "TracePayloadChunk", True),
]

# Fields the contract names per message (field names only; extra fields are
# allowed by the contract and not asserted here).
TRACE_FIELDS = {
    "TraceStartRequest": {
        "image_globs", "pids", "classes", "follow_children", "match_existing",
        "lease_ms", "ring_mib", "max_events", "max_bytes", "retention_days",
        "label", "options",
    },
    "TraceStartResponse": {
        "status", "session_id", "driver_session", "start_seq",
        "adopted_existing", "classes_registered", "classes_unavailable",
    },
    "TraceStopRequest": {"session_id", "keep_ring", "reason"},
    "TraceStatusResponse": {"status", "sessions"},
    "TraceSessionStatus": {
        "session_id", "state", "events_stored", "bytes_stored", "dropped",
        "gaps", "tracked_pids", "classes_registered", "start_time",
        "lease_remaining_ms", "reason_stopped", "caps",
        "unknown_records", "payload_dropped", "informer_dropped", "coverage_notes",
        "irql_skips", "locked_fallbacks", "informer_partial_mask",
        "supported_class_mask", "active_informer_mask", "proc_variant",
        # M7 syscall tier (additive, numbers 29..35)
        "syscall_state", "syscall_refuse_reason", "syscall_events_stored",
        "syscall_counted_total", "syscall_kmode_dropped", "syscall_ring_dropped",
        "syscall_toctou",
    },
    "TraceFilter": {
        "classes", "ops", "path_globs", "path_excludes", "pids", "tids",
        "results", "from_seq", "to_seq", "from_time", "to_time", "text",
    },
    "TraceProfile": {"name", "builtin", "rules", "collapse_window_ms",
                     "dedupe_keys"},
    "TraceRule": {"action", "cls", "ops", "path_glob", "result", "reason"},
    "TraceQueryRequest": {
        "session_id", "filter", "profile", "inline_profile", "fields",
        "cursor", "limit", "summary_only",
    },
    "TraceQueryResponse": {
        "status", "session_id", "shown", "total_matching", "collapsed",
        "suppressed", "dropped", "gaps", "coverage", "classes_registered",
        "next_cursor", "rows", "profile_applied",
    },
    "TraceRow": {
        "id", "time_100ns", "pid", "tid", "proc_create_time", "cls", "op",
        "status", "result", "path", "path2", "detail_json", "flags", "repeat",
        "last_time_100ns", "has_payload", "payload_len", "preview", "stack",
    },
    "TraceSummaryResponse": {
        "status", "session_id", "total_events", "coverage", "dropped", "gaps",
        "counts_by_class", "top_paths", "files_written", "files_deleted",
        "reg_writes", "modules_loaded", "failures_by_status", "child_processes",
        "syscall_counts_top",
    },
    "TraceProcNode": {
        "pid", "create_time", "parent_pid", "image", "cmdline", "start_time",
        "exit_time", "exit_status", "children",
    },
    "TraceTreeResponse": {"status", "session_id", "roots", "nodes",
                          "truncated", "coverage", "dropped"},
    "TraceTimelineResponse": {"status", "session_id", "bucket_ms", "buckets",
                              "coverage", "dropped"},
    "TraceTimelineBucket": {"start", "counts_by_class"},
    "TraceFindRequest": {"session_id", "text", "fields", "filter", "profile",
                         "cursor", "limit"},
    "TracePayloadChunk": {"status", "data", "offset", "eof", "name"},
    "TraceExportRequest": {"session_id", "format", "filter", "profile"},
}


def test_trace_service_rpc_surface_matches_contract() -> None:
    svc = pb.DESCRIPTOR.services_by_name["Trace"]
    got = {m.name: (m.input_type.name, m.output_type.name, m.server_streaming)
           for m in svc.methods}
    want = {name: (req, resp, stream)
            for name, req, resp, stream in TRACE_RPCS}
    assert got == want


def test_trace_grpc_stubs_generated() -> None:
    assert hasattr(pbg, "TraceStub")
    assert hasattr(pbg, "TraceServicer")
    assert hasattr(pbg, "add_TraceServicer_to_server")


@pytest.mark.parametrize("msg,fields", sorted(TRACE_FIELDS.items()))
def test_trace_message_has_contract_fields(msg, fields) -> None:
    desc = getattr(pb, msg).DESCRIPTOR
    missing = fields - set(desc.fields_by_name)
    assert not missing, f"{msg} is missing {sorted(missing)}"


def test_trace_responses_open_with_opstatus() -> None:
    responses = [name for name in pb.DESCRIPTOR.message_types_by_name
                 if name.startswith("Trace") and name.endswith("Response")]
    assert len(responses) >= 11
    for name in responses:
        f = getattr(pb, name).DESCRIPTOR.fields_by_name["status"]
        assert f.number == 1, name
        assert f.message_type.full_name == "pry.OpStatus", name


def test_follow_children_and_match_existing_have_presence() -> None:
    # Contract default is true. Unset must be distinguishable from an
    # explicit false, so both are proto3 optional.
    unset = pb.TraceStartRequest()
    assert not unset.HasField("follow_children")
    assert not unset.HasField("match_existing")
    explicit = pb.TraceStartRequest(follow_children=False,
                                    match_existing=False)
    assert explicit.HasField("follow_children")
    assert explicit.HasField("match_existing")


def test_trace_status_nested_roundtrip() -> None:
    resp = pb.TraceStatusResponse(status=pb.OpStatus(ok=True))
    sess = resp.sessions.add(session_id="trc-1", state="running",
                             events_stored=7, reason_stopped="")
    sess.caps.max_events = 5_000_000
    back = pb.TraceStatusResponse.FromString(resp.SerializeToString())
    assert back.status.ok is True
    assert back.sessions[0].session_id == "trc-1"
    assert back.sessions[0].caps.max_events == 5_000_000


def test_trace_session_status_driver_counter_numbers_are_stable() -> None:
    # Field numbers are part of the wire contract: 23..28 are the driver counters the live
    # test reads, appended after coverage_notes (22). Renumbering any of them is a break.
    fields = pb.TraceSessionStatus.DESCRIPTOR.fields_by_name
    want = {
        "irql_skips": 23, "locked_fallbacks": 24, "informer_partial_mask": 25,
        "supported_class_mask": 26, "active_informer_mask": 27, "proc_variant": 28,
    }
    for name, number in want.items():
        assert fields[name].number == number, name
    assert fields["irql_skips"].type == fields["locked_fallbacks"].type
    assert fields["informer_partial_mask"].type == fields["proc_variant"].type


def test_trace_session_status_driver_counters_roundtrip() -> None:
    resp = pb.TraceStatusResponse(status=pb.OpStatus(ok=True))
    sess = resp.sessions.add(session_id="trc-3", state="stopped")
    sess.irql_skips = 12
    sess.locked_fallbacks = 34
    sess.informer_partial_mask = 1 << 4      # FILE (class 4)
    sess.supported_class_mask = 0x21E        # classes START accepts
    sess.active_informer_mask = 1 << 4
    sess.proc_variant = 2
    back = pb.TraceStatusResponse.FromString(resp.SerializeToString()).sessions[0]
    assert back.irql_skips == 12
    assert back.locked_fallbacks == 34
    assert back.informer_partial_mask == 16
    assert back.supported_class_mask == 0x21E
    assert back.active_informer_mask == 16
    assert back.proc_variant == 2
    # A reply that did not carry them reads as zero (the 208-byte case).
    bare = pb.TraceSessionStatus()
    assert bare.irql_skips == 0 and bare.proc_variant == 0


def test_trace_session_status_coverage_fields_roundtrip() -> None:
    # Additive fields (19..22): counters and coverage notes survive the wire.
    resp = pb.TraceStatusResponse(status=pb.OpStatus(ok=True))
    sess = resp.sessions.add(session_id="trc-2", state="running")
    sess.unknown_records = 3
    sess.payload_dropped = 2
    sess.informer_dropped.extend([0, 5, 0, 0])
    sess.coverage_notes.append("file: volumes mounted after session start are not traced")
    back = pb.TraceStatusResponse.FromString(resp.SerializeToString()).sessions[0]
    assert back.unknown_records == 3
    assert back.payload_dropped == 2
    assert list(back.informer_dropped) == [0, 5, 0, 0]
    assert list(back.coverage_notes) == [
        "file: volumes mounted after session start are not traced"]
    # Absent counters read as zero / empty, so an older agent still parses.
    bare = pb.TraceSessionStatus()
    assert bare.unknown_records == 0 and list(bare.informer_dropped) == []
    assert list(bare.coverage_notes) == []


def test_trace_syscall_field_numbers_are_stable() -> None:
    # M7 (additive): the syscall status fields continue after proc_variant (28); the summary rollup
    # continues after child_process_details (18). Numbers are part of the wire contract.
    status = pb.TraceSessionStatus.DESCRIPTOR.fields_by_name
    want = {
        "syscall_state": 29, "syscall_refuse_reason": 30, "syscall_events_stored": 31,
        "syscall_counted_total": 32, "syscall_kmode_dropped": 33, "syscall_ring_dropped": 34,
        "syscall_toctou": 35,
    }
    for name, number in want.items():
        assert status[name].number == number, name
    summary = pb.TraceSummaryResponse.DESCRIPTOR.fields_by_name
    assert summary["syscall_counts_top"].number == 19
    assert _is_repeated(summary["syscall_counts_top"])
    assert _is_repeated(summary["top_paths"])


def _is_repeated(field) -> bool:
    # Version-tolerant: newer protobuf exposes FieldDescriptor.is_repeated and drops .label.
    rep = getattr(field, "is_repeated", None)
    if rep is None:
        rep = getattr(field, "label", 1) == 3  # LABEL_REPEATED on older protobuf
    return bool(rep)
