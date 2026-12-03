"""proc_trace M7 (orchestrator side): the hal_etw syscall source.

Covers the start gating matrix (config gate, cost acceptance, class rules, build
allow-list, base gates first), the agent's refusal kinds passed through with their
hints, the classes and options sent to the agent, the syscall status block and its
coverage notes, row rendering and redaction, and the trace_manage parameter budget.

The fake agent knows the syscall options and refusals. Tests that read the syscall
fields from a session status run only once the proto has them (the agent worker adds
them additively); the dict-level tests cover the same mapping either way.
"""
from __future__ import annotations

import json

import pytest

from pry.config import PryConfig, load_config
from pry.generated import pry_pb2 as pb
from pry.trace import models as M
from pry.trace import view as V
from pry.trace.session import resolve_classes

from .fake_trace import TraceHarness
from .test_trace_verbs import call, err, finish, mk, start_session

HAS_PROTO_SYSCALL = "syscall_state" in pb.TraceSessionStatus.DESCRIPTOR.fields_by_name
needs_proto = pytest.mark.skipif(not HAS_PROTO_SYSCALL,
                                 reason="proto TraceSessionStatus has no syscall_* fields yet")

SYS_ARGS = {"syscall": {"profile": "injection", "accept_cost": True}}
SECRET_PATH2 = "C:\\cache\\app.dat?token=s3cr3tvalue"


def host_ok(build_major: int = 26200, ubr: int = 9457):
    """A host_info stand-in: the target's build (the Agent service is not in this harness)."""
    async def host_info(*args, **kwargs):
        return {"ok": True, "os": {"build_major": build_major, "build_ubr": ubr}}
    return host_info


def armed(h: TraceHarness, client, *, build=(26200, 9457)) -> None:
    """Make the agent able to run the source and the target report the given build."""
    h.agent.syscall_available = True
    client.host_info = host_ok(*build)


def gate_cfg(**extra) -> dict:
    return {"allow_hal_etw": True, **extra}


# ----------------------------------------------------------- models / classes --

def test_syscall_and_object_are_classes_but_not_defaults_or_all() -> None:
    assert "syscall" in M.CLASSES and "object" in M.CLASSES
    assert set(M.SYSCALL_CLASSES) == {"syscall", "object"}
    assert not set(M.SYSCALL_CLASSES) & set(M.DEFAULT_CLASSES)
    assert not set(M.SYSCALL_CLASSES) & set(M.ALL_CLASSES)
    assert M.ALL_CLASSES == M.DEFAULT_CLASSES
    assert resolve_classes("all")[0] == M.ALL_CLASSES
    assert resolve_classes(["proc", "all"])[0] == M.ALL_CLASSES


def test_injection_preset_doc_mentions_the_syscall_calls() -> None:
    assert "syscall=" in M.PROFILE_PRESETS["injection"]
    assert "remote" in M.PROFILE_PRESETS["injection"]


def test_cost_text_states_the_machine_wide_cost_and_pins() -> None:
    assert "+240 ns" in M.SYSCALL_COST and "EVERY process" in M.SYSCALL_COST
    assert "26200.9457" in M.SYSCALL_COST and "lab-only" in M.SYSCALL_COST
    assert "VBS/HVCI off" in M.SYSCALL_COST and "no kernel debugger" in M.SYSCALL_COST


# ------------------------------------------------------------------ config --

def test_hal_etw_config_defaults_match_the_contract() -> None:
    cfg = PryConfig()
    assert cfg.trace.allow_hal_etw is False
    assert cfg.trace.syscall_build_allowlist == ["26200.9457"]


def test_hal_etw_config_loads_from_the_trace_section(tmp_path) -> None:
    p = tmp_path / "c.yaml"
    p.write_text("trace:\n  allow_hal_etw: true\n"
                 "  syscall_build_allowlist: ['26200.9457', '26200.9999']\n", encoding="utf-8")
    cfg = load_config(p, log_warnings=False)
    assert cfg.trace.allow_hal_etw is True
    assert cfg.trace.syscall_build_allowlist == ["26200.9457", "26200.9999"]
    assert cfg.config_warnings == []


def test_hal_etw_config_typo_is_reported_and_a_scalar_allowlist_is_wrapped(tmp_path) -> None:
    p = tmp_path / "c.yaml"
    p.write_text("trace:\n  allow_hal_etw_: true\n  syscall_build_allowlist: '26200.9457'\n",
                 encoding="utf-8")
    cfg = load_config(p, log_warnings=False)
    assert cfg.trace.allow_hal_etw is False           # the typo never switches the gate on
    assert any("allow_hal_etw_" in w for w in cfg.config_warnings)
    assert cfg.trace.syscall_build_allowlist == ["26200.9457"]
    assert any("expected a list" in w for w in cfg.config_warnings), cfg.config_warnings


# ---------------------------------------------------------- argument parsing --

@pytest.mark.parametrize("raw, ok", [
    (None, True), (False, True), ("", True), ({}, True),
    ("standard", True), ("injection", True), ("all", True), ("INJECTION", True),
    ("nope", False), (42, False), (["injection"], False),
    ({"accept_cost": True}, True), ({"accept_cost": "yes"}, False),
    ({"source": "instrumentation_callback"}, False), ({"source": "hal_etw"}, True),
    ({"profile": "custom", "store": ["NtOpenProcess"]}, True),
    ({"store": "NtOpenProcess, NtWriteVirtualMemory"}, True),
    ({"profile": "custom"}, False),                          # custom needs names
    ({"profile": "injection", "store": ["NtOpenProcess"]}, False),
    ({"profile": "bogus"}, False), ({"store": ["Nt Open"]}, False),
    ({"store": [3]}, False), ({"bogus": 1}, False),
])
def test_syscall_argument_shapes(raw, ok) -> None:
    from pry.mcp.tools import trace as trace_tool
    spec, problem = trace_tool._syscall_request(raw)
    assert (problem == "") is ok, (raw, problem)
    if ok and raw:
        assert spec is None or spec["source"] == "hal_etw"


def test_store_implies_custom_and_dedupes() -> None:
    from pry.mcp.tools import trace as trace_tool
    spec, _ = trace_tool._syscall_request({"store": ["NtOpenProcess", "NtOpenProcess"]})
    assert spec["profile"] == "custom" and spec["store"] == ["NtOpenProcess"]
    assert spec["accept_cost"] is False


# ---------------------------------------------------------- start: gating --

async def test_syscall_is_refused_when_the_config_gate_is_closed(tmp_path) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client)                         # allow_hal_etw stays False
        try:
            body = await call(srv, {"action": "start", "target": {"pids": [4242]},
                                    "syscall": {"accept_cost": True}})
        finally:
            await finish(ctx, client)
    assert body["ok"] is False and err(body)["kind"] == "syscall_disabled"
    assert err(body)["class"] == "denied" and "trace.allow_hal_etw" in err(body)["hint"]
    assert h.agent.start_requests == []


async def test_base_gates_are_checked_before_the_syscall_gate(tmp_path) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client, trust="untrusted", allow_hal_etw=True)
        try:
            body = await call(srv, {"action": "start", "target": {"pids": [4242]},
                                    "syscall": SYS_ARGS["syscall"]})
        finally:
            await finish(ctx, client)
    assert err(body)["kind"] == "trust_too_low"
    assert h.agent.start_requests == []


async def test_cost_must_be_accepted_and_the_hint_states_the_cost(tmp_path) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client, **gate_cfg())
        try:
            preset = await call(srv, {"action": "start", "target": {"pids": [4242]},
                                      "syscall": "injection"})
            declined = await call(srv, {"action": "start", "target": {"pids": [4242]},
                                        "syscall": {"accept_cost": False}})
        finally:
            await finish(ctx, client)
    for body in (preset, declined):
        assert body["ok"] is False and err(body)["kind"] == "syscall_cost_not_accepted"
        assert err(body)["class"] == "denied"
        hint = err(body)["hint"]
        for needle in ("+240 ns", "EVERY process", "lab-only", "26200.9457", "VBS/HVCI",
                       "kernel debugger", "accept_cost=true"):
            assert needle in hint, needle
    assert h.agent.start_requests == []


async def test_syscall_classes_need_the_source(tmp_path) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client, **gate_cfg())
        try:
            for classes in (["syscall"], ["object"], ["proc", "object"]):
                body = await call(srv, {"action": "start", "target": {"pids": [4242]},
                                        "classes": classes})
                assert err(body)["kind"] == "syscall_source_required", classes
                assert err(body)["class"] == "bad_arg"
        finally:
            await finish(ctx, client)
    assert h.agent.start_requests == []


async def test_bad_syscall_arguments_are_bad_arg_before_any_target_contact(tmp_path) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client, **gate_cfg())
        try:
            for raw in ("nope", {"profile": "custom"}, {"source": "instrumentation_callback"},
                        {"profile": "standard", "store": ["NtOpenProcess"]}):
                body = await call(srv, {"action": "start", "target": {"pids": [4242]},
                                        "syscall": raw})
                assert err(body)["kind"] == "bad_arg" and err(body)["class"] == "bad_arg", raw
        finally:
            await finish(ctx, client)
    assert h.agent.start_requests == []


async def test_build_must_be_on_the_allow_list(tmp_path) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client, **gate_cfg())
        try:
            armed(h, client, build=(26100, 1742))
            body = await call(srv, {"action": "start", "target": {"pids": [4242]}, **SYS_ARGS})
        finally:
            await finish(ctx, client)
    assert err(body)["kind"] == "build_not_allowlisted" and err(body)["class"] == "denied"
    assert "26100.1742" in err(body)["error"] and "26200.9457" in err(body)["hint"]
    assert h.agent.start_requests == []


async def test_an_unreadable_build_is_refused_as_unknown_and_retryable(tmp_path) -> None:
    async def broken(*args, **kwargs):
        raise RuntimeError("HostInfo missing on an older agent")

    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client, **gate_cfg())
        try:
            h.agent.syscall_available = True
            client.host_info = broken
            body = await call(srv, {"action": "start", "target": {"pids": [4242]}, **SYS_ARGS})
            client.host_info = lambda *a, **k: _async_value({"ok": False, "error": "no"})
            body2 = await call(srv, {"action": "start", "target": {"pids": [4242]}, **SYS_ARGS})
        finally:
            await finish(ctx, client)
    for b in (body, body2):
        assert err(b)["kind"] == "build_unknown" and err(b)["class"] == "unavailable"
        assert err(b)["retryable"] is True
    assert h.agent.start_requests == []


async def _async_value(value):
    return value


async def test_the_allow_list_comes_from_config(tmp_path) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client, **gate_cfg(syscall_build_allowlist=["26200.9999"]))
        try:
            armed(h, client)                                     # 26200.9457: not listed now
            body = await call(srv, {"action": "start", "target": {"pids": [4242]}, **SYS_ARGS})
        finally:
            await finish(ctx, client)
    assert err(body)["kind"] == "build_not_allowlisted"


# ---------------------------------------------------- start: happy path, options --

async def test_a_preset_start_sends_the_source_options_and_the_cost(tmp_path) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client, **gate_cfg())
        try:
            armed(h, client)
            body = await call(srv, {"action": "start", "target": {"pids": [4242]}, **SYS_ARGS})
        finally:
            await finish(ctx, client)
    assert body["ok"] is True, body
    data = body["data"]
    assert h.agent.start_options == [{"syscall_source": "hal_etw", "syscall_profile": "injection",
                                      "syscall_accept_cost": "true"}]
    assert list(h.agent.start_requests[0].classes) == [
        "proc", "thread", "image", "file", "reg", "handle", "syscall"]
    assert data["syscall"]["profile"] == "injection" and data["syscall"]["accept_cost"] is True
    assert "+240 ns" in data["syscall"]["cost"]
    # the start's warnings sit at the top of the envelope, the cost first
    assert body["warnings"] and "+240 ns" in body["warnings"][0], body["warnings"]


async def test_custom_store_is_sent_as_csv_and_only_for_custom(tmp_path) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client, **gate_cfg())
        try:
            armed(h, client)
            await start_session(srv, target={"pids": [4242]},
                                syscall={"accept_cost": True,
                                         "store": ["NtOpenProcess", "NtWriteVirtualMemory"]})
        finally:
            await finish(ctx, client)
    opts = h.agent.start_options[0]
    assert opts["syscall_profile"] == "custom"
    assert opts["syscall_ssn_store"] == "NtOpenProcess,NtWriteVirtualMemory"


async def test_object_class_comes_with_the_source(tmp_path) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client, **gate_cfg())
        try:
            armed(h, client)
            data = await start_session(srv, target={"pids": [4242]}, classes=["object"],
                                       syscall={"accept_cost": True, "profile": "standard"})
        finally:
            await finish(ctx, client)
    assert set(data["classes"]) == {"object", "syscall"}
    assert set(h.agent.start_requests[0].classes) == {"object", "syscall"}


async def test_all_plus_syscall_adds_only_the_source_to_the_six(tmp_path) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client, **gate_cfg())
        try:
            armed(h, client)
            data = await start_session(srv, target={"pids": [4242]}, classes="all",
                                       syscall={"accept_cost": True})
        finally:
            await finish(ctx, client)
    assert data["classes"] == ["proc", "thread", "image", "file", "reg", "handle", "syscall"]
    assert "object" not in data["classes"]


async def test_classes_all_without_syscall_never_sends_the_source(tmp_path) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client, **gate_cfg())
        try:
            armed(h, client)
            data = await start_session(srv, target={"pids": [4242]}, classes="all")
        finally:
            await finish(ctx, client)
    assert h.agent.start_options == [{}]
    assert "syscall" not in data["classes"] and "object" not in data["classes"]


async def test_named_classes_are_taken_as_written_when_the_source_is_on(tmp_path) -> None:
    async with TraceHarness() as h:
        h.agent.unavailable_classes = {"reg"}
        client = await h.client()
        srv, ctx = mk(tmp_path, client, **gate_cfg())
        try:
            armed(h, client)
            body = await call(srv, {"action": "start", "target": {"pids": [4242]},
                                    "syscall": {"accept_cost": True}})
        finally:
            await finish(ctx, client)
    # no silent drop: a class the agent lacks refuses the start (the default fallback is off)
    assert err(body)["kind"] == "classes_unavailable"
    assert body["data"]["classes_unavailable"] == ["reg"]
    assert not [s for s in h.agent.sessions.values() if s.state == "running"]


# ------------------------------------------------ start: agent refusals, passed through --

@pytest.mark.parametrize("kind, cls, needle, retryable", [
    ("vbs_hvci_on", "denied", "Memory Integrity", False),
    ("kernel_debugger", "denied", "debugger", False),
    ("build_not_allowlisted", "denied", "syscall_build_allowlist", False),
    ("calibration_failed", "failed", "self-calibration", False),
    ("logger_or_pmc_busy", "transient", "retry", True),
])
async def test_agent_refusal_kinds_pass_through_with_their_hint(tmp_path, kind, cls, needle,
                                                              retryable) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client, **gate_cfg())
        try:
            armed(h, client)
            h.agent.syscall_refuse = kind
            body = await call(srv, {"action": "start", "target": {"pids": [4242]}, **SYS_ARGS})
        finally:
            await finish(ctx, client)
    assert body["ok"] is False
    assert err(body)["kind"] == kind and err(body)["class"] == cls
    assert needle in err(body)["hint"]
    assert bool(err(body).get("retryable")) is retryable
    assert h.agent.sessions == {}                   # nothing was armed


async def test_an_agent_bad_arg_refusal_keeps_the_bad_arg_class(tmp_path) -> None:
    """An unknown store name is refused by the agent as kind bad_arg (the message lists names);
    the class must be bad_arg too, not the catch-all failed."""
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client, **gate_cfg())
        try:
            armed(h, client)
            h.agent.syscall_refuse = "bad_arg"
            body = await call(srv, {"action": "start", "target": {"pids": [4242]}, **SYS_ARGS})
        finally:
            await finish(ctx, client)
    assert body["ok"] is False
    assert err(body)["kind"] == "bad_arg" and err(body)["class"] == "bad_arg"
    assert h.agent.sessions == {}                   # nothing was armed


async def test_the_source_is_unavailable_on_an_agent_without_it(tmp_path) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client, **gate_cfg())
        try:
            client.host_info = host_ok()            # build fine, but the agent lacks the class
            body = await call(srv, {"action": "start", "target": {"pids": [4242]}, **SYS_ARGS})
        finally:
            await finish(ctx, client)
    assert err(body)["kind"] == "classes_unavailable"
    assert set(body["data"]["classes_unavailable"]) == {"syscall"}
    assert not [s for s in h.agent.sessions.values() if s.state == "running"]


async def test_a_cleanup_verb_still_answers_with_the_gate_closed(tmp_path) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client)            # allow_hal_etw False
        try:
            data = await call(srv, {"action": "list"})
        finally:
            await finish(ctx, client)
    assert data["ok"] is True


# ------------------------------------------------------- param budget / schema --

async def test_trace_manage_gains_exactly_one_parameter(tmp_path) -> None:
    from .test_trace_tool import mk as mk_tool
    srv = mk_tool(tmp_path)
    props = {t.name: t for t in await srv.list_tools()}["trace_manage"].parameters["properties"]
    assert "syscall" in props
    assert len(props) <= 30


# --------------------------------------------------------- view rendering --

def test_syscall_row_renders_the_call_with_its_status() -> None:
    display, brief = V.describe_row(
        "syscall", "write_virtual_memory", "NtWriteVirtualMemory", "",
        {"target_pid": 1234, "region_base": 0x7FF000, "region_size": 4096, "protection": 0x40},
        result="SUCCESS")
    assert display == ("NtWriteVirtualMemory(target_pid=1234, base=0x7ff000, size=4096, "
                       "prot=RWX) -> SUCCESS")
    assert brief["syscall"] == "NtWriteVirtualMemory" and brief["flagged"] is False
    assert brief["args"]["prot"] == "RWX"


def test_toctou_or_unresolved_is_flagged_from_the_row_flag() -> None:
    # the agent sets 0x800 on the row (kRecSyscallToctou); the detail carries no such key
    display, brief = V.describe_row(
        "syscall", "create_thread_ex", "NtCreateThreadEx", "explorer.exe (1234)",
        {"target_pid": 1234, "decoded": False}, result="0x00000005", flags=0x800)
    assert display.endswith("-> 0x00000005 TOCTOU/UNRESOLVED")
    assert brief["flagged"] is True and brief["decoded_name"] == "explorer.exe (1234)"
    plain, pbrief = V.describe_row("syscall", "create_thread_ex", "NtCreateThreadEx", "",
                                   {"target_pid": 1234}, result="SUCCESS", flags=0x2)
    assert plain.endswith("-> SUCCESS") and pbrief["flagged"] is False


def test_the_agent_hex_string_shape_renders_like_the_ints() -> None:
    # dec/dec_syscall.cpp sends addresses, sizes, masks and protections as hex text
    display, brief = V.describe_row(
        "syscall", "write_virtual_memory", "NtWriteVirtualMemory", "",
        {"target_pid": 1234, "region_base": "0x7ff000", "region_size": "0x1000",
         "protection": "0x40", "decoded": True, "args": ["0x4", "0x7ff000", "0x1000"]},
        result="SUCCESS")
    assert display == ("NtWriteVirtualMemory(target_pid=1234, base=0x7ff000, size=4096, "
                       "prot=RWX) -> SUCCESS")
    assert brief["arg_values"] == ["0x4", "0x7ff000", "0x1000"]


def test_protection_names_and_unknown_values() -> None:
    names = {0x02: "R", 0x04: "RW", 0x20: "RX", 0x40: "RWX", 0x01: "NA"}
    for raw, want in names.items():
        d, _ = V.describe_row("syscall", "protect", "NtProtectVirtualMemory", "",
                              {"protection": raw})
        assert d.endswith(f"prot={want})"), (raw, d)
        d, _ = V.describe_row("syscall", "protect", "NtProtectVirtualMemory", "",
                              {"protection": f"0x{raw:x}"})
        assert d.endswith(f"prot={want})"), (raw, d)
    d, _ = V.describe_row("syscall", "protect", "NtProtectVirtualMemory", "",
                          {"protection": 0x1234})
    assert "prot=0x1234" in d


def test_object_row_shows_kind_name_access_and_status() -> None:
    display, brief = V.describe_row("object", "mutant", "\\BaseNamedObjects\\Global\\X", "",
                                    {"access": 0x1F0001}, result="SUCCESS")
    assert display == "mutant \\BaseNamedObjects\\Global\\X access=0x1f0001 -> SUCCESS"
    assert brief["object_type"] == "mutant" and brief["access"] == "0x1f0001"


def test_object_row_with_no_name_is_not_blank() -> None:
    display, _ = V.describe_row("object", "token", "", "", {}, result="")
    assert display == "token <unnamed>"


# ----------------------------------------------------------- end to end rows --

async def test_syscall_rows_flag_toctou_and_redact_decoded_paths(tmp_path) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client, **gate_cfg())
        try:
            armed(h, client)
            sid = (await start_session(srv, target={"pids": [4242]}, **SYS_ARGS))["session"]
            detail = json.dumps({"target_pid": 1234, "decoded": False,
                                 "file_name": SECRET_PATH2})
            h.agent.sessions[sid].events.append(syscall_event(
                seq=1, detail=detail, path2=SECRET_PATH2, flags=0x800))
            body = await call(srv, {"action": "events", "session_id": sid,
                                    "fields": ["id", "path", "path2"]})
            revealed = await call(srv, {"action": "events", "session_id": sid,
                                        "fields": ["id", "path2"], "reveal": ["paths"]})
        finally:
            await finish(ctx, client)
    row = body["data"]["rows"][0]
    assert "TOCTOU/UNRESOLVED" in row["path"] and row["path"].startswith("NtWriteVirtualMemory(")
    assert "s3cr3tvalue" not in json.dumps(body)
    assert body["data"]["redacted"] >= 1
    assert "s3cr3tvalue" in json.dumps(revealed["data"]["rows"][0])


def syscall_event(*, seq: int, detail: str, path2: str, flags: int = 0):
    """A syscall row as the agent stores it: path is the call, path2 the decoded name, and
    flags carries the agent's TOCTOU-or-unresolved bit (0x800)."""
    from .fake_trace import FakeEvent
    return FakeEvent(seq=seq, cls="syscall", op="call",
                     path="NtWriteVirtualMemory", path2=path2, detail=detail, t_offset=seq,
                     result="SUCCESS", flags=flags)


# ------------------------------------------------------- syscall status block --

def test_a_status_without_syscall_fields_reports_nothing_known() -> None:
    from pry.trace.models import session_loss
    loss = session_loss({"session_id": "trc-1", "state": "running"})
    assert loss["syscall"] == {"reported": False, "state": "unknown"}
    assert loss["coverage_notes"] == []


def test_syscall_block_keeps_counted_and_stored_apart_and_states_the_cost() -> None:
    from pry.trace.models import session_loss
    loss = session_loss({"syscall_state": "armed", "syscall_events_stored": 7,
                         "syscall_counted_total": 900, "syscall_kmode_dropped": 0,
                         "syscall_ring_dropped": 0, "syscall_toctou": 0,
                         "classes_registered": ["proc", "syscall"]})
    block = loss["syscall"]
    assert block["reported"] is True and block["state"] == "armed"
    assert block["events_stored"] == 7 and block["counted_total"] == 900
    assert "+240 ns" in block["cost"]


def test_counted_calls_make_coverage_partial_and_say_not_stored() -> None:
    from pry.trace.models import coverage_status, session_loss
    loss = session_loss({"syscall_counted_total": 3, "syscall_events_stored": 1})
    assert any("counted, not stored" in n for n in loss["coverage_notes"])
    assert coverage_status("complete", loss=loss)[0] == "partial"


def test_toctou_and_drops_each_say_what_they_mean() -> None:
    from pry.trace.models import session_loss
    loss = session_loss({"syscall_toctou": 2, "syscall_ring_dropped": 5,
                         "syscall_kmode_dropped": 4})
    text = " | ".join(loss["coverage_notes"])
    assert "TOCTOU" in text and "NOT evidence" in text
    assert "5 stored call(s) refused by the syscall staging ring" in text
    assert "4 nested kernel-mode call(s) counted and not emitted" in text


def test_clean_syscall_counters_add_no_notes_and_keep_coverage() -> None:
    from pry.trace.models import coverage_status, session_loss
    loss = session_loss({"syscall_state": "armed", "syscall_events_stored": 3})
    assert loss["coverage_notes"] == []
    assert coverage_status("complete", loss=loss)[0] == "complete"


def test_syscall_notes_survive_the_note_cap() -> None:
    from pry.trace.models import COVERAGE_NOTES_MAX, session_loss
    agent_notes = [f"agent note {i}" for i in range(COVERAGE_NOTES_MAX + 5)]
    loss = session_loss({"coverage_notes": agent_notes, "syscall_toctou": 1})
    assert len(loss["coverage_notes"]) == COVERAGE_NOTES_MAX
    assert loss["coverage_notes"][0].startswith("syscall: 1 stored call(s)")


def test_a_refused_source_names_its_reason_and_hint() -> None:
    from pry.trace.models import session_loss
    block = session_loss({"syscall_refuse_reason": "vbs_hvci_on"})["syscall"]
    assert block["refuse_reason"] == "vbs_hvci_on"
    assert "Memory Integrity" in block["refuse_hint"]


@needs_proto
async def test_status_and_events_carry_the_syscall_block(tmp_path) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client, **gate_cfg())
        try:
            armed(h, client)
            sid = (await start_session(srv, target={"pids": [4242]}, **SYS_ARGS))["session"]
            h.agent.sessions[sid].syscall = {"syscall_state": "armed",
                                             "syscall_events_stored": 4,
                                             "syscall_counted_total": 90,
                                             "syscall_ring_dropped": 2, "syscall_toctou": 1}
            st = await call(srv, {"action": "status", "session_id": sid})
            evs = await call(srv, {"action": "events", "session_id": sid})
        finally:
            await finish(ctx, client)
    block = st["data"]["sessions"][0]["syscall"]
    assert block["reported"] is True and block["events_stored"] == 4
    assert block["counted_total"] == 90 and block["ring_dropped"] == 2 and block["toctou"] == 1
    assert "+240 ns" in block["cost"] and block["requested"] is True
    assert st["data"]["coverage"] == "partial"
    assert "syscall source requested" in st["data"]["hint"]
    assert evs["data"]["syscall"]["counted_total"] == 90
    assert evs["data"]["coverage"] == "partial"


@needs_proto
async def test_a_refused_source_is_visible_in_status(tmp_path) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client, **gate_cfg())
        try:
            armed(h, client)
            sid = (await start_session(srv, target={"pids": [4242]}, **SYS_ARGS))["session"]
            h.agent.sessions[sid].syscall = {"syscall_refuse_reason": "logger_or_pmc_busy"}
            st = await call(srv, {"action": "status", "session_id": sid})
        finally:
            await finish(ctx, client)
    assert "syscall source refused (logger_or_pmc_busy)" in st["data"]["hint"]


@needs_proto
async def test_summary_renders_syscall_counts_top(tmp_path) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client, **gate_cfg())
        try:
            armed(h, client)
            sid = (await start_session(srv, target={"pids": [4242]}, **SYS_ARGS))["session"]
            h.agent.sessions[sid].syscall_counts_top = [("NtReadFile", 900), ("NtYieldExecution", 40)]
            body = await call(srv, {"action": "summary", "session_id": sid})
        finally:
            await finish(ctx, client)
    assert body["data"]["syscall_counts_top"] == [
        {"key": "NtReadFile", "count": 900}, {"key": "NtYieldExecution", "count": 40}]


# ------------------------------------------- status without the proto fields --

class DictTraceClient:
    """Answers trace_status from plain dicts, so the syscall fields reach the orchestrator
    whether or not the proto message has them yet (the fields are read defensively)."""

    def __init__(self, sessions: list[dict]) -> None:
        self.sessions = sessions

    async def trace_status(self, session_id: str = "") -> dict:
        rows = [s for s in self.sessions if not session_id or s["session_id"] == session_id]
        return {"ok": True, "error": "", "agent_kind": "", "sessions": rows,
                "ring_capacity_bytes": 0, "ring_used_bytes": 0, "dropped_records_total": 0,
                "dropped_bytes_total": 0, "next_seq": 1}

    async def close(self) -> None:
        return None


async def test_status_reads_the_syscall_block_from_a_dict_status(tmp_path) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client, **gate_cfg())
        try:
            armed(h, client)
            sid = (await start_session(srv, target={"pids": [4242]}, **SYS_ARGS))["session"]
            ctx.session.clients["lab.kernel"] = DictTraceClient([{
                "session_id": sid, "state": "running", "classes_registered": ["proc", "syscall"],
                "events_stored": 4, "dropped": 0, "gaps": 0, "caps": {}, "lease_remaining_ms": 1,
                "syscall_state": "armed", "syscall_events_stored": 4,
                "syscall_counted_total": 90, "syscall_ring_dropped": 2, "syscall_toctou": 1}])
            st = await call(srv, {"action": "status", "session_id": sid})
        finally:
            await finish(ctx, client)
    assert st["ok"] is True, st
    block = st["data"]["sessions"][0]["syscall"]
    assert block["reported"] is True and block["events_stored"] == 4
    assert block["counted_total"] == 90 and block["ring_dropped"] == 2 and block["toctou"] == 1
    assert block["requested"] is True and "+240 ns" in block["cost"]
    assert st["data"]["coverage"] == "partial"
    assert "syscall source requested" in st["data"]["hint"]
    assert any("counted, not stored" in n for n in st["data"]["sessions"][0]["coverage_notes"])


async def test_status_names_a_refused_source(tmp_path) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client, **gate_cfg())
        try:
            armed(h, client)
            sid = (await start_session(srv, target={"pids": [4242]}, **SYS_ARGS))["session"]
            ctx.session.clients["lab.kernel"] = DictTraceClient([{
                "session_id": sid, "state": "running", "classes_registered": ["proc"],
                "caps": {}, "syscall_refuse_reason": "logger_or_pmc_busy"}])
            st = await call(srv, {"action": "status", "session_id": sid})
        finally:
            await finish(ctx, client)
    assert "syscall source refused (logger_or_pmc_busy)" in st["data"]["hint"]
    assert "retry" in st["data"]["sessions"][0]["syscall"]["refuse_hint"]


def test_summary_rollup_keeps_syscall_names_and_counts() -> None:
    from pry.mcp.tools import trace as trace_tool
    rows, redacted = trace_tool._rollup([{"key": "NtReadFile", "count": 900}],
                                        frozenset(), path_like=False)
    assert rows == [{"key": "NtReadFile", "count": 900}] and redacted == 0


class DictReadClient(DictTraceClient):
    """Adds the read verbs as plain dicts (no proto): an empty query and a summary that
    carries syscall_counts_top, so the events and summary paths run before the proto lands."""

    async def trace_query(self, session_id: str, **kwargs) -> dict:
        return {"ok": True, "error": "", "agent_kind": "", "rows": [], "total_matching": 0,
                "suppressed": [], "collapsed": 0, "dropped": 0, "gaps": [],
                "coverage": "complete", "classes_registered": [], "next_cursor": "",
                "profile_applied": "overview"}

    async def trace_summary(self, session_id: str, **kwargs) -> dict:
        return {"ok": True, "error": "", "agent_kind": "", "total_events": 0,
                "coverage": "complete", "dropped": 0, "gaps": [], "counts_by_class": [],
                "top_paths": [], "files_written": [], "files_deleted": [], "reg_writes": [],
                "modules_loaded": [], "failures_by_status": [], "child_processes": [],
                "syscall_counts_top": [{"key": "NtReadFile", "count": 900},
                                       {"key": "NtYieldExecution", "count": 40}]}


async def test_events_and_summary_read_the_syscall_block_without_the_proto(tmp_path) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client, **gate_cfg())
        try:
            armed(h, client)
            sid = (await start_session(srv, target={"pids": [4242]}, **SYS_ARGS))["session"]
            ctx.session.clients["lab.kernel"] = DictReadClient([{
                "session_id": sid, "state": "running", "classes_registered": ["proc", "syscall"],
                "caps": {}, "syscall_state": "armed", "syscall_events_stored": 4,
                "syscall_counted_total": 90, "syscall_toctou": 1}])
            evs = await call(srv, {"action": "events", "session_id": sid})
            summary = await call(srv, {"action": "summary", "session_id": sid})
        finally:
            await finish(ctx, client)
    assert evs["data"]["syscall"]["counted_total"] == 90
    assert evs["data"]["loss"]["syscall"]["toctou"] == 1
    assert evs["data"]["coverage"] == "partial"
    assert any("TOCTOU" in n for n in evs["data"]["coverage_notes"])
    assert summary["data"]["syscall"]["events_stored"] == 4
    assert summary["data"]["syscall_counts_top"] == [
        {"key": "NtReadFile", "count": 900}, {"key": "NtYieldExecution", "count": 40}]
    assert summary["data"]["coverage"] == "partial"


AGENT_REFUSAL_KINDS = ("vbs_hvci_on", "kernel_debugger", "build_not_allowlisted",
                       "calibration_failed", "logger_or_pmc_busy", "cost_not_accepted",
                       "hal_etw_disabled", "pmc_source_missing", "unknown")


@pytest.mark.parametrize("kind", AGENT_REFUSAL_KINDS)
def test_every_agent_refusal_kind_has_a_class_and_a_hint(kind) -> None:
    cls, hint = M.SYSCALL_REFUSALS[kind]
    assert cls in ("denied", "failed", "transient", "unavailable") and len(hint) > 20


async def test_agent_cost_refusal_passes_through_with_its_kind(tmp_path) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client, **gate_cfg())
        try:
            armed(h, client)
            h.agent.syscall_refuse = "cost_not_accepted"
            body = await call(srv, {"action": "start", "target": {"pids": [4242]}, **SYS_ARGS})
        finally:
            await finish(ctx, client)
    assert err(body)["kind"] == "cost_not_accepted" and err(body)["class"] == "denied"
    assert "+240 ns" in err(body)["hint"]
