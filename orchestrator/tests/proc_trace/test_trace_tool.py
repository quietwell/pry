"""trace_manage MCP tool (proc_trace M0a scaffold).

Covers: every verb registered and answering, the start gates (allow_trace,
allow_event_stream, lab trust; no force override), the kernel-view guard (mitm's
'.user' rule, applied after the gates), cleanup verbs never gated,
action='actions' (with verb=), provenance classes, config defaults and YAML
wiring, and the empty pry.trace package.
"""
from __future__ import annotations

import importlib
import json
from pathlib import Path

import pytest
from fastmcp import FastMCP

from pry.config import PryConfig, load_config
from pry.findings import FindingsLedger
from pry.ida_bridge import IdaBridge, IdaConfigLite
from pry.mcp.tools import Context
from pry.mcp.tools import trace as trace_tool
from pry.mcp.tools._runtime import surface

ALL_VERBS = trace_tool.TRACE_ACTIONS
CLEANUP = ["status", "stop", "list", "purge", "audit"]
OTHER_VERBS = [v for v in ALL_VERBS if v not in ("start", "actions", *CLEANUP)]


class FakeSession:
    """Just enough of Session for the guard, the target stamp and the gates.
    No view is connected by default, so a verb that reaches the target answers
    not_connected (tests/proc_trace/test_trace_verbs.py covers connected flows)."""

    def __init__(self, focus: str = "lab.kernel") -> None:
        self.clients: dict[str, object] = {}
        self.focus = focus

    def resolve_view_name(self, name: str = "", client_id: str = "") -> str:
        return (name or "").strip().lower() or self.focus

    def machine_of(self, view: str) -> str:
        return view.rsplit(".", 1)[0]

    def assert_allowed(self, tool, action, args):
        return None

    def stamp_needed(self, view):
        return False

    def target_stamp(self, name=""):
        return None

    def record_tool_call(self, *a, **k):
        return None


class FakeRegistry:
    def __init__(self, trust: str) -> None:
        self.trust = trust

    def trust_for(self, machine: str) -> str:
        return self.trust


GATE_KINDS = {"trace_disabled", "event_stream_disabled", "trust_too_low"}


def mk(tmp_path: Path, *, allow_trace: bool = True, allow_event_stream: bool = True,
       trust: str = "lab", focus: str = "lab.kernel") -> FastMCP:
    cfg = PryConfig()
    cfg.security.allow_trace = allow_trace
    cfg.security.allow_event_stream = allow_event_stream
    cfg.artifacts.dir = str(tmp_path / "artifacts")
    (tmp_path / "artifacts").mkdir(parents=True, exist_ok=True)
    ledger = FindingsLedger(tmp_path / "artifacts" / "findings.db")
    bridge = IdaBridge(IdaConfigLite.from_config(cfg.ida), tmp_path / "artifacts")
    ctx = Context(cfg=cfg, session=FakeSession(focus), ledger=ledger, bridge=bridge)
    ctx._registry = FakeRegistry(trust)
    srv = FastMCP("t")
    trace_tool.register(srv, ctx)
    # The real call conventions (verb=, unknown-param bad_arg, schema pass).
    surface.install(srv, ctx)
    return srv


async def call(srv: FastMCP, args: dict) -> dict:
    res = await srv.call_tool("trace_manage", args)
    body = getattr(res, "structured_content", None)
    if body is None:
        text = getattr(res.content[0], "text", "") if res.content else ""
        body = json.loads(text) if text else {}
    return body


def error_of(body: dict) -> dict:
    err = body.get("error")
    return err if isinstance(err, dict) else {}


def actions_of(body: dict) -> dict:
    data = body.get("data") if isinstance(body.get("data"), dict) else body
    actions = data.get("actions") if isinstance(data, dict) else None
    return actions if isinstance(actions, dict) else {}


# ------------------------------------------------------------- registration --

def test_verb_list_is_the_contract_list() -> None:
    assert ALL_VERBS == [
        "start", "status", "events", "event", "tree", "summary", "timeline", "find",
        "tail", "export", "stop", "list", "purge", "payload", "file_reconstruct",
        "profile_create", "profile_list", "profile_delete", "diff_profile", "audit",
        "actions",
    ]


def test_every_verb_has_complete_help() -> None:
    assert set(trace_tool._TRACE_ACTION_HELP) == set(ALL_VERBS)
    for verb, spec in trace_tool._TRACE_ACTION_HELP.items():
        assert spec["one_liner"], verb
        assert "key_args" in spec and "example" in spec, verb


async def test_trace_manage_is_on_the_live_server() -> None:
    import _catalog

    from pry.mcp.tools import build_server

    server = build_server(_catalog._minimal_context())
    tools = {t.name: t for t in await server.list_tools()}
    assert "trace_manage" in tools
    assert tools["trace_manage"].parameters["properties"]["action"]["enum"] == ALL_VERBS


async def test_schema_publishes_verb_but_no_force(tmp_path) -> None:
    srv = mk(tmp_path)
    props = {t.name: t for t in await srv.list_tools()}["trace_manage"].parameters[
        "properties"]
    assert props["action"]["enum"] == ALL_VERBS
    assert "verb" in props          # virtual: help for one verb
    assert "force" not in props     # there is no trust override for trace


# ------------------------------------------------------------------ actions --

async def test_actions_lists_every_verb(tmp_path) -> None:
    body = await call(mk(tmp_path), {"action": "actions"})
    assert body["ok"] is True
    assert set(actions_of(body)) == set(ALL_VERBS)


async def test_actions_with_verb_narrows_to_one(tmp_path) -> None:
    body = await call(mk(tmp_path), {"action": "actions", "verb": "start"})
    assert body["ok"] is True
    assert set(actions_of(body)) == {"start"}


async def test_actions_with_unknown_verb_is_refused(tmp_path) -> None:
    body = await call(mk(tmp_path), {"action": "actions", "verb": "strat"})
    assert body["ok"] is False
    assert error_of(body)["kind"] == "unknown_action"
    assert error_of(body)["class"] == "bad_arg"


async def test_unknown_action_is_refused_with_a_hint(tmp_path) -> None:
    body = await call(mk(tmp_path), {"action": "strat"})
    assert body["ok"] is False
    assert error_of(body)["kind"] == "unknown_action"
    assert error_of(body)["class"] == "bad_arg"
    assert "action='actions'" in error_of(body)["hint"]
    assert "start" in error_of(body)["error"]     # the valid verbs are listed


# -------------------------------------------------------------- start gates --

async def test_start_refused_when_allow_trace_is_off(tmp_path) -> None:
    body = await call(mk(tmp_path, allow_trace=False), {"action": "start"})
    assert body["ok"] is False
    assert error_of(body)["kind"] == "trace_disabled"
    assert error_of(body)["class"] == "denied"
    assert "security.allow_trace" in error_of(body)["error"]


async def test_start_refused_when_event_stream_is_off(tmp_path) -> None:
    body = await call(mk(tmp_path, allow_event_stream=False), {"action": "start"})
    assert body["ok"] is False
    assert error_of(body)["kind"] == "event_stream_disabled"
    assert error_of(body)["class"] == "denied"


async def test_allow_trace_is_checked_before_event_stream(tmp_path) -> None:
    body = await call(mk(tmp_path, allow_trace=False, allow_event_stream=False),
                      {"action": "start"})
    assert error_of(body)["kind"] == "trace_disabled"


@pytest.mark.parametrize("trust", ["untrusted", "restricted"])
async def test_start_refused_below_lab_trust(tmp_path, trust) -> None:
    body = await call(mk(tmp_path, trust=trust), {"action": "start"})
    assert body["ok"] is False
    assert error_of(body)["kind"] == "trust_too_low"
    assert error_of(body)["class"] == "denied"
    assert trust in error_of(body)["error"]


async def test_start_has_no_force_override(tmp_path) -> None:
    body = await call(mk(tmp_path, trust="untrusted"),
                      {"action": "start", "force": True})
    assert body["ok"] is False
    assert error_of(body)["kind"] != "not_implemented"   # never gets past the gates


async def test_start_with_all_gates_open_needs_a_connected_view(tmp_path) -> None:
    body = await call(mk(tmp_path), {"action": "start",
                                     "target": {"image": ["notepad*.exe"]},
                                     "classes": ["proc"]})
    assert body["ok"] is False
    assert error_of(body)["kind"] == "not_connected"
    assert error_of(body)["class"] == "unavailable"
    assert "target_manage(action='connect'" in error_of(body)["hint"]


# ------------------------------------------------- everything else, ungated --

@pytest.mark.parametrize("verb", CLEANUP)
async def test_cleanup_verbs_are_never_gated(tmp_path, verb) -> None:
    srv = mk(tmp_path, allow_trace=False, allow_event_stream=False, trust="untrusted")
    body = await call(srv, {"action": verb})
    assert error_of(body).get("kind") not in GATE_KINDS
    assert error_of(body).get("class") != "denied"


@pytest.mark.parametrize("verb", OTHER_VERBS)
async def test_every_other_verb_is_not_gated_when_the_gates_are_closed(tmp_path, verb) -> None:
    srv = mk(tmp_path, allow_trace=False, allow_event_stream=False, trust="untrusted")
    body = await call(srv, {"action": verb})
    assert body["ok"] is False or verb in ("profile_list",)
    assert error_of(body).get("kind") not in GATE_KINDS


async def test_file_reconstruct_is_implemented_and_asks_for_its_path(tmp_path) -> None:
    body = await call(mk(tmp_path), {"action": "file_reconstruct", "session_id": "trc-1"})
    assert error_of(body)["kind"] == "bad_arg" and "path=" in error_of(body)["error"]
    assert "not_implemented" not in json.dumps(body)


# ------------------------------------------------------------ kernel view --

TARGET_VERBS = ["start", "status", "events", "event", "tree", "summary", "timeline",
                "find", "tail", "export", "stop", "purge", "payload",
                "file_reconstruct", "diff_profile", "audit"]
NO_VIEW_VERBS = ["actions", "list", "profile_create", "profile_list", "profile_delete"]


@pytest.mark.parametrize("verb", TARGET_VERBS)
async def test_target_verbs_refuse_the_user_view(tmp_path, verb) -> None:
    body = await call(mk(tmp_path), {"action": verb, "name": "lab.user"})
    assert body["ok"] is False
    assert error_of(body)["kind"] == "kernel_view_required"
    assert error_of(body)["class"] == "bad_arg"


async def test_bare_user_name_is_refused_as_well(tmp_path) -> None:
    body = await call(mk(tmp_path), {"action": "status", "name": "user"})
    assert error_of(body)["kind"] == "kernel_view_required"


@pytest.mark.parametrize("verb", ["start", "status", "audit"])
async def test_a_user_focus_is_refused_when_no_name_is_given(tmp_path, verb) -> None:
    body = await call(mk(tmp_path, focus="lab.user"), {"action": verb})
    assert error_of(body)["kind"] == "kernel_view_required"


async def test_start_gates_come_before_the_view_guard(tmp_path) -> None:
    body = await call(mk(tmp_path, allow_trace=False),
                      {"action": "start", "name": "lab.user"})
    assert error_of(body)["kind"] == "trace_disabled"
    body = await call(mk(tmp_path, trust="untrusted"),
                      {"action": "start", "name": "lab.user"})
    assert error_of(body)["kind"] == "trust_too_low"


async def test_kernel_view_passes_the_guard(tmp_path) -> None:
    body = await call(mk(tmp_path), {"action": "start", "name": "lab.kernel"})
    assert error_of(body)["kind"] == "not_connected"


@pytest.mark.parametrize("verb", NO_VIEW_VERBS)
async def test_orchestrator_side_verbs_never_look_at_the_view(tmp_path, verb) -> None:
    body = await call(mk(tmp_path), {"action": verb, "name": "lab.user"})
    assert error_of(body).get("kind") != "kernel_view_required"


# ------------------------------------------------- provenance and warnings --

@pytest.mark.parametrize("verb", ALL_VERBS)
async def test_no_unclassified_action_warning_for_any_verb(tmp_path, verb) -> None:
    body = await call(mk(tmp_path), {"action": verb})
    assert not any("unclassified" in w for w in body.get("warnings", []))


async def test_target_verbs_are_untrusted_and_control_verbs_are_not(tmp_path) -> None:
    srv = mk(tmp_path)
    body = await call(srv, {"action": "events"})
    assert body["provenance"] == {"untrusted_content": True, "source": "target"}
    for verb in ("actions", "list", "status", "stop", "profile_list"):
        assert "provenance" not in await call(srv, {"action": verb}), verb


# ------------------------------------------------------------ config / pkg --

def test_trace_config_defaults_match_the_contract() -> None:
    cfg = PryConfig()
    assert cfg.security.allow_trace is False
    assert cfg.security.allow_event_stream is False
    t = cfg.trace
    assert t.max_events == 5_000_000
    assert t.max_sessions == 4
    assert t.max_session_bytes == 2 * 1024**3
    assert t.max_payload_bytes == 1024**2
    assert t.hard_max_session_bytes == 16 * 1024**3
    assert t.hard_max_payload_bytes == 64 * 1024**2
    assert t.retention_days == 7
    assert t.lease_ms == 30000
    assert t.ring_mib == 16
    assert t.default_profile == "overview"
    assert t.allow_reveal is True


def test_trace_section_and_allow_trace_load_from_yaml(tmp_path) -> None:
    p = tmp_path / "c.yaml"
    p.write_text("security:\n  allow_trace: true\n"
                 "trace:\n  max_events: 1000\n  default_profile: full\n"
                 "  allow_reveal: false\n", encoding="utf-8")
    cfg = load_config(p, log_warnings=False)
    assert cfg.security.allow_trace is True
    assert cfg.trace.max_events == 1000
    assert cfg.trace.default_profile == "full"
    assert cfg.trace.allow_reveal is False
    assert cfg.config_warnings == []


def test_trace_key_typo_is_reported_not_silently_ignored(tmp_path) -> None:
    p = tmp_path / "c.yaml"
    p.write_text("trace:\n  max_event: 5\n", encoding="utf-8")
    cfg = load_config(p, log_warnings=False)
    assert cfg.trace.max_events == 5_000_000
    assert any("max_event" in w for w in cfg.config_warnings)


def test_trace_package_modules_import_and_are_documented() -> None:
    pkg = importlib.import_module("pry.trace")
    assert pkg.__doc__
    for name in ("session", "profiles", "redact", "export", "models", "view"):
        mod = importlib.import_module(f"pry.trace.{name}")
        assert mod.__doc__, name
