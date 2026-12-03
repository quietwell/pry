"""proc_trace: argument text forms.

A client holding a stale trace_manage schema sends dicts and lists as JSON text (and a
``syscall=`` dict as plain text). These tests pin the forms every structured argument accepts:
the ``syscall=`` forms (a preset, a dict, the same dict as JSON text, the compact key=value
grammar, see ``trace_manage._syscall_pairs``) and JSON text for ``target``, ``classes``,
``capture``, ``reveal`` and ``fields``.

The parser cases run without the harness. The start and read cases run the real tool path
against the fake agent, so the options the agent receives are the ones checked.
"""
from __future__ import annotations

import json

import pytest

from pry.mcp.tools import trace as trace_tool

from .fake_trace import FakeEvent, TraceHarness
from .test_syscall_tier import armed, gate_cfg
from .test_trace_tool import mk as mk_tool
from .test_trace_verbs import SECRET_PATH, call, err, finish, mk, start_session

CUSTOM_STORE = ["NtWriteVirtualMemory", "NtProtectVirtualMemory"]
CUSTOM_STORE_CSV = "NtWriteVirtualMemory,NtProtectVirtualMemory"


def request(raw):
    return trace_tool._syscall_request(raw)


# --------------------------------------------------------- syscall= parser --

@pytest.mark.parametrize("raw, want", [
    ("injection", {"profile": "injection", "accept_cost": False, "store": []}),
    ("injection;accept_cost=true", {"profile": "injection", "accept_cost": True, "store": []}),
    ("injection,accept_cost=true", {"profile": "injection", "accept_cost": True, "store": []}),
    ("profile=injection;accept_cost=true", {"profile": "injection", "accept_cost": True, "store": []}),
    ("accept_cost=YES", {"profile": "standard", "accept_cost": True, "store": []}),
    ("accept_cost=0;profile=all", {"profile": "all", "accept_cost": False, "store": []}),
    ("profile=custom;accept_cost=true;store=NtWriteVirtualMemory|NtProtectVirtualMemory",
     {"profile": "custom", "accept_cost": True, "store": CUSTOM_STORE}),
    ("profile=custom;store=NtWriteVirtualMemory+NtProtectVirtualMemory",
     {"profile": "custom", "accept_cost": False, "store": CUSTOM_STORE}),
    ("source=hal_etw;profile=standard;accept_cost=1",
     {"profile": "standard", "accept_cost": True, "store": []}),
])
def test_compact_grammar_parses(raw, want) -> None:
    spec, problem = request(raw)
    assert problem == "", problem
    assert spec["source"] == "hal_etw"
    for key, value in want.items():
        assert spec[key] == value, key


@pytest.mark.parametrize("raw, needle", [
    ("profile=injection;bogus=1", "unknown key 'bogus'"),
    ("profile=injection;bogus=1", "accept_cost"),                 # the valid keys are listed
    ("injection;accept_cost=maybe", "not a boolean"),
    ("injection;standard", "no '='"),                              # a bare item only first
    ("profile=injection;profile=all", "more than once"),
    ("profile=;accept_cost=true", "has no value"),
    ("injection;", "empty item"),
    ("profile=custom;store=NtA||NtB", "empty name"),
    ("profile=injection;accept_cost=true;store=NtWriteVirtualMemory|NtProtectVirtualMemory",
     "profile 'custom'"),
    ("profile=custom;accept_cost=true", "needs store="),
    ("profile=nope;accept_cost=true", "is not one of"),
    ("source=instrumentation_callback", "not available"),
    ("nope", "is not one of"),
])
def test_compact_grammar_refusals_say_what_is_wrong(raw, needle) -> None:
    spec, problem = request(raw)
    assert spec is None
    assert needle in problem, problem


@pytest.mark.parametrize("raw, needle", [
    ('{"profile": ', "is not valid JSON"),
    ('{"profile": "injection", "accept_cost": "yes"}', "must be true or false"),
    ('{"bogus": 1}', "unknown key(s) bogus"),
    ('[1, 2]', "must be"),
    ('{"profile": "custom"}', "needs store="),
])
def test_json_text_refusals(raw, needle) -> None:
    spec, problem = request(raw)
    assert spec is None
    assert needle in problem, problem


def test_the_dict_json_text_and_compact_forms_agree() -> None:
    as_dict = request({"profile": "custom", "accept_cost": True, "store": CUSTOM_STORE})
    as_json = request('{"profile": "custom", "accept_cost": true, '
                      '"store": ["NtWriteVirtualMemory", "NtProtectVirtualMemory"]}')
    compact = request("profile=custom;accept_cost=true;store=NtWriteVirtualMemory|NtProtectVirtualMemory")
    assert as_dict == as_json == compact
    assert as_dict[1] == ""


def test_empty_json_object_text_is_off_like_an_empty_dict() -> None:
    assert request("{}") == (None, "")
    assert request({}) == (None, "")


# ------------------------------------------------- start: syscall= reaching the agent --

@pytest.mark.parametrize("syscall, profile, store_csv", [
    ("injection;accept_cost=true", "injection", None),
    ("profile=injection;accept_cost=true", "injection", None),
    ("injection,accept_cost=true", "injection", None),
    ('{"profile": "injection", "accept_cost": true}', "injection", None),       # stale client
    ({"profile": "injection", "accept_cost": True}, "injection", None),         # dict, control
    ('{"profile": "custom", "accept_cost": true, "store": '
     '["NtWriteVirtualMemory", "NtProtectVirtualMemory"]}', "custom", CUSTOM_STORE_CSV),
    ("profile=custom;accept_cost=true;store=NtWriteVirtualMemory|NtProtectVirtualMemory",
     "custom", CUSTOM_STORE_CSV),
])
async def test_accepted_forms_reach_the_agent_with_their_options(
        tmp_path, syscall, profile, store_csv) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client, **gate_cfg())
        try:
            armed(h, client)
            data = await start_session(srv, target={"pids": [4242]}, syscall=syscall)
        finally:
            await finish(ctx, client)
    expected = {"syscall_source": "hal_etw", "syscall_profile": profile,
                "syscall_accept_cost": "true"}
    if store_csv:
        expected["syscall_ssn_store"] = store_csv
    assert h.agent.start_options == [expected]
    assert "syscall" in data["classes"]
    assert data["syscall"]["profile"] == profile and data["syscall"]["accept_cost"] is True


async def test_a_preset_alone_still_hits_the_cost_gate(tmp_path) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client, **gate_cfg())
        try:
            armed(h, client)
            for syscall in ("injection", "profile=injection"):
                body = await call(srv, {"action": "start", "target": {"pids": [4242]},
                                        "syscall": syscall})
                assert err(body)["kind"] == "syscall_cost_not_accepted", syscall
                assert err(body)["class"] == "denied", syscall
        finally:
            await finish(ctx, client)
    assert h.agent.start_requests == []


@pytest.mark.parametrize("syscall, needle", [
    # the store rule the agent also enforces: store= needs profile custom
    ("profile=injection;accept_cost=true;store=NtWriteVirtualMemory|NtProtectVirtualMemory",
     "profile 'custom'"),
    ('{"source": "hal_etw", "profile": "injection", "accept_cost": true, '
     '"store": ["NtWriteVirtualMemory"]}', "profile 'custom'"),
    ("profile=injection;bogus=1", "unknown key 'bogus'"),
    ("injection;accept_cost=maybe", "not a boolean"),
    ('{"profile": ', "is not valid JSON"),
    ('{"profile": "injection", "accept_cost": "yes"}', "must be true or false"),
])
async def test_bad_syscall_text_is_bad_arg_before_any_target_contact(
        tmp_path, syscall, needle) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client, **gate_cfg())
        try:
            armed(h, client)
            body = await call(srv, {"action": "start", "target": {"pids": [4242]},
                                    "syscall": syscall})
        finally:
            await finish(ctx, client)
    assert body["ok"] is False
    assert err(body)["kind"] == "bad_arg" and err(body)["class"] == "bad_arg"
    assert needle in err(body)["error"], err(body)["error"]
    assert "shows them" in err(body)["hint"]          # the hint lists the accepted forms
    assert h.agent.start_requests == []


# ----------------------------------------------- start: target, classes, capture as text --

async def test_target_as_json_text_is_read_as_the_object(tmp_path) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        try:
            data = await start_session(srv, target='{"pids": [4242]}')
        finally:
            await finish(ctx, client)
    assert data["target"]["pids"] == [4242]
    assert list(h.agent.start_requests[0].pids) == [4242]


async def test_target_text_that_is_not_valid_json_is_bad_arg(tmp_path) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        try:
            body = await call(srv, {"action": "start", "target": '{"pids": '})
        finally:
            await finish(ctx, client)
    assert err(body)["kind"] == "bad_arg" and "is not valid JSON" in err(body)["error"]
    assert h.agent.start_requests == []


async def test_classes_as_json_text_is_the_list(tmp_path) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        try:
            data = await start_session(srv, target={"pids": [4242]},
                                       classes='["proc", "file"]')
        finally:
            await finish(ctx, client)
    assert data["classes"] == ["proc", "file"]


async def test_classes_text_that_is_not_valid_json_is_bad_arg(tmp_path) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        try:
            body = await call(srv, {"action": "start", "target": {"pids": [4242]},
                                    "classes": '["proc"'})
        finally:
            await finish(ctx, client)
    assert err(body)["kind"] == "bad_arg" and "is not valid JSON" in err(body)["error"]
    assert h.agent.start_requests == []


async def test_capture_as_json_text_is_the_dict(tmp_path) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        try:
            data = await start_session(srv, target={"pids": [4242]},
                                       capture='{"file_write": 4096}')
        finally:
            await finish(ctx, client)
    assert data["capture"] == {"file_write": 4096}


# ------------------------------------------------------- reads: reveal= and fields= as text --

async def test_reveal_and_fields_as_json_text_match_the_lists(tmp_path) -> None:
    async with TraceHarness() as h:
        sess = h.agent.add_session(events=[FakeEvent(seq=1, cls="reg", op="set",
                                                     path=SECRET_PATH, t_offset=1)])
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        try:
            as_lists = await call(srv, {"action": "events", "session_id": sess.sid,
                                        "fields": ["path", "bogus"], "verbosity": "full",
                                        "reveal": ["paths"]})
            as_text = await call(srv, {"action": "events", "session_id": sess.sid,
                                       "fields": '["path", "bogus"]', "verbosity": "full",
                                       "reveal": '["paths"]'})
            as_commas = await call(srv, {"action": "events", "session_id": sess.sid,
                                         "fields": "path, id", "reveal": "paths"})
        finally:
            await finish(ctx, client)
    assert as_text["ok"] is True, as_text
    assert as_text["data"]["rows"] == as_lists["data"]["rows"]
    assert as_text["data"]["fields"] == as_lists["data"]["fields"] == ["path"]
    assert "s3cr3tvalue" in json.dumps(as_text["data"]["rows"])
    assert as_commas["data"]["fields"] == ["path", "id"]


@pytest.mark.parametrize("args, needle", [
    ({"reveal": '["paths"'}, "reveal is not valid JSON"),
    ({"reveal": "[1, 2]"}, "list of strings"),
    ({"fields": '["path",'}, "fields is not valid JSON"),
])
async def test_bad_reveal_or_fields_text_is_bad_arg(tmp_path, args, needle) -> None:
    async with TraceHarness() as h:
        sess = h.agent.add_session(events=[])
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        try:
            body = await call(srv, {"action": "events", "session_id": sess.sid, **args})
        finally:
            await finish(ctx, client)
    assert err(body)["kind"] == "bad_arg" and needle in err(body)["error"], body


# ------------------------------------------------------------------ schema --

async def test_text_forms_are_in_the_published_schema(tmp_path) -> None:
    srv = mk_tool(tmp_path)
    props = {t.name: t for t in await srv.list_tools()}["trace_manage"].parameters["properties"]
    for name in ("target", "classes", "capture", "syscall", "reveal", "fields"):
        types = {x.get("type") for x in props[name].get("anyOf", [])}
        assert "string" in types, name
    assert len(props) <= 30
