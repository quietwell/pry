"""memory_manage's optional settings (``options={...}``).

A setting that is not a listed parameter is only useful if an agent can still
find it: these tests hold the published description, the per-verb help and the
call path together, so none of the three can drift from the others.
"""

from __future__ import annotations

import ast
import json
import re
from pathlib import Path

import _callsites
import _catalog
import pytest
from fastmcp import Client

from pry.mcp.tools import build_server
from pry.mcp.tools import mem as mem_pkg
from pry.mcp.tools._runtime import surface, verb_params
from pry.mcp.tools._runtime.envelope import _emit
from pry.mcp.tools._runtime.param_docs import SHARED_SHAPING
from pry.mcp.tools.mem._action_help import _MEMORY_ACTION_HELP
from pry.mcp.tools.memory import _MOVED_VERBS, MEMORY_ACTIONS

LISTED = set((
    "action name pid address base size space module path data_hex value "
    "value_type op value_hi delta pattern pattern_hex mask sections scope "
    "writable scan_id map_id map_id_b watch_id target_va offsets base_vas "
    "window_size vas needles code bytes_hex write_to reads decode count "
    "protect sha256 remote_path max_results limit offset fields filter "
    "summary verbosity detail timeout_s force verb cursor options").split())

# setting -> (a verb that reads it, a value that is not its default)
SAMPLES: dict[str, tuple[str, object]] = {
    "allow_fault": ("read", True), "allow_mmio": ("read", True),
    "compare_hash": ("read", "ab" * 32), "from_va": ("read", "0x1000"),
    "hash": ("read", "sha1"), "include_ascii": ("read", True),
    "partial": ("read", True), "resolve_physical": ("read", True),
    "verify": ("write", True), "allow_map_write": ("write", True),
    "arg": ("inject", 5), "direct_entry": ("inject", False),
    "entry_offset": ("inject", 4), "free_on_exit": ("inject", False),
    "keep_on_failure": ("inject", True), "kill_on_timeout": ("inject", True),
    "timeout_ms": ("inject", 500),
    "cow": ("pattern_scan", True), "executable": ("pattern_scan", True),
    "include_guarded": ("pattern_scan", True),
    "mem_types": ("pattern_scan", ["private"]),
    "want_names": ("regions", True),
    "level": ("heap_info", "sizes"),
    "access": ("watch", "rw"), "mode": ("watch", "hw"),
    "preempt_ok": ("watch", True), "slot": ("watch", 2), "tid": ("watch", 44),
    "interval_s": ("watch", 0.5), "max_events": ("watch", 5),
    "tag": ("watch", "x"),
    "arch": ("disasm", "x86"), "resolve_symbols": ("disasm", True),
    "syntax": ("disasm", "att"), "dry_run": ("assemble", False),
    "next_offset": ("walk_list", "0x8"), "max_hops": ("walk_list", 3),
    "min_len": ("strings", 3), "buckets": ("entropy", 8),
    "compact": ("resolve_range", True),
    "expect_ascii": ("follow_chain", True),
    "expect_module": ("follow_chain", "a.dll"),
    "expect_nonzero": ("follow_chain", True),
    "terminal_size": ("follow_chain", 16),
    "scopes": ("leak_scan", ["per_process"]),
    "align": ("value_scan", 4), "confirm_full_space": ("value_scan", True),
    "encoding": ("value_scan", "utf16be"), "endian": ("value_scan", "be"),
    "tolerance": ("value_scan", 0.25),
    "disk_spill_mode": ("pointer_map_create", "ram_only"),
    "max_candidates": ("pointer_map_create", 1000),
    "keep_disk": ("pointer_map_destroy", True),
    "decorate": ("pointer_scan", False),
    "fanout_per_level": ("pointer_scan", 8),
    "max_depth": ("pointer_scan", 3), "max_offset": ("pointer_scan", 256),
    "static_only": ("pointer_scan", False), "wall_ms": ("pointer_scan", 100),
    "chains": ("pointer_map_diff", [{"a": 1}]),
    "with_modules": ("dissect", False),
    "min_instances_for_class": ("dissect_compare", 2),
    "shared_ptr_min_vote": ("dissect_compare", 3),
}
FOLDED = set(SAMPLES)
# option spellings that stand for a listed param on one verb
ALIAS_OPTIONS = {
    "next_offset": ("walk_list", "value"), "max_hops": ("walk_list", "count"),
    "interval_s": ("watch", "timeout_s"), "tag": ("watch", "filter"),
    "max_events": ("watch", "max_results"),
}


@pytest.fixture()
def server():
    return build_server(_catalog._minimal_context())


@pytest.fixture()
def captured(monkeypatch):
    """A server whose memory handler only records what it was called with."""
    server = build_server(_catalog._minimal_context())
    seen: list[dict] = []

    async def fake(**kwargs):
        info = surface.CALL_INFO.get() or {}
        seen.append({"kwargs": kwargs, "call": dict(info.get("args") or {})})
        return _emit({"ok": True, "tool": "memory_manage",
                      "action": kwargs["action"], "data": {}})

    monkeypatch.setattr(mem_pkg, "_MEMORY_MANAGE_FN", fake)
    return server, seen


async def _call(server, args: dict, tool: str = "memory_manage") -> dict:
    res = await server.call_tool(tool, args)
    body = getattr(res, "structured_content", None)
    if not isinstance(body, dict):
        body = json.loads(res.content[0].text)
    return body


async def _definition(server) -> dict:
    for t in await server.list_tools():
        if t.name == "memory_manage":
            return {"name": t.name, "description": t.description,
                    "inputSchema": t.parameters}
    raise AssertionError("memory_manage")


def _names_in(text: str) -> set[str]:
    return set(re.findall(r"[a-z_0-9]+", text))


# ------------------------------------------------------- always visible --

async def test_the_listed_params_are_the_planned_ones(server) -> None:
    schema = (await _definition(server))["inputSchema"]
    assert set(schema["properties"]) == LISTED


async def test_every_folded_setting_is_named_in_the_published_text(server
                                                                   ) -> None:
    text = (await _definition(server))["inputSchema"]["properties"][
        "options"]["description"]
    assert not FOLDED - _names_in(text)
    assert "options={" in text                      # the call shape
    assert "action='actions'" in text               # where the meaning is


async def test_published_definition_fits_the_budget(server) -> None:
    size = len(json.dumps(await _definition(server), separators=(",", ":")))
    assert size <= 8600, size


async def test_every_listed_param_has_a_description(server) -> None:
    props = (await _definition(server))["inputSchema"]["properties"]
    bare = [p for p, s in props.items()
            if p != "action" and p not in SHARED_SHAPING
            and not s.get("description")]
    assert not bare


# ---------------------------------------------------------------- help --

async def test_help_names_exactly_the_options_each_verb_reads(server) -> None:
    fn = None
    for t in await server.list_tools():
        if t.name == "memory_manage":
            fn = t.fn
    usage = verb_params.build("memory_manage", fn)
    native = FOLDED - set(ALIAS_OPTIONS)
    wrong = {}
    for verb in MEMORY_ACTIONS:
        if verb == "actions":
            continue
        used = usage.used(verb)
        assert used is not None, verb
        want = set(used & native) | {
            a for a, (v, _t) in ALIAS_OPTIONS.items() if v == verb}
        have = set(_MEMORY_ACTION_HELP[verb].get("options") or {})
        if want != have:
            wrong[verb] = {"missing": sorted(want - have),
                           "extra": sorted(have - want)}
    assert not wrong


def test_every_folded_setting_is_in_some_verbs_help() -> None:
    helped: set[str] = set()
    for row in _MEMORY_ACTION_HELP.values():
        for name, text in (row.get("options") or {}).items():
            assert isinstance(text, str) and len(text) > 8, (name, text)
            helped.add(name)
    assert helped == FOLDED


async def test_one_verbs_help_explains_its_options(server) -> None:
    body = await _call(server, {"action": "actions", "verb": "value_scan"})
    options = body["data"]["actions"]["value_scan"]["options"]
    assert "'auto'" in options["align"]
    assert "1e-4" in options["tolerance"]


async def test_the_full_listing_names_each_verbs_options(server) -> None:
    body = await _call(server, {"action": "actions"})
    rows = body["data"]["actions"]
    for verb, row in _MEMORY_ACTION_HELP.items():
        want = set(row.get("options") or {})
        assert _names_in(rows[verb].get("options", "")) == want, verb


async def test_key_args_hold_only_listed_params() -> None:
    wrong = {
        verb: sorted(set(_callsites.key_arg_tokens(row.get("key_args", "")))
                     - LISTED - {"none"})
        for verb, row in _MEMORY_ACTION_HELP.items()}
    assert not {v: w for v, w in wrong.items() if w}


@pytest.mark.parametrize("verb", ["read", "value_scan", "pointer_map_create",
                                  "inject", "watch"])
def test_common_examples_show_the_options_form(verb) -> None:
    assert "options={" in _MEMORY_ACTION_HELP[verb]["example"]


# ---------------------------------------------------------- the call path --

@pytest.mark.parametrize("name", sorted(SAMPLES))
async def test_an_option_reaches_the_handler(captured, name) -> None:
    server, seen = captured
    verb, value = SAMPLES[name]
    body = await _call(server, {"action": verb, "options": {name: value}})
    assert body["ok"] is True, body
    assert not body.get("warnings"), body
    native = ALIAS_OPTIONS.get(name, ("", name))[1]
    assert seen[0]["kwargs"][native] == value


@pytest.mark.parametrize("name", sorted(SAMPLES))
async def test_a_setting_outside_options_is_refused_with_the_right_call(
        captured, name) -> None:
    server, seen = captured
    verb, value = SAMPLES[name]
    err = (await _call(server, {"action": verb, name: value}))["error"]
    assert err["kind"] == "bad_arg"
    assert f"options={ {name: value}!r}" in err["error"], err
    assert err["did_you_mean"] == {name: [f"options.{name}"]}
    assert not seen


async def test_the_corrected_call_keeps_the_options_already_sent(captured
                                                                 ) -> None:
    server, seen = captured
    body = await _call(server, {"action": "value_scan", "align": 1,
                                "tolerance": 0.5, "options": {"cow": True}})
    assert ("options={'cow': True, 'align': 1, 'tolerance': 0.5}"
            in body["error"]["error"])
    assert not seen


@pytest.mark.parametrize("alias", sorted(ALIAS_OPTIONS))
async def test_a_verb_takes_only_its_own_name_for_a_param(captured, alias
                                                          ) -> None:
    server, seen = captured
    verb, native = ALIAS_OPTIONS[alias]
    err = (await _call(server, {"action": verb, native: 5}))["error"]
    assert err["kind"] == "bad_arg"
    assert f"options={ {alias: 5}!r}, not {native}=" in err["error"]
    assert not seen


async def test_watch_stop_takes_only_watch_id(captured) -> None:
    server, seen = captured
    err = (await _call(server, {"action": "watch_stop",
                                "module": "w0001"}))["error"]
    assert "watch_id='w0001', not module=" in err["error"]
    assert not seen
    await _call(server, {"action": "watch_stop", "watch_id": "w0001"})
    assert seen[0]["kwargs"]["module"] == "w0001"


async def test_defaults_a_client_fills_in_are_not_a_mistake(captured) -> None:
    server, seen = captured
    body = await _call(server, {
        "action": "watch", "max_results": 64, "filter": "", "timeout_s": 0,
        "module": "", "options": {"max_events": 5}})
    assert body["ok"] is True, body
    assert seen[0]["kwargs"]["max_results"] == 5


async def test_kernel_true_points_to_space(captured) -> None:
    server, seen = captured
    err = (await _call(server, {"action": "read", "kernel": True}))["error"]
    assert err["kind"] == "bad_arg"
    assert err["did_you_mean"] == {"kernel": ["space='kernel'"]}
    assert not seen


@pytest.mark.parametrize("verb,name,value,got", [
    ("read", "allow_fault", "true", True),
    ("read", "allow_fault", "maybe", "refused"),
    ("read", "allow_fault", None, "refused"),
    ("inject", "arg", "8", 8), ("inject", "arg", "0x10", "refused"),
    ("value_scan", "tolerance", "0.5", 0.5),
    ("value_scan", "tolerance", "near", "refused"),
    ("read", "hash", 5, "refused"),
    ("pattern_scan", "mem_types", ["private"], ["private"]),
    ("pattern_scan", "mem_types", "private", "refused"),
    ("walk_list", "max_hops", "3", 3), ("watch", "interval_s", "2", 2.0),
    ("watch", "max_events", "many", "refused"),
])
async def test_option_values_are_type_checked(captured, verb, name, value, got
                                              ) -> None:
    server, seen = captured
    body = await _call(server, {"action": verb, "options": {name: value}})
    if got == "refused":
        assert body["error"]["kind"] == "bad_arg" and not seen
        assert f"options.{name}" in body["error"]["error"]
        return
    native = ALIAS_OPTIONS.get(name, ("", name))[1]
    assert seen[0]["kwargs"][native] == got
    assert type(seen[0]["kwargs"][native]) is type(got)


async def test_text_values_are_coerced_inside_options(captured) -> None:
    server, seen = captured
    await _call(server, {"action": "inject", "options": {
        "arg": "8", "direct_entry": "false"}})
    got = seen[0]["kwargs"]
    assert got["arg"] == 8 and type(got["arg"]) is int
    assert got["direct_entry"] is False


async def test_a_refused_option_value_is_named(captured) -> None:
    server, seen = captured
    body = await _call(server, {"action": "read",
                                "options": {"allow_fault": "maybe"}})
    assert body["error"]["kind"] == "bad_arg"
    assert "options.allow_fault" in body["error"]["error"]
    assert not seen


@pytest.mark.parametrize("options", [None, {}, ""])
async def test_empty_options_are_fine(captured, options) -> None:
    server, seen = captured
    body = await _call(server, {"action": "read", "options": options})
    assert body["ok"] is True and len(seen) == 1


async def test_options_may_arrive_as_a_json_string(captured) -> None:
    server, seen = captured
    await _call(server, {"action": "value_scan",
                         "options": '{"align": 8, "endian": "be"}'})
    assert seen[0]["kwargs"]["align"] == 8
    assert seen[0]["kwargs"]["endian"] == "be"


@pytest.mark.parametrize("options", ["{align: 8", '["align"]', 8, ["align"]])
async def test_options_that_are_not_an_object_are_refused(captured, options
                                                          ) -> None:
    server, seen = captured
    body = await _call(server, {"action": "value_scan", "options": options})
    assert body["error"]["kind"] == "bad_arg"
    assert "options={" in body["error"]["error"]
    assert not seen


async def test_an_unknown_option_suggests_and_lists(captured) -> None:
    server, seen = captured
    body = await _call(server, {"action": "value_scan",
                                "options": {"algn": 4}})
    err = body["error"]
    assert err["kind"] == "bad_arg"
    assert "align" in err["did_you_mean"]["algn"]
    for name in _MEMORY_ACTION_HELP["value_scan"]["options"]:
        assert name in err["error"]
    assert not seen


@pytest.mark.parametrize("name,value", [("force", True), ("name", "x"),
                                        ("pid", 4), ("options", {}),
                                        ("watch_id", "w1")])
async def test_a_listed_param_is_not_an_option(captured, name, value) -> None:
    server, seen = captured
    body = await _call(server, {"action": "read", "options": {name: value}})
    assert body["error"]["kind"] == "bad_arg"
    assert name in body["error"]["error"]
    assert not seen


@pytest.mark.parametrize("name,value,reader", [
    ("align", 4, "value_scan"), ("max_events", 5, "watch"),
    ("next_offset", 8, "walk_list"),
])
async def test_an_option_the_verb_does_not_read_warns(captured, name, value,
                                                      reader) -> None:
    server, seen = captured
    body = await _call(server, {"action": "vad", "options": {name: value}})
    assert body["ok"] is True, body
    warning = " ".join(body["warnings"])
    assert f"ignored {name}=" in warning and reader in warning
    assert len(seen) == 1


async def test_the_gates_see_the_merged_arguments(captured) -> None:
    server, seen = captured
    await _call(server, {"action": "watch", "force": True,
                         "name": "lab.kernel", "options": {"max_events": 5}})
    call = seen[0]["call"]
    assert call["force"] is True and call["name"] == "lab.kernel"
    assert call["max_results"] == 5
    assert "options" not in call and "max_events" not in call


# ------------------------------------------------------ the allow_fault gate --

async def test_allow_fault_refusal_shows_the_options_form(server) -> None:
    body = await _call(server, {"action": "read", "address": "0x1000",
                                "size": 8, "options": {"allow_fault": True}})
    assert body["error"]["kind"] == "not_allowed"
    assert "options={'allow_fault': true}" in body["error"]["error"]
    assert "options={'partial': true}" in body["error"]["hint"]


async def test_allow_fault_only_stops_verbs_that_would_use_it(server) -> None:
    body = await _call(server, {"action": "vad", "pid": 4,
                                "options": {"allow_fault": True}})
    assert body["error"]["kind"] != "not_allowed"
    assert any("allow_fault" in w for w in body["warnings"]), body


# ------------------------------------------------------------- moved verbs --

@pytest.mark.parametrize("args", [
    {"action": "modules", "name_regex": "x"},
    {"action": "global_find", "kinds": ["module"], "regex": True},
    {"action": "threads", "options": {"bogus": 1}},
])
async def test_a_moved_verb_answers_moved_whatever_it_was_sent(server, args
                                                              ) -> None:
    body = await _call(server, args)
    assert body["error"]["kind"] == "moved", body
    assert body["replacement"]["tool"] == _MOVED_VERBS[args["action"]]["tool"]


# -------------------------------------------------------------- audit rows --

@pytest.mark.parametrize("args,params", [
    ({"action": "read", "addresss": "SECRET1"}, ["addresss"]),
    ({"action": "read", "pid": "SECRET2"}, ["pid"]),
    ({"action": "read", "options": {"alow_fault": "SECRET3"}},
     ["options.alow_fault"]),
    ({"action": "modules", "filter": "SECRET4"}, ["filter"]),
    ({"action": "read", "options": "SECRET5"}, ["options"]),
])
async def test_a_rejected_call_leaves_one_row_of_names(args, params) -> None:
    ctx = _catalog._minimal_context()
    server = build_server(ctx)
    before = len(ctx.session.tool_log)
    await _call(server, args)
    rows = ctx.session.tool_log[before:]
    assert len(rows) == 1, rows
    row = rows[0]
    assert (row.tool, row.action, row.ok) == (
        "memory_manage", args["action"], False)
    for p in params:
        assert p in row.args["params"]
    assert "SECRET" not in json.dumps(row.args) + row.error


# ---------------------------------------------------------- texts under mem/ --

_MEM = Path(mem_pkg.__file__).parent
# handler files that serve verbs which now live on other tools: the param
# names in their messages are those tools' params
_MOVED_HANDLERS = {
    "coherency.py", "global_find.py", "handle_ops.py", "handles.py",
    "hidden_proc.py", "idt.py", "modules.py", "obj_browse.py", "pool.py",
    "processes.py", "stack_walk.py", "threads.py",
}


def _strings(path: Path) -> list[tuple[int, str]]:
    """Every string literal of a module that is not a docstring."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    skip: set[int] = set()
    for node in ast.walk(tree):
        body = getattr(node, "body", None)
        if (isinstance(body, list) and body and isinstance(body[0], ast.Expr)
                and isinstance(body[0].value, ast.Constant)):
            skip.add(id(body[0].value))
    out = []
    for node in ast.walk(tree):
        if isinstance(node, ast.JoinedStr):
            skip.update(id(v) for v in node.values)
            out.append((node.lineno, "".join(
                v.value if isinstance(v, ast.Constant) else "{}"
                for v in node.values)))
        elif (isinstance(node, ast.Constant) and isinstance(node.value, str)
              and id(node) not in skip):
            out.append((node.lineno, node.value))
    return out


def test_no_hint_or_example_points_at_a_moved_verb() -> None:
    moved = "|".join(sorted(_MOVED_VERBS, key=len, reverse=True))
    pattern = re.compile(
        rf"memory_manage(\(\s*action\s*=\s*['\"]|\.|\s+)({moved})\b")
    gate = re.compile(rf'_require_driver\(ctx, "memory_manage", "({moved})"')
    found = []
    for path in sorted(_MEM.glob("*.py")):
        found += [f"{path.name}:{line}: {text[:80]}"
                  for line, text in _strings(path) if pattern.search(text)]
        found += [f"{path.name}: {m.group(0)}"
                  for m in gate.finditer(path.read_text(encoding="utf-8"))]
    assert not found, "\n".join(found)
    assert not set(_MOVED_VERBS) & set(_MEMORY_ACTION_HELP)


def test_hints_and_help_show_folded_settings_in_the_options_form() -> None:
    flat = re.compile(r"(?<![\w.'{])(%s)\s*=" % "|".join(sorted(FOLDED)))
    other_tool = re.compile(r"\b(?!memory_)\w+_manage\([^)]*\)")
    found = []
    for path in sorted(_MEM.glob("*.py")):
        if path.name in _MOVED_HANDLERS or path.name == "_args.py":
            continue
        for line, text in _strings(path):
            m = flat.search(other_tool.sub("", text))
            if m:
                found.append(f"{path.name}:{line}: {m.group(1)}= in "
                             f"{text[:90]!r}")
    assert not found, "\n".join(found)


@pytest.mark.parametrize("wrong,right", [
    ("name_regex", "filter"), ("name_glob", "filter"),
    ("alow_fault", "options.allow_fault")])
async def test_an_unknown_param_points_at_where_the_setting_lives(
        server, wrong, right) -> None:
    body = await _call(server, {"action": "read", "address": 4096,
                                wrong: "x"})
    assert body["error"]["did_you_mean"][wrong][0] == right, body
