"""Shared response/dispatch layer: ignored params, unknown dict-filter keys,
``fields=`` on compact lists, the audit outcome, coverage attach and
``value_manage(action='hash')``."""
from __future__ import annotations

import hashlib
import json
from types import SimpleNamespace

import _callsites
import _catalog
import pytest
from test_debug_state_loop import _connect, _FakeAgentClient, _server

from pry.mcp import _coverage, value_ops
from pry.mcp._envelope import EnvelopeOpts, finalize, list_envelope
from pry.mcp.tools import build_server
from pry.mcp.tools._runtime import surface, verb_params
from pry.mcp.tools._runtime.guard import _guard, _guard_pure


async def _call(server, tool: str, args: dict) -> dict:
    res = await server.call_tool(tool, args)
    body = getattr(res, "structured_content", None)
    return body if isinstance(body, dict) else json.loads(res.content[0].text)


@pytest.fixture(scope="module")
def server():
    return build_server(_catalog._minimal_context())


@pytest.fixture(scope="module")
def specs(server):
    return surface.finalize_surface(server)


def _ignored_warnings(body: dict) -> list[str]:
    return [w for w in body.get("warnings") or [] if " ignored " in w]


# ---------------------------------------------------------------------------
# 1. params the called verb does not read
# ---------------------------------------------------------------------------

_DEMO_VERBS = ("list", "read", "peek", "emit", "run")


def _guard_stub(*_a):
    return None


def _make_demo():
    """The dispatch patterns the real tools use, in one function."""
    ctx = None
    _guard = _guard_stub     # the analyser knows the funnel by this name

    async def demo(action: str, path: str = "", remote_path: str = "",
                   base: str = "", limit: int = 0, kernel: bool = False,
                   pid: int = 0, embed: bool = False, shell: str = "",
                   script: str = "", verbosity: str = "normal",
                   space: str = "user", name: str = ""):
        args = {"action": action, "path": path or remote_path,
                "verbosity": verbosity}

        async def run():
            nonlocal action
            if action not in _DEMO_VERBS:
                return None
            if kernel and space == "user":
                space_eff = "kernel"
            else:
                space_eff = space
            base_i = int(base or 0)

            def _pick():
                return path or remote_path

            if script and action in ("run",):
                action = "run_script"
            if action == "list":
                return _pick(), limit
            elif action in ("read", "peek"):
                return base_i
            out = {}
            if embed:
                out["image"] = True
            if action == "emit":
                return out, space_eff
            if action == "run_script":
                return shell
            return pid

        return await _guard(ctx, "demo", action, args, run)

    return demo


def test_analyser_follows_dispatch_patterns():
    usage = verb_params.build("demo_manage", _make_demo())

    listing = usage.used("list")
    assert {"path", "remote_path", "limit", "verbosity"} <= listing
    assert not {"base", "pid", "embed", "shell"} & listing

    read = usage.used("read")
    assert "base" in read
    # path only reaches the logging dict on this verb
    assert not {"path", "remote_path", "limit", "pid"} & read

    emit = usage.used("emit")
    assert {"embed", "kernel", "space"} <= emit
    assert not {"base", "limit", "pid", "shell"} & emit

    # `run` may rebind action to run_script: both endings stay live.
    assert {"script", "shell", "pid"} <= usage.used("run")


def test_ignored_reports_only_sent_non_default_params():
    usage = verb_params.build("demo_manage", _make_demo())
    found = usage.ignored("read", {
        "action": "read", "base": "0x10", "path": "C:\\x", "limit": 0,
        "pid": "0", "shell": "", "name": "lab.user", "embed": False,
        "nonsense": 1})
    assert found.params == ("path",)
    assert "base" in found.uses
    text = verb_params.warning_text(found)
    assert text.startswith("read ignored path=: this verb does not use it")
    assert "base" in text
    # another warning already explains that param
    assert verb_params.warning_text(found, ["path= is not a selector"]) == ""


def test_ignored_uses_the_callers_alias_name():
    usage = verb_params.build("demo_manage", _make_demo())
    aliases = {"next_offset": surface.ParamAlias(
        "next_offset", "base", "", frozenset({"read"}))}
    assert usage.ignored("read", {"next_offset": 8}, aliases) is None
    aliases = {"dir": surface.ParamAlias("dir", "path", "")}
    assert usage.ignored("read", {"dir": "x"}, aliases).params == ("dir",)


def test_every_tool_and_verb_is_analysable(specs):
    exempt = {n for n, s in specs.items() if s.usage is None}
    assert exempt == {"ida_manage", "ghidra_manage"}
    unknown = [f"{name}.{verb}" for name, spec in specs.items()
               if spec.usage is not None
               for verb in spec.actions or ()
               if spec.usage.used(verb) is None]
    assert unknown == []


async def test_help_key_args_and_examples_are_never_reported(specs):
    helps = (await _callsites.load_surface()).help
    flagged = set()
    for tool, spec in specs.items():
        if spec.usage is None:
            continue
        for verb in spec.actions or ():
            row = helps.get(tool, {}).get(verb)
            if verb == "actions" or not row:
                continue
            sent = {k: "1" for k in
                    _callsites.key_arg_tokens(row.get("key_args", ""))}
            calls, _ = _callsites.extract_calls(row.get("example", ""), tool)
            for call in calls:
                if call.tool == tool and call.action == verb:
                    sent.update(dict.fromkeys(call.kwargs, "1"))
            # "1" differs from every default, so each is a candidate.
            found = spec.usage.ignored(verb, sent, spec.aliases)
            if found:
                flagged.update((tool, verb, p) for p in found.params)
    assert flagged == set()


async def test_call_warns_about_an_unused_param(server):
    body = await _call(server, "value_manage",
                       {"action": "constants", "width": 8})
    assert body["ok"] is True, body
    (warning,) = _ignored_warnings(body)
    assert warning.startswith("constants ignored width=:")
    assert "category" in warning


async def test_call_is_quiet_for_defaults_and_used_params(server):
    for args in ({"action": "constants", "width": 0, "expr": ""},
                 {"action": "constants", "category": "win32"},
                 {"action": "swap", "value": "0x11223344", "width": 4},
                 {"action": "actions", "width": 8}):
        body = await _call(server, "value_manage", args)
        assert _ignored_warnings(body) == [], (args, body)


async def test_verbs_own_selector_warning_is_not_repeated(server):
    body = await _call(server, "knowledge_manage",
                       {"action": "sessions", "module": "x.sys"})
    named = [w for w in body["warnings"] if "module=" in w]
    assert len(named) == 1, body["warnings"]


# ---------------------------------------------------------------------------
# 2. dict filter= on a column no row has
# ---------------------------------------------------------------------------

_PROCS = [{"pid": 4, "image_name": "System"},
          {"pid": 900, "image_name": "explorer.exe", "session": 1}]


def _listed(filter, rows=_PROCS, cov=("enumeration", "complete")):
    env = list_envelope(rows, tool="process_manage", action="list",
                        filter=filter)
    env["coverage"] = _coverage.coverage(*cov)
    finalize(env, opts=EnvelopeOpts())
    return env


def test_unknown_filter_key_warns_and_coverage_is_not_complete():
    env = _listed({"name": "explorer"})
    assert env["ok"] is True
    assert env["data"]["items"] == []
    (warning,) = env["warnings"]
    assert "'name'" in warning and "image_name" in warning
    assert "pid" in warning and "session" in warning
    assert env["coverage"] == {"scope": "enumeration", "status": "unknown",
                               "limits": ["unknown_filter_key"]}
    assert not [k for k in env if k.startswith("_")]


def test_filter_on_a_column_only_some_rows_have_is_fine():
    env = _listed({"session": 1})
    assert len(env["data"]["items"]) == 1
    assert "warnings" not in env
    assert env["coverage"]["status"] == "complete"


def test_unknown_filter_key_without_rows_is_quiet():
    env = _listed({"name": "x"}, rows=[])
    assert "warnings" not in env
    assert env["coverage"]["status"] == "complete"


class _ProcClient(_FakeAgentClient):
    async def mem_processes(self, with_cmdline: bool = False,
                            full: bool = False) -> dict:
        return {"ok": True, "source": "agent", "processes": [dict(r)
                                                             for r in _PROCS]}


async def test_process_list_call_names_the_unknown_column(tmp_path,
                                                          monkeypatch):
    _ctx, live = await _server(tmp_path, monkeypatch, client_cls=_ProcClient)
    await _connect(live)
    body = await _call(live, "process_manage",
                       {"action": "list", "filter": {"name": "explorer"}})
    assert body["data"]["items"] == []
    assert any("image_name" in w for w in body["warnings"]), body
    assert body["coverage"]["status"] == "unknown"
    assert "_shaping" not in body

    body = await _call(live, "process_manage",
                       {"action": "list", "fields": ["image_name"]})
    assert body["data"]["items"] == [{"image_name": "System"},
                                     {"image_name": "explorer.exe"}]
    assert "_shaping" not in body


# ---------------------------------------------------------------------------
# 3. fields= on compact-rendered lists
# ---------------------------------------------------------------------------

_ROWS = {
    "regions": ({"base": "0x1000", "end": "0x2000", "protect": 4}, "protect"),
    "vad": ({"start": "0x1000", "end": "0x2000", "alloc_protect": 4,
             "commit_charge": 1}, "alloc_protect"),
    "handles": ({"handle": 8, "object": "0xffff", "type_name": "File"},
                "type_name"),
    "imports": ({"dll": "a.dll", "name": "f", "iat_slot": "0x10",
                 "resolved": "0x20"}, "name"),
    "exports": ({"name": "f", "ordinal": 1, "address": "0x10"}, "name"),
    "disasm": ({"address": "0x10", "mnemonic": "nop", "op_str": ""},
               "mnemonic"),
    "process_list": ({"pid": 4, "wow64": False}, "wow64"),
    "threads": ({"tid": 4, "wait_reason": 6, "wait_reason_name": "UserRequest"},
                "wait_reason_name"),
}


@pytest.mark.parametrize("action", sorted(_ROWS))
def test_fields_returns_only_requested_present_values(action):
    row, field = _ROWS[action]
    env = list_envelope([row], tool="memory_manage", action=action,
                        fields=[field, "nope"])
    finalize(env, opts=EnvelopeOpts())
    assert env["data"]["items"] == [{field: row[field]}]


def test_compact_rows_stay_collapsed_without_fields():
    row, _ = _ROWS["regions"]
    env = list_envelope([row], tool="memory_manage", action="regions")
    finalize(env, opts=EnvelopeOpts())
    assert isinstance(env["data"]["items"][0], str)


# ---------------------------------------------------------------------------
# 4. the audit row records what the caller was told
# ---------------------------------------------------------------------------

class _AuditSession:
    def __init__(self):
        self.rows: list[dict] = []

    def assert_allowed(self, tool, action, args=None):
        return None

    def record_tool_call(self, tool, action, args=None, ok=True, error="",
                         extra=None):
        self.rows.append({"ok": ok, "error": error,
                          "status": (extra or {}).get("status")})


def _audit_ctx():
    cfg = SimpleNamespace(mcp_max_bytes=lambda: -1,
                          security=SimpleNamespace())
    return SimpleNamespace(session=_AuditSession(), cfg=cfg)


@pytest.mark.parametrize("guard", [_guard, _guard_pure])
@pytest.mark.parametrize("result", [
    {"ok": False, "kind": "not_found", "error": "no such thing"},
    json.dumps({"ok": False, "error": "no such thing"}),
])
async def test_failed_result_is_audited_as_an_error(guard, result):
    ctx = _audit_ctx()

    async def run():
        return result

    await guard(ctx, "value_manage", "cast", {"action": "cast"}, run)
    (row,) = ctx.session.rows
    assert row == {"ok": False, "error": "no such thing", "status": "error"}


@pytest.mark.parametrize("guard", [_guard, _guard_pure])
async def test_successful_result_is_audited_once_as_ok(guard):
    ctx = _audit_ctx()

    async def run():
        return {"ok": True, "n": 1}

    await guard(ctx, "value_manage", "cast", {"action": "cast"}, run)
    (row,) = ctx.session.rows
    assert row["ok"] is True and row["error"] == ""


# ---------------------------------------------------------------------------
# 5. coverage.attach
# ---------------------------------------------------------------------------

_COMPLETE = {"scope": "static-analysis", "status": "complete", "limits": []}


def test_attach_adds_coverage_to_a_json_string():
    out = _coverage.attach(json.dumps({"rows": []}), dict(_COMPLETE))
    assert json.loads(out) == {"rows": [], "coverage": _COMPLETE}


@pytest.mark.parametrize("payload", [
    {"ok": False, "error": "nope"},
    {"rows": [], "coverage": {"scope": "enumeration", "status": "unknown",
                              "limits": []}},
    [1, 2],
])
def test_attach_returns_the_original_string_when_nothing_to_add(payload):
    text = json.dumps(payload)
    assert _coverage.attach(text, dict(_COMPLETE)) is text


@pytest.mark.parametrize("payload", [
    {"nodes": [], "truncated": True},
    {"ok": True, "kind": "gadgets", "data": {"items": [], "truncated": True}},
])
def test_attach_never_calls_a_truncated_analysis_complete(payload):
    out = json.loads(_coverage.attach(json.dumps(payload), dict(_COMPLETE)))
    assert out["coverage"] == {"scope": "static-analysis",
                               "status": "partial", "limits": ["truncated"]}


def test_attach_ignores_the_paging_truncated_flag():
    payload = {"summary": {"truncated": True}, "data": {"items": []}}
    out = _coverage.attach(payload, dict(_COMPLETE))
    assert out["coverage"] == _COMPLETE


# ---------------------------------------------------------------------------
# 6. value_manage hash
# ---------------------------------------------------------------------------

async def _hash(server, **kwargs) -> dict:
    return await _call(server, "value_manage", {"action": "hash", **kwargs})


async def test_hash_preset_selects_the_algorithm(server):
    body = await _hash(server, data_hex="90", preset="md5")
    assert body["data"]["algorithm"] == "md5"
    assert body["data"]["hex"] == hashlib.md5(b"\x90").hexdigest()
    assert _ignored_warnings(body) == []
    both = await _hash(server, data_hex="90", preset="SHA1", to_type="sha1")
    assert both["data"]["hex"] == hashlib.sha1(b"\x90").hexdigest()


async def test_hash_text_value_as_utf8(server):
    body = await _hash(server, value="héllo")
    assert body["data"]["hex"] == hashlib.sha256("héllo".encode()).hexdigest()
    assert "UTF-8" in body["data"]["input"]


async def test_hash_explicit_empty_input(server):
    for kwargs in ({"data_hex": ""}, {"value": ""}):
        body = await _hash(server, **kwargs)
        assert body["data"]["hex"] == hashlib.sha256(b"").hexdigest(), kwargs


@pytest.mark.parametrize("kwargs, needle", [
    ({}, "no input"),
    ({"preset": "md5"}, "no input"),
    ({"data_hex": "90", "preset": "md5", "to_type": "sha1"}, "disagree"),
    ({"data_hex": "90", "preset": "sha999"}, "sha999"),
    ({"data_hex": "90", "preset": "sha999", "hmac_key_hex": "00"}, "sha999"),
    ({"value": 123}, "text"),
    ({"value": "a", "data_hex": "90"}, "not both"),
])
async def test_hash_bad_args(server, kwargs, needle):
    body = await _hash(server, **kwargs)
    assert body["ok"] is False, body
    assert body["error"]["kind"] == "bad_arg", body
    assert needle in body["error"]["error"]


def test_hash_dispatch_without_the_surface():
    out = value_ops.dispatch("hash", data_hex="90", preset="crc32")
    assert out["algorithm"] == "crc32"


def test_verbosity_is_never_reported():
    # Ignoring it changes how much is shown, not what is true.
    usage = verb_params.build("demo_manage", _make_demo())
    assert usage.ignored("read", {"verbosity": "compact"}) is None


# ---------------------------------------------------------------------------
# params some verbs used to drop
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("leases", [True, False])
async def test_attach_forwards_monitor(tmp_path, monkeypatch, leases):
    ctx, server = await _server(tmp_path, monkeypatch)
    await _connect(server)
    if not leases:
        ctx.leases = None
    fake = ctx.session.require_client()
    for pid, monitor in ((77, True), (78, False)):
        body = await _call(server, "debug_manage",
                           {"action": "attach", "pid": pid, "monitor": monitor})
        assert body["ok"] is True, json.dumps(body)
        assert fake._session["monitor"] is monitor


def test_auto_status_filters_by_id():
    from pry.mcp.tools.follow import _auto_kick_status
    row = {"deadline_ms": 1, "interval_ms": 1, "kicks": 0, "last_kick_ts": 0,
           "started_ts": 0}
    ctx = SimpleNamespace(_auto_kicks={f"a.kernel:{i}": {**row, "id": i}
                                       for i in (1, 2)})
    assert _auto_kick_status(ctx)["count"] == 2
    assert [r["id"] for r in _auto_kick_status(ctx, wid=2)["auto_kickers"]] \
        == [2]
