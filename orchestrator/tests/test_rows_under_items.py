"""Every list answers its rows under ``data.items`` on the wire, and says
when those rows are text lines rather than objects."""

from __future__ import annotations

import json

import pytest
from _catalog import CATALOG_PATH

from pry.mcp._envelope.build import envelope_ok, finalize
from pry.mcp._envelope.opts import EnvelopeOpts
from pry.mcp._envelope.render import ROWS_KEY, rows_under_items
from pry.mcp.tools._runtime.envelope import _emit


def _env(tool: str, action: str, data: dict) -> dict:
    return envelope_ok(data, kind="x", tool=tool, action=action)


def _wire(env: dict) -> dict:
    out = _emit(env, opts=EnvelopeOpts(verbosity="full"))
    body = getattr(out, "structured_content", None)
    return body if isinstance(body, dict) else json.loads(out)


@pytest.mark.parametrize(("tool", "action"), sorted(ROWS_KEY))
def test_rows_move_and_the_rest_stays(tool, action):
    key = ROWS_KEY[(tool, action)]
    data = _wire(_env(tool, action, {"count": 2, key: [{"a": 1}, {"a": 2}],
                                     "note": "n"}))["data"]
    assert data == {"count": 2, "items": [{"a": 1}, {"a": 2}], "note": "n"}


def test_a_single_object_becomes_one_row():
    data = _wire(_env("svc_manage", "get", {"item": {"name": "Spooler"}}))["data"]
    assert data == {"items": [{"name": "Spooler"}]}


def test_empty_list_is_still_a_list():
    data = _wire(_env("exec_manage", "shells", {"session_ids": []}))["data"]
    assert data == {"items": []}


def test_other_verbs_and_spilled_payloads_are_untouched():
    env = _env("exec_manage", "run_cmd", {"session_ids": [1]})
    rows_under_items(env)
    assert env["data"] == {"session_ids": [1]}
    env = _env("file_manage", "list_dir", {"preview": ["a"], "preview_rows": 1})
    rows_under_items(env)
    assert env["data"] == {"preview": ["a"], "preview_rows": 1}


def test_every_entry_names_a_real_verb():
    tools = json.loads(CATALOG_PATH.read_text(encoding="utf-8"))["tools"]
    known = {(t["tool"], a) for t in tools for a in t["actions"] or ()}
    assert [k for k in ROWS_KEY if k not in known] == []


@pytest.mark.parametrize(("verbosity", "text"),
                         [("normal", True), ("compact", True), ("full", False)])
def test_text_rows_are_announced(verbosity, text):
    env = _env("memory_manage", "process_list",
               {"items": [{"pid": 4, "image_name": "System"}]})
    finalize(env, opts=EnvelopeOpts(verbosity=verbosity))
    assert isinstance(env["data"]["items"][0], str) is text
    assert (env["summary"].get("row_format") == "text") is text


def test_no_announcement_without_rows():
    env = _env("memory_manage", "process_list", {"items": []})
    finalize(env, opts=EnvelopeOpts())
    assert "row_format" not in env.get("summary", {})
