"""The verbs about objects with a helper that says what a test wants: when an answer
is asked for again, when it is told as a value, and when it is not."""
from __future__ import annotations

import inspect
import json
import re
import struct
import sys

import pytest

from pry.clr import ClrSession
from pry.mcp.error_maps import is_known_kind
from pry.mcp.tools.clr import _objects
from pry.mcp.tools.clr._help import CLR_ACTION_HELP
from pry.mcp.tools.mem.heap_open import Refused

from clr import _fake_host
from clr.test_clr_tool import AgentClient
from .test_objects_rig import Rig

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="Windows only")

NAME = {"path": "App.Main._name", "type": "System.String", "kind": "string", "value": "anna",
        "address": "0x20000001000", "length": 4}
VALUE = {"rows": [NAME], "total": None, "refusal": None, "notes": [], "way": [], "calm": True,
         "token": "t1"}
NOT_THERE = {"kind": "member_not_found", "error": "the step ._x fails: App.Main has no field _x",
             "hint": "", "there": {"step": "._x", "reached": "App.Main", "fields": ["_name: System.String"]}}
STILL = {"known": True, "calm": True, "moved": False, "changed": []}
MOVED = {**STILL, "moved": True, "changed": [0]}
BUSY = {"known": True, "calm": False, "moved": True, "changed": [-1]}
READ = {"value": "App.Main._name"}


class Scripted(Rig):
    """``script`` says what the helper answers to each call, one after the other; the
    last answer to an op stays."""

    def __init__(self, folder, tmp_path, monkeypatch) -> None:
        super().__init__(tmp_path / "artifacts", None)
        (tmp_path / "artifacts").mkdir()
        self.ctx.cfg.clr.helper_dir = str(folder)
        client = AgentClient({7: 70})
        for view in ("lab.kernel", "lab.user"):
            self.ctx.session.clients[view] = client
        self.artifacts, self.asked = tmp_path / "artifacts", []
        self.script: dict[str, list] = {}
        original = ClrSession.call

        async def call(session, op, args, **kw):
            if op not in self.script:
                return await original(session, op, args, **kw)
            self.asked.append((op, args))
            answers = self.script[op]
            answer = answers.pop(0) if len(answers) > 1 else answers[0]
            data, extra = answer if isinstance(answer, tuple) else (answer, {})
            return {"data": json.loads(json.dumps(data)), "stop": "", "holes": 0, **extra}

        monkeypatch.setattr(ClrSession, "call", call)

    def says(self, op: str, *answers, still=(STILL,)) -> None:
        self.script = {op: list(answers), "objects_still": list(still)}
        self.asked.clear()

    def count(self, op: str) -> int:
        return sum(asked == op for asked, _ in self.asked)

    async def ok(self, action: str, **args) -> dict:
        body = await self.call(action, **{"pid": 7, **args} if "path" not in args else args)
        assert body["ok"], body
        return body

    async def refused(self, kind: str, action: str, **args) -> dict:
        body = await self.call(action, **{"pid": 7, **args})
        assert not body["ok"], body
        assert body["error"]["kind"] == kind and is_known_kind(kind), body
        return body


@pytest.fixture
async def rig(monkeypatch, tmp_path):
    folder = _fake_host.install(monkeypatch, tmp_path, results={})
    async with Scripted(folder, tmp_path, monkeypatch) as made:
        yield made


# ------------------------------------------------- an answer that holds ----

async def test_an_answer_that_still_holds_is_told(rig):
    rig.says("read_path", VALUE)
    body = await rig.ok("read_path", **READ)
    assert body["data"]["items"] == [NAME] and body["data"]["stable"] is True
    assert body["coverage"] == {"scope": "enumeration", "status": "complete", "limits": []}
    assert body["data"]["consistency"] == "live"
    assert [op for op, _ in rig.asked] == ["read_path", "objects_still"]
    assert rig.asked[1][1]["token"] == "t1"
    assert "token" not in json.dumps(body)


async def test_what_moved_is_read_anew(rig):
    wrong = {**VALUE, "rows": [{**NAME, "value": "somebody else"}]}
    rig.says("read_path", (wrong, {"holes": 3}), VALUE, still=[MOVED, STILL])
    body = await rig.ok("read_path", **READ)
    assert body["data"]["items"] == [NAME]
    assert body["coverage"]["status"] == "complete", "the holes of a try that does not count"
    assert rig.count("read_path") == 2


@pytest.mark.parametrize("still", [MOVED, {**STILL, "changed": [-1]}, BUSY, {**STILL, "known": False}])
async def test_what_never_stands_still_is_no_value(rig, still):
    rig.says("read_path", VALUE, still=[still])
    body = await rig.ok("read_path", **READ)
    assert "anna" not in json.dumps(body)
    assert body["coverage"]["status"] == ("partial" if still is MOVED else "unknown")
    assert body["coverage"]["limits"] == ["moving_objects"] and body["data"]["stable"] is False
    assert "suspend" in str(body["warnings"]) and "dump" in str(body["warnings"])
    for row in body["data"]["items"]:
        assert row == {"path": NAME["path"], "type": "System.String", "kind": "unstable", "value": None}
    assert 1 < rig.count("read_path") <= _objects._TRIES
    assert body["next"]["read_path"]["args"]["value"] == READ["value"]


async def test_only_the_rows_that_changed_are_withheld(rig):
    rows = [{"name": n, "type": "System.Int32", "kind": "number", "value": i} for i, n in enumerate("abc")]
    rig.says("statics", {"rows": rows, "refusal": None, "calm": True, "token": "t"},
             still=[{**MOVED, "changed": [0, 2]}, {**MOVED, "changed": [1]}])
    items = (await rig.ok("statics", type="App.Main"))["data"]["items"]
    assert [(r["name"], r["kind"], r["value"]) for r in items] == [
        ("a", "number", 0), ("b", "unstable", None), ("c", "number", 2)], "the best of all tries"


async def test_a_garbage_collection_is_waited_for(rig):
    rig.says("read_path", VALUE, still=[BUSY, BUSY, STILL])
    assert (await rig.ok("read_path", **READ))["data"]["items"] == [NAME]
    assert (rig.count("read_path"), rig.count("objects_still")) == (1, 3)


async def test_a_hole_while_objects_move_is_tried_again(rig):
    missing = {**VALUE, "rows": [{"path": NAME["path"], "type": None, "kind": "unreadable", "value": None, "note": "x"}]}
    rig.says("read_path", (missing, {"holes": 1}), VALUE, still=[{**STILL, "moved": True}, STILL])
    assert (await rig.ok("read_path", **READ))["data"]["items"] == [NAME]
    # when nothing moves it is a hole of the process, and another try would find the same
    rig.says("read_path", (missing, {"holes": 1}))
    body = await rig.ok("read_path", **READ)
    assert rig.count("read_path") == 1 and body["coverage"]["limits"] == ["unreadable_memory"]
    # and when it always moves, the advice for that is given
    rig.says("read_path", (missing, {"holes": 1}), still=[{**STILL, "moved": True}])
    body = await rig.ok("read_path", **READ)
    assert set(body["coverage"]["limits"]) == {"unreadable_memory", "moving_objects"}


async def test_a_check_that_is_cut_off_proves_nothing(rig):
    rig.says("read_path", VALUE, still=[(STILL, {"stop": "timeout"})])
    body = await rig.ok("read_path", **READ)
    assert "anna" not in json.dumps(body) and body["coverage"]["status"] == "unknown"


async def test_the_process_ends_before_the_check(rig, monkeypatch):
    rig.says("read_path", (VALUE, {"holes": 1}))
    client = rig.ctx.session.clients["lab.user"]

    async def nobody(**_kw):
        return []

    monkeypatch.setattr(client, "mem_processes", nobody)
    body = await rig.call("read_path", pid=7, **READ)
    assert not body["ok"] and body["error"]["kind"] == "process_gone", body


async def test_a_dump_needs_no_check(rig):
    head = struct.pack("<4sIII", b"MDMP", 0xA793, 1, 32).ljust(32, b"\0")
    (rig.artifacts / "app.dmp").write_bytes((head + struct.pack("<III", 7, 56, 0x100)).ljust(0x100, b"\0")
                                            + struct.pack("<H", 9).ljust(56, b"\0"))
    rig.says("read_path", {**VALUE, "token": None})
    body = await rig.ok("read_path", path="app.dmp", **READ)
    assert rig.count("objects_still") == 0
    assert body["data"]["consistency"] == "dump" and "stable" not in body["data"]
    assert body["coverage"]["status"] == "complete"
    # one that was taken in the middle of a garbage collection
    rig.says("read_path", {**VALUE, "token": None, "calm": False})
    body = await rig.ok("read_path", path="app.dmp", **READ)
    assert body["coverage"] == {"scope": "enumeration", "status": "partial", "limits": ["moving_objects"]}
    assert "another dump" in str(body["warnings"])


# -------------------------------------------------------------- refusals ----

async def test_a_refusal_is_an_error_only_when_it_is_certain(rig):
    refusal = {**VALUE, "rows": [], "refusal": NOT_THERE}
    rig.says("read_path", refusal)
    body = await rig.refused("member_not_found", "read_path", **READ)
    assert body["data"]["fields"] == ["_name: System.String"] and body["data"]["step"] == "._x"
    assert body["data"]["consistency"] == "live"

    for answer, still in (((refusal, {"holes": 1}), STILL), ((refusal, {"stop": "read_budget"}), STILL),
                          (refusal, {**STILL, "changed": [-1]}), (refusal, BUSY)):
        rig.says("read_path", answer, still=[still])
        body = await rig.ok("read_path", **READ)
        assert body["coverage"]["status"] == "unknown" and body["data"]["items"] == []
        assert "has no field _x" in str(body["warnings"])


async def test_every_kind_of_refusal_is_known():
    source = "".join((inspect.getsourcefile(_objects) and p.read_text("utf-8")) or "" for p in
                     (_objects_folder() / "clrhost" / "src" / "Ops").glob("*.cs")
                     if p.name.startswith("Objects") or p.stem in ("FindObjects", "ObjectInfo", "Statics", "ReadPath"))
    kinds = set(re.findall(r'(?:Refuse|new ObjectsRefusal|new OpException|new)\("([a-z_]+)"', source))
    assert {"type_not_found", "member_not_found", "invalid_address", "offset_out_of_range"} <= kinds
    assert not [k for k in kinds if not is_known_kind(k)]


def _objects_folder():
    from .test_objects_programs import ROOT
    return ROOT


# --------------------------------------------------------- what is asked ----

async def test_a_page_is_what_the_helper_is_asked_for(rig):
    rows = [{"index": i, "type": "System.Int32", "kind": "number", "value": i} for i in range(20, 25)]
    rig.says("read_path", {**VALUE, "rows": rows, "total": 1000})
    body = await rig.ok("read_path", value="App.Main._all[*]", limit=5, offset=20)
    asked = rig.asked[0][1]
    assert (asked["first"], asked["count"]) == (20, 5)
    assert body["summary"]["item_total"] == 1000 and body["summary"]["truncated"] is True
    assert body["summary"]["next_cursor"] == "offset:25"
    assert [r["index"] for r in body["data"]["items"]] == [20, 21, 22, 23, 24]
    body = await rig.ok("read_path", value="App.Main._all[*]", limit=5, offset=20, filter="22")
    assert any("not to all 1000" in w for w in body["warnings"])
    rig.says("read_path", {**VALUE, "rows": rows, "total": 25})
    body = await rig.ok("read_path", value="App.Main._all[*]", limit=5, offset=20)
    assert body["summary"]["truncated"] is False and "next_cursor" not in body["summary"]


FOUND = {"rows": [{"address": "0x20000001000", "type": "App.Order", "size": 40, "generation": "2",
                   "preview": "Id=1"}],
         "objects": 5000, "of_type": 3, "matches": 1, "undecided": 0, "whole": True, "in_windows": 0,
         "similar": [], "refusal": None, "calm": True, "token": "t"}


async def test_find_objects(rig):
    rig.says("find_objects", FOUND)
    body = await rig.ok("find_objects", type="App.Order", where='{"Id": 1, "Next": null}', derived=True)
    assert rig.asked[0][1]["where"] == {"Id": 1, "Next": None} and rig.asked[0][1]["derived"] is True
    assert (body["summary"]["matches"], body["summary"]["of_type"], body["summary"]["searched"]) == (1, 3, 5000)
    assert body["coverage"]["status"] == "complete"

    # a collection during the search can hide objects, even if none of those in the answer has moved
    rig.says("find_objects", FOUND, still=[{**STILL, "moved": True}])
    body = await rig.ok("find_objects", type="App.Order")
    assert body["coverage"] == {"scope": "enumeration", "status": "partial", "limits": ["moving_objects"]}
    assert len(body["data"]["items"]) == 1 and "counted twice" in str(body["warnings"])

    # an object that is not the same any more is left out and counted
    rig.says("find_objects", FOUND, still=[{**STILL, "changed": [0]}])
    body = await rig.ok("find_objects", type="App.Order")
    assert body["data"]["items"] == [] and "1 object(s) changed" in str(body["warnings"])
    assert body["coverage"]["status"] == "partial"


async def test_find_nothing(rig):
    nothing = {**FOUND, "rows": [], "of_type": 0, "matches": 0, "similar": ["App.OrderLine"]}
    rig.says("find_objects", nothing)
    body = await rig.ok("find_objects", type="App.Ordr")
    assert body["coverage"]["status"] == "complete" and "App.OrderLine" in str(body["warnings"])
    rig.says("find_objects", (nothing, {"holes": 2}))
    body = await rig.ok("find_objects", type="App.Ordr")
    assert body["coverage"]["status"] == "partial" and "App.OrderLine" not in str(body["warnings"])
    rig.says("find_objects", ({**nothing, "objects": 0}, {"stop": "read_budget"}))
    body = await rig.ok("find_objects", type="App.Ordr")
    assert body["coverage"]["status"] == "unknown" and body["summary"]["matches"] is None


async def test_a_control_whose_text_windows_has(rig):
    control = {"hwnd": "0x1234", "type": "System.String", "kind": "in_window", "value": None, "note": "n"}
    row = {**FOUND["rows"][0], "control": control}
    rig.says("find_objects", {**FOUND, "rows": [row]})
    body = await rig.ok("find_objects", type="App.Order", name="lab.kernel")
    [item] = body["data"]["items"]
    assert item["control"]["kind"] == "in_window" and item["control"]["value"] is None
    assert any("NOT known here, and null does not say that it is empty" in w for w in body["warnings"])
    assert body["next"]["window_props"]["args"] == {"action": "window_props", "hwnd": "0x1234", "name": "lab.user"}
    # null and 'complete' together would look like an empty text
    rig.says("read_path", {**VALUE, "rows": [{"path": "App.Main._box.Text", **control}]})
    body = await rig.ok("read_path", value="App.Main._box.Text")
    assert body["coverage"] == {"scope": "enumeration", "status": "partial", "limits": ["text_in_windows"]}
    assert "dump" not in body["next"] and "capture" in body["next"]
    rig.says("find_objects", {**FOUND, "rows": [], "matches": 0, "in_windows": 2, "undecided": 2})
    body = await rig.ok("find_objects", type="App.Order", where={"Text": "x"})
    assert body["coverage"] == {"scope": "enumeration", "status": "partial", "limits": ["text_in_windows"]}


async def test_an_object_keeps_its_shape(rig):
    """The envelope folds some small objects into a value, which must not happen here."""
    rows = [{"name": "value", "type": "System.Int32", "kind": "number", "value": 5},
            {"name": "note", "type": "System.Int64", "kind": "number", "value": 1 << 60},
            {"name": "raw", "type": "App.Pair", "kind": "struct",
             "fields": [{"name": "value", "type": "System.String", "kind": "null", "value": None}]}]
    about = {"type": "App.Order", "kind": "object", "address": "0x20000001000", "size": 40}
    rig.says("object", {"object": about, "rows": rows, "total": 0, "refusal": None, "calm": True, "token": "t"})
    body = await rig.ok("object", address="@0x20000001000", type="App.Order")
    assert rig.asked[0][1]["address"] == "0x20000001000"
    assert body["data"]["object"] == about
    assert body["data"]["items"] == [rows[0], {**rows[1], "value": hex(1 << 60)}, rows[2]]
    assert "good only for now" in str(body["warnings"])
    # a later dump has the object somewhere else, so no such step is offered
    rig.says("object", ({"object": about, "rows": rows, "total": 0, "refusal": None, "calm": True, "token": "t"},
                        {"holes": 1}))
    body = await rig.ok("object", address="0x20000001000")
    assert body["coverage"]["status"] == "partial" and "next" not in body


@pytest.mark.parametrize("action, args", [
    ("find_objects", {"type": ""}), ("find_objects", {"type": 5}), ("find_objects", {"type": "x" * 5000}),
    ("find_objects", {"type": "A", "where": "Id = 1"}), ("find_objects", {"type": "A", "where": {"Id": [1]}}),
    ("find_objects", {"type": "A", "where": {"": 1}}), ("find_objects", {"type": "A", "where": [1]}),
    ("object", {"address": 0}), ("object", {"address": "here"}), ("object", {"address": 1 << 64}),
    ("object", {"address": "0x1000", "max_chars": 1 << 20}), ("object", {"address": "0x1000", "max_chars": -1}),
    ("statics", {"type": " "}), ("read_path", {"value": ""}), ("read_path", {"value": "a" * 5000}),
    ("read_path", {"value": "A.b", "from_char": -1}), ("read_path", {"value": "A.b", "options": {"depth": 3}}),
])
async def test_senseless_arguments(rig, action, args):
    rig.says(action, VALUE)
    await rig.refused("bad_arg", action, **args)
    assert rig.asked == []


# ------------------------------------------------------ for the registry ----

def test_the_registry_entries_fit_the_functions():
    shape = list(inspect.signature(_objects.read_path).parameters)[:3]
    own = set()
    assert set(_objects.HELP) == set(_objects.VERBS) == {"find_objects", "object", "statics", "read_path"}
    form = set(CLR_ACTION_HELP["heap_stat"])
    for verb, function in _objects.VERBS.items():
        assert inspect.iscoroutinefunction(function)
        arguments = inspect.signature(function).parameters
        assert list(arguments)[:3] == shape == ["look", "page", "runtime"]
        assert arguments["runtime"].kind is inspect.Parameter.KEYWORD_ONLY
        mine = set(list(arguments)[3:])
        own |= mine
        entry = _objects.HELP[verb]
        assert set(entry) <= form, form
        listed = {a.strip() for a in entry["key_args"].replace("|", ",").split(",")}
        assert mine <= listed, verb
        assert f"action='{verb}'" in entry["example"]
    assert own - {"address"} == set(_objects.PARAMS)
    assert all("\n" not in text and len(text) < 200 for text in _objects.PARAMS.values())
    assert issubclass(Refused, Exception)
