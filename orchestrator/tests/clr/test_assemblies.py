"""``dump_assembly`` and ``decompile`` as an agent sees them, with the made-up
helper of ``_fake_host.py``.

The verbs are not in the tool yet: ``call_verb`` does for them what the tool does
for the others."""
from __future__ import annotations

import asyncio
import hashlib
import json
import os
import re
from pathlib import Path

import pytest

from clr import _fake_host
from clr._fake_host import gone
from clr.test_clr_tool import Rig, items, rig  # noqa: F401 — pytest finds the fixture by name
from pry.mcp.error_maps import is_known_kind
from pry.mcp.tools.clr import _assemblies
from pry.mcp.tools.clr._common import TIMEOUT_S, Look, Page
from pry.mcp.tools.clr._help import CLR_ACTION_HELP
from pry.mcp.tools.common import _guard
from pry.mcp.tools.mem.heap_open import Refused

pytestmark = pytest.mark.skipif(os.name != "nt", reason="the helper runs on Windows only")

VERBS = {"dump_assembly": {"module": ""}, "decompile": {"module": "", "type": "", "token": 0}}


async def call_verb(ctx, action: str, *, pid: int = 0, path: str = "", sha256: str = "",
                    name: str = "", runtime: int = -1, timeout_s: float = TIMEOUT_S,
                    options=None, fields=None, limit: int = 0, offset: int = 0,
                    filter="", summary: bool = False, **own) -> dict:
    """What clr_manage does with a verb, for those that it does not have yet."""
    async def run():
        try:
            look = await Look.at(ctx, action, pid=pid, path=path, sha256=sha256, name=name,
                                 timeout_s=timeout_s, options=options)
            page = Page(limit=limit, offset=offset, fields=fields, filter=filter, summary=summary)
            return await getattr(_assemblies, action)(look, page, runtime=runtime,
                                                      **{**VERBS[action], **own})
        except Refused as refusal:
            return refusal.body

    args = {"action": action, "pid": pid, "path": path or sha256, "name": name,
            "fields": fields or [], "filter": filter}
    body = (await _guard(ctx, "clr_manage", action, args, run)).structured_content
    # that the pair is not classified yet is not what these tests are about
    warnings = [text for text in body.pop("warnings", ()) if not text.startswith("unclassified")]
    return {**body, **({"warnings": warnings} if warnings else {})}


FILE = b"MZ this is what the fake helper wrote"
SHA = hashlib.sha256(FILE).hexdigest()
SAVED = {"module": "Plugin.dll", "base": "0x20000000", "target_path": None, "assembly": "Plugin",
         "kind": "il", "machine": "x86", "layout": "flat", "size": len(FILE), "sha256": SHA,
         "file": f"{SHA}.dll", "is_new": True, "is_size_known": True, "unreadable": [],
         "unreadable_bytes": 0, "not_loaded": [], "not_loaded_bytes": 0, "signature": None,
         "metadata_is_whole": True}
MADE = {"row": {"module": "app.dll", "base": "0x7ff820000000", "token": "0x02000002",
                "kind": "type", "name": "App.Main", "image": "il",
                "references_used": ["mscorlib, 4.0.0.0"], "references_missing": [],
                "problems": [], "problem_count": 0},
        "text": "class Main\n{\n}\n", "first_line": 0, "lines": 3, "all_lines": 3,
        "all_chars": 15, "is_line_cut": False, "is_full": False, "out_of_time": False,
        "members": [{"token": "0x06000001", "kind": "method", "name": "Run", "il_size": 12},
                    {"token": "0x04000001", "kind": "field", "name": "count"}],
        "member_count": 2}


class Verbs:
    def __init__(self, rig: Rig) -> None:  # noqa: F811
        self.rig = rig
        self.folder = rig.artifacts / "clr" / "assemblies"
        self.folder.mkdir(parents=True)
        (self.folder / f"{SHA}.dll").write_bytes(FILE)
        self.configure()

    def configure(self, saved: dict | None = None, made: dict | None = None, **options) -> None:
        self.rig.configure(**{"results": {
            "dump_assembly": {"row": {**SAVED, **(saved or {})}},
            "decompile": {**MADE, **(made or {}),
                          "row": {**MADE["row"], **((made or {}).get("row") or {})}}}, **options})

    async def again(self, *args, **options) -> None:
        """The same for a helper that runs already: it is started anew."""
        await self.rig.ctx.close_clr()
        self.configure(*args, **options)

    async def ok(self, action: str, **args) -> dict:
        if not {"pid", "path", "sha256"} & set(args):
            args["pid"] = 7
        if "pid" in args:
            args.setdefault("module", "app.dll")
        if action == "decompile" and "token" not in args:
            args.setdefault("type", "App.Main")
        body = await call_verb(self.rig.ctx, action, **args)
        assert body["ok"], body
        return body

    async def refused(self, kind: str, action: str, **args) -> dict:
        body = await call_verb(self.rig.ctx, action, **args)
        assert not body["ok"], body
        assert body["error"]["kind"] == kind, body["error"]
        assert is_known_kind(kind)
        return body["error"]


@pytest.fixture
def verbs(rig):  # noqa: F811
    return Verbs(rig)


# ------------------------------------------------------------ what it says ----

async def test_a_saved_assembly(verbs):
    body = await verbs.ok("dump_assembly")
    row, = items(body)
    assert row == {"assembly": "Plugin", "module": "Plugin.dll", "base": "0x20000000",
                   "kind": "il", "machine": "x86", "layout": "flat", "size": len(FILE),
                   "sha256": SHA, "path": f"clr/assemblies/{SHA}.dll", "rebuilt": False,
                   "identical": True, "differs": [], "unreadable_bytes": 0}
    assert body["coverage"] == {"scope": "mem-read", "status": "complete", "limits": []}
    assert body["provenance"]["untrusted_content"] is True
    assert "warnings" not in body
    assert list(body["next"]) == ["types"], "it is the original already"
    assert Path(verbs.rig.asked("dump_assembly")["folder"]) == verbs.folder.absolute()


async def test_a_saved_assembly_is_in_the_store_at_once(verbs, monkeypatch):
    body = await verbs.ok("dump_assembly")
    monkeypatch.setattr(Path, "rglob", lambda *_: pytest.fail("it was searched for"))
    step = body["next"]["types"]
    res = await verbs.rig.server.call_tool(step["tool"], step["args"])
    assert res.structured_content["error"]["kind"] != "artifact_missing"      # but it is no PE


@pytest.mark.parametrize("saved, identical, words", [
    ({"layout": "mapped"}, None, ["relocated", "behind the last section"]),
    ({"layout": "mapped", "signature": {"offset": 512, "size": 9000}}, False,
     ["9000 bytes", "relocated"]),
    ({"layout": "mapped", "not_loaded": [{"offset": 1024, "size": 512}], "not_loaded_bytes": 512},
     False, ["512 at 0x400", "relocated"]),
    ({"is_size_known": False}, None, ["something follows"]),
    ({"unreadable": [{"offset": 4096, "size": 4096}], "unreadable_bytes": 4096}, False,
     ["4096 bytes could not be read"])])
async def test_what_is_not_as_in_the_file_is_said(verbs, saved, identical, words):
    verbs.configure(saved=saved)
    row, = items(await verbs.ok("dump_assembly"))
    assert row["identical"] is identical and row["rebuilt"] is (row["layout"] == "mapped")
    assert all(any(word in text for text in row["differs"]) for word in words), row
    assert row.get("unreadable", []) == saved.get("unreadable", [])


async def test_the_original_of_a_loaded_image(verbs):
    verbs.configure(saved={"layout": "mapped", "kind": "ngen", "target_path": "C:\\a\\Plugin.dll"})
    body = await verbs.ok("dump_assembly", name="user")
    args = body["next"]["original"]["args"]
    assert (args["remote_path"], args["name"]) == ("C:\\a\\Plugin.dll", "lab.kernel")
    assert "native image" in body["warnings"][0]
    verbs.rig.dump()
    assert "original" not in (await verbs.ok("dump_assembly", path="app.dmp", module="x"))["next"]


async def test_missing_metadata_is_never_complete(verbs):
    verbs.configure(saved={"metadata_is_whole": False})
    body = await verbs.ok("dump_assembly")
    assert body["coverage"]["status"] == "partial"
    assert body["coverage"]["limits"] == ["metadata_incomplete"]


async def test_decompiled_text(verbs):
    body = await verbs.ok("decompile")
    row, = items(body)
    assert row == {"kind": "type", "name": "App.Main", "token": "0x02000002", "module": "app.dll",
                   "base": "0x7ff820000000", "image": "il",
                   "references_used": ["mscorlib, 4.0.0.0"], "references_missing": []}
    assert body["data"]["text"] == MADE["text"] and body["data"]["language"] == "C#"
    assert (body["summary"]["lines"], body["summary"]["truncated"]) == (3, False)
    assert body["coverage"] == {"scope": "decompiler", "status": "complete", "limits": []}
    assert body["provenance"]["untrusted_content"] is True
    assert "next" not in body and "warnings" not in body
    asked = verbs.rig.asked("decompile")
    assert (asked["type"], asked["module"], asked["first_line"], asked["max_lines"]) == (
        "App.Main", "app.dll", 0, _assemblies.LINES)
    assert 0 < asked["max_ms"] < TIMEOUT_S * 1000 and "token" not in asked


@pytest.mark.parametrize("token", [0x06000001, "0x06000001", "100663297"])
async def test_a_token_in_any_form(verbs, token):
    await verbs.ok("decompile", token=token)
    asked = verbs.rig.asked("decompile")
    assert asked["token"] == 0x06000001 and "type" not in asked


async def test_a_cut_says_how_to_go_on(verbs):
    verbs.configure(made={"all_lines": 900})
    body = await verbs.ok("decompile", name="user")
    assert body["summary"]["truncated"] is True and body["summary"]["next_cursor"] == "offset:3"
    assert body["coverage"]["status"] == "complete", "a page is no gap"
    row, = items(body)
    assert row["members"] == ["0x06000001 method Run, 12 bytes of IL", "0x04000001 field count"]
    assert row["member_count"] == 2
    again = body["next"]["rest"]["args"]
    assert {k: again[k] for k in ("pid", "module", "token", "offset", "name")} == {
        "pid": 7, "module": "0x7ff820000000", "token": "0x02000002", "offset": 3,
        "name": "lab.user"}
    await verbs.again(made={"all_lines": 900, "first_line": 3})
    body = await verbs.ok(**again)
    assert "members" not in items(body)[0] and body["next"]["rest"]["args"]["offset"] == 6


async def test_a_large_limit_puts_the_text_into_an_artifact(verbs):
    text = "x = 1; // the same again\n" * 4000
    verbs.configure(made={"text": text, "lines": 4000, "all_lines": 4000, "all_chars": len(text)})
    body = await verbs.ok("decompile", limit=100000)
    asked = verbs.rig.asked("decompile")
    assert asked["max_lines"] == 100000 and "max_chars" not in asked
    assert body["artifact"]["sha256"] == hashlib.sha256(text.encode()).hexdigest()
    # by default there is only as much as fits
    await verbs.ok("decompile")
    assert verbs.rig.asked("decompile")["max_chars"] < verbs.rig.ctx.cfg.mcp_max_bytes()


async def test_a_line_that_is_too_long(verbs):
    verbs.configure(made={"is_line_cut": True, "lines": 1})
    assert "limit=1, offset=0" in (await verbs.ok("decompile"))["warnings"][0]


async def test_no_text_in_time(verbs):
    verbs.configure(made={"text": None, "first_line": None, "lines": None, "all_lines": None,
                          "all_chars": None, "is_line_cut": None, "out_of_time": True})
    body = await verbs.ok("decompile")
    assert body["data"]["text"] is None and items(body)[0]["members"]
    assert body["coverage"] == {"scope": "decompiler", "status": "partial", "limits": ["timeout"]}
    assert "one by one" in body["warnings"][0]


async def test_what_could_not_be_decompiled(verbs):
    problem = {"token": "0x06000009", "kind": "method", "name": "Bad", "problem": "damaged"}
    verbs.configure(made={"row": {"problems": [problem], "problem_count": 1,
                                  "references_missing": ["Other, 1.0.0.0"]}})
    body = await verbs.ok("decompile")
    assert items(body)[0]["problems"] == [problem]
    assert body["coverage"]["limits"] == ["damaged_code"]
    assert any("1 referenced" in text for text in body["warnings"])


@pytest.mark.parametrize("stop, holes", [("read_budget", 0), ("", 2), ("timeout", 1)])
@pytest.mark.parametrize("action", list(VERBS))
async def test_an_incomplete_look_is_never_complete(verbs, action, stop, holes):
    verbs.rig.spoil(stop=stop, holes=holes)
    body = await verbs.ok(action)
    assert body["coverage"]["status"] == "partial" and body["warnings"]


# ------------------------------------------------- files instead of programs ----

@pytest.mark.parametrize("by", ["path", "sha256"])
async def test_a_file_needs_no_process(verbs, by):
    verbs.rig.ctx.session.clients.clear()
    where = {"path": f"clr/assemblies/{SHA}.dll"} if by == "path" else {"sha256": SHA}
    verbs.configure(made={"all_lines": 9})
    body = await verbs.ok("decompile", **where)
    assert body["data"]["consistency"] == "file" and body["data"]["file"] == f"{SHA}.dll"
    assert "runtime" not in body["data"] and "dump" not in body["data"]
    asked = verbs.rig.asked("decompile")
    assert Path(asked["file"]) == (verbs.folder / f"{SHA}.dll").resolve()
    assert "module" not in asked and not _fake_host.calls(verbs.rig.folder, "open")
    again = body["next"]["rest"]["args"]
    assert again["path"] == f"clr/assemblies/{SHA}.dll" and "runtime" not in again
    await gone(*_fake_host.pids(verbs.rig.folder))          # its helper ends with the call


async def test_a_file_is_nothing_to_save(verbs):
    error = await verbs.refused("bad_arg", "dump_assembly", sha256=SHA, module="x")
    assert "file already" in error["error"]
    assert not _fake_host.pids(verbs.rig.folder)


async def test_a_dump_is_no_file(verbs):
    verbs.rig.dump()
    body = await verbs.ok("decompile", path="app.dmp", module="app.dll")
    assert (body["data"]["consistency"], body["data"]["dump"]) == ("dump", "app.dmp")
    assert "file" not in verbs.rig.asked("decompile")


async def test_files_share_a_few_helpers(verbs, monkeypatch):
    running, most = 0, 0
    start, close = _assemblies.ClrHost.start, _assemblies.ClrHost.close

    async def started(exe):
        nonlocal running, most
        running += 1
        most = max(most, running)
        return await start(exe)

    async def closed(host):
        nonlocal running
        await close(host)
        running -= 1

    monkeypatch.setattr(_assemblies.ClrHost, "start", started)
    monkeypatch.setattr(_assemblies.ClrHost, "close", closed)
    await asyncio.gather(*(verbs.ok("decompile", sha256=SHA) for _ in range(6)))
    assert (running, most) == (0, _assemblies._FILE_HELPERS)
    await gone(*_fake_host.pids(verbs.rig.folder))


# ---------------------------------------------------------------- refusals ----

@pytest.mark.parametrize("args", [{}, {"type": "A", "token": 1}, {"token": "0x"}, {"token": -1},
                                  {"token": True}, {"token": 1 << 32}, {"token": "main"}])
async def test_exactly_one_thing_to_decompile(verbs, args):
    await verbs.refused("bad_arg", "decompile", pid=7, module="app.dll", **args)
    await verbs.refused("bad_arg", "decompile", sha256=SHA, **args)
    assert not _fake_host.pids(verbs.rig.folder)


async def test_a_module_has_to_be_named(verbs):
    for action, args in (("dump_assembly", {}), ("decompile", {"type": "A"})):
        assert "modules" in (await verbs.refused("bad_arg", action, pid=7, **args))["hint"]
    assert not _fake_host.pids(verbs.rig.folder)


async def test_paths_outside_the_store(verbs):
    for path in ("C:\\Windows\\System32\\mscoree.dll", "../secret.dll"):
        error = await verbs.refused("bad_arg", "decompile", path=path, type="A")
        assert "outside the artifacts folder" in error["error"]
    await verbs.refused("artifact_missing", "decompile", sha256="ab" * 32, type="A")


@pytest.mark.parametrize("stop, kind", [
    ("read_budget", "bad_arg"), ("channel", "channel_unavailable"),
    ("timeout", "deadline_exceeded")])
@pytest.mark.parametrize("action", list(VERBS))
async def test_nothing_is_said_after_a_stop(verbs, action, stop, kind):
    verbs.configure(results={"dump_assembly": {}, "decompile": {}})
    verbs.rig.spoil(stop=stop)
    args = {"type": "A"} if action == "decompile" else {}
    error = await verbs.refused(kind, action, pid=7, module="app.dll", **args)
    assert "app.dll was not read to its end" in error["error"] and error["hint"]


async def test_the_process_ends_during_the_call(verbs):
    verbs.configure(results={"dump_assembly": {}})
    verbs.rig.spoil(lambda: verbs.rig.client.processes.pop(7, None), holes=5)
    await verbs.refused("process_gone", "dump_assembly", pid=7, module="app.dll")


async def test_a_file_that_is_not_what_the_helper_says(verbs):
    (verbs.folder / f"{SHA}.dll").write_bytes(b"MZ something else")
    await verbs.refused("write_failed", "dump_assembly", pid=7, module="app.dll")
    (verbs.folder / f"{SHA}.dll").unlink()
    await verbs.refused("write_failed", "dump_assembly", pid=7, module="app.dll")


async def test_a_helper_that_breaks(verbs):
    for args in ({"pid": 7, "module": "app.dll"}, {"sha256": SHA}):
        await verbs.again(errors={"decompile": ["clr_helper_failed", "it broke", ""]})
        error = await verbs.refused("clr_helper_failed", "decompile", type="A", **args)
        assert "break decompilers" in error["hint"]
    verbs.configure(errors={"decompile": ["type_not_found", "no type A", "similar names: B"]})
    error = await verbs.refused("type_not_found", "decompile", sha256=SHA, type="A")
    assert error["hint"] == "similar names: B" and error["class"] == "not_found"


async def test_a_file_out_of_time(verbs):
    verbs.configure(start="silent")
    error = await verbs.refused("deadline_exceeded", "decompile", sha256=SHA, type="A",
                                timeout_s=0.5)
    assert "break decompilers" in error["hint"]
    await gone(*_fake_host.pids(verbs.rig.folder))


async def test_switched_off(verbs):
    verbs.rig.ctx.cfg.clr.enabled = False
    await verbs.refused("feature_disabled", "decompile", sha256=SHA, type="A")
    await verbs.refused("feature_disabled", "dump_assembly", pid=7, module="app.dll")


# ------------------------------------------------------- for the integration ----

def test_help_has_the_form_of_the_others():
    assert set(_assemblies.HELP) == set(VERBS)
    keys = set(CLR_ACTION_HELP["modules"])
    for verb, entry in _assemblies.HELP.items():
        assert set(entry) == keys
        assert re.fullmatch(rf"clr_manage\(action='{verb}', .*\)", entry["example"])
        json.dumps(entry)
    assert set(_assemblies.PARAMS) == {name for args in VERBS.values() for name in args}
    assert all(len(text) < 100 and "\n" not in text for text in _assemblies.PARAMS.values())
