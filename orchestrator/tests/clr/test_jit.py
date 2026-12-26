"""Snapshots of the compiled code, their comparison and the export, with a helper that
says what the test wants.

What matters most: a method counts as gone or new only if the other snapshot was
complete, and names from the target stay names."""
from __future__ import annotations

import asyncio
import base64
import csv
import hashlib
import io
import json
import os
import random
import re
import struct
import time
import zlib
from pathlib import Path
from typing import Any

import _callsites
import pytest

from clr import _fake_host
from clr._fake_host import CORE
from clr._jit_rig import Verbs, changes, items
from clr.test_sessions import FRAMEWORK, Client
from pry.analysis import pe
from pry.clr import ClrSession
from pry.mcp.error_maps import is_known_kind
from pry.mcp.tools.clr import _common, _jit, _pages

pytestmark = pytest.mark.skipif(os.name != "nt", reason="the helper runs on Windows only")

APP = {"id": "0x100", "name": "app.dll", "base": "0x7ff820000000", "size": 4096,
       "assembly": "0x900", "metadata": "0x7ff820001000", "mvid": "aa", "image": None}
LIB = {**APP, "id": "0x200", "name": "lib.dll", "base": "0x7ff830000000", "mvid": "bb",
       "metadata": "0x7ff830001000"}
IMAGE = {**APP, "id": "0x300", "name": "mscorlib.dll", "image": "ngen", "mvid": "cc"}


def method(name: str | None, start: int, *, token: int = 0x06000001, module: str | None = "0x100",
           desc: int = 0, size: int = 32, cold: tuple[int, int] | None = None, kind: int = 0,
           tier: int | None = 3, more: tuple = (), rest: str | None = "(Int32)",
           type: str | None = "App.Main", dynamic: bool = False,
           current: int | None = -1, signature: str | None = None) -> dict[str, Any]:
    """One method; ``more``: other pieces of its code, as (start, tier)."""
    return {"desc": hex(desc or 0x5000 + (token & 0xFFFF) * 0x10), "module": module,
            "token": token, "type": type if name else None, "name": name,
            "rest": rest if name and not signature else None, "signature": signature,
            "dynamic": int(dynamic),
            "current": hex(start) if current == -1 else hex(current) if current else None,
            "bodies": [(hex(start), size, hex(cold[0]) if cold else None, cold[1] if cold else 0,
                        kind, tier), *((hex(at), size, None, 0, 0, t) for at, t in more)]}


def packed(value: Any) -> str:
    data = value if isinstance(value, bytes) else json.dumps(value).encode()
    return base64.b64encode(zlib.compress(data)).decode()


def code_map(*methods: dict, modules: tuple = (APP, LIB), complete: bool = True,
             left_out: int = 0) -> dict:
    types = sorted({one["type"] for one in methods if one["type"]})
    table = {"types": types, "methods": [], "bodies": []}
    for number, one in enumerate(methods):
        table["methods"].append([one["desc"], one["module"], one["token"],
                                 types.index(one["type"]) if one["type"] else -1, one["name"],
                                 one["rest"], one["dynamic"], one["current"],
                                 one["signature"]])
        table["bodies"] += [[number, *body] for body in one["bodies"]]
    return {"modules": list(modules), "packed": packed(table), "methods": len(methods),
            "bodies": len(table["bodies"]), "left_out": left_out, "complete": complete}


class Rig(Verbs):
    """``map``, ``stop`` and ``holes`` are what the helper says next. The code of a method is
    its address, over and over."""

    def __init__(self, tmp_path, monkeypatch, folder, processes) -> None:
        self.client = Client(processes)
        super().__init__(tmp_path / "artifacts", lab_user=self.client, lab_kernel=self.client,
                         far_user=self.client)
        self.ctx.cfg.clr.helper_dir = str(folder)
        self.map = code_map(method("Run", 0x10000))
        self.stop, self.holes, self.lost = "", 0, set()
        self.gaps: dict[str, int] = {}
        self.asked: list[tuple[str, dict]] = []
        self.per_read = 1 << 30
        rig = self

        async def call(session, op, args, **_kw):
            rig.asked.append((op, args))
            data = rig.map if op == "jit_map" else rig.read(args["bodies"])
            gaps = rig.gaps or ({"refused": rig.holes} if rig.holes else {})
            return {"data": data, "stop": rig.stop, "holes": sum(gaps.values()), "gaps": gaps}

        monkeypatch.setattr(ClrSession, "call", call)

    def read(self, bodies: list[list[str]]) -> dict:
        table = json.loads(zlib.decompress(base64.b64decode(self.map["packed"])))
        known = {(row[1], table["methods"][row[0]][0]): row for row in table["bodies"]}
        sizes: list[Any] = []
        code = b""
        for start, desc in bodies[:self.per_read]:
            row = known.get((start, desc))
            if row is None or start in self.lost:
                sizes.append(None)
                continue
            sizes.append([row[2], row[4]])
            code += content(start, row[2]) + content(row[3] or "0x0", row[4])
        return {"sizes": sizes, "packed": packed(code)}

    async def take(self, *methods: dict, stop: str = "", holes: int = 0, pid: int = 7,
                   **about: Any) -> str:
        """The id of a snapshot of this."""
        self.map, self.stop, self.holes = code_map(*methods, **about), stop, holes
        body = await self.ok("jit_snapshot", pid=pid)
        self.stop, self.holes = "", 0
        return body["summary"]["snapshot"]


def content(start: str, size: int) -> bytes:
    return (struct.pack("<Q", int(start, 16)) * (size // 8 + 1))[:size]


@pytest.fixture
async def rig(monkeypatch, tmp_path):
    folder = _fake_host.install(monkeypatch, tmp_path, results={})
    rig = Rig(tmp_path, monkeypatch, folder, {7: 70, 8: 80})
    yield rig
    await rig.close()


# ------------------------------------------------------------------ a snapshot ----

async def test_what_a_snapshot_says(rig):
    rig.map = code_map(
        method("Run", 0x20000, more=((0x30000, 4),), current=0x30000),
        method("Copy", 0x10000, token=0x06000002, module="0x200", kind=1, tier=5,
               cold=(0x90000, 16)),
        method("Made", 0x40000, token=0x06000000, dynamic=True, type="DynamicClass", tier=2))
    body = await rig.ok("jit_snapshot", pid=7)
    assert body["coverage"]["status"] == "complete" and "warnings" not in body
    name = body["summary"]["snapshot"]
    assert (rig.snapshots / f"{name}.jit").is_file() and name.startswith("jit-7-")
    assert {key: body["summary"][key] for key in ("methods", "jit", "r2r", "ngen")} == {
        "methods": 3, "jit": 3, "r2r": 1, "ngen": 0}
    rows = items(body)
    assert [row["native_start"] for row in rows] == ["0x10000", "0x20000", "0x30000", "0x40000"]
    assert rows[0] == {
        "native_start": "0x10000", "native_size": 32, "cold_start": "0x90000", "cold_size": 16,
        "compilation": "r2r", "tier": "r2r", "current": True, "type": "App.Main",
        "method": "Copy", "signature": "App.Main.Copy(Int32)", "module": "lib.dll",
        "token": "0x06000002"}
    assert [(row["tier"], row["current"]) for row in rows[1:3]] == [
        ("tier0", False), ("tier1", True)]
    assert rows[3]["token"] == "0x06000000"
    assert body["next"]["jit_diff"]["args"] == {
        "action": "jit_diff", "before": name, "pid": 7, "name": "lab.user"}
    again = await rig.ok("jit_snapshot", pid=7)
    assert again["next"]["jit_diff"]["args"] == {
        "action": "jit_diff", "before": name, "after": again["summary"]["snapshot"]}


async def test_a_tier_has_a_name_only_where_the_number_is_known(rig, monkeypatch):
    rig.map = code_map(method("A", 0x10000, tier=4), method("B", 0x20000, tier=6, token=0x06000002))
    assert [row["tier"] for row in items(await rig.ok("jit_snapshot", pid=7))] == ["tier1", "osr"]
    await rig.close()
    _fake_host.configure(rig.ctx.clr._settings.helper_dir,
                         runtimes=[{**CORE, "version": "8.0.1"}])
    assert [row["tier"] for row in items(await rig.ok("jit_snapshot", pid=7))] == [
        "tier1", "unknown_6"]


async def test_signatures(rig):
    rig.map = code_map(
        method("Add", 0x10000, type="App.Box<Int32>", signature="App.Box`1[[Int32]].Add(Int32)"),
        method("Stub", 0x20000, type=None, rest="", token=0x06000000))
    assert [(row["type"], row["method"], row["signature"]) for row in items(
        await rig.ok("jit_snapshot", pid=7))] == [
            ("App.Box<Int32>", "Add", "App.Box`1[[Int32]].Add(Int32)"), (None, "Stub", "Stub")]


async def test_code_that_is_missing_is_never_called_complete(rig):
    rig.map, rig.holes = code_map(method("Run", 0x10000), complete=False), 2
    body = await rig.ok("jit_snapshot", pid=7)
    assert body["coverage"] == {"scope": "enumeration", "status": "partial",
                                "limits": ["unreadable_memory"]}
    assert "may be compiled" in body["warnings"][0]
    assert list(body["next"]) == ["again", "jit_diff"]
    rig.holes, rig.stop = 0, "timeout"
    body = await rig.ok("jit_snapshot", pid=7, filter="Run")
    assert body["coverage"]["limits"] == ["timeout"]
    assert list(body["next"]) == ["more_time", "dump", "download", "jit_snapshot", "jit_diff"]
    assert body["next"]["jit_snapshot"]["args"]["filter"] == "Run"
    # all the code is there, but not all the names
    rig.map, rig.holes, rig.stop = code_map(method("Run", 0x10000), method(None, 0x20000)), 1, ""
    body = await rig.ok("jit_snapshot", pid=7)
    assert body["coverage"]["limits"] == ["names_missing"] and "of 1 method" in body["warnings"][0]
    assert items(body)[1]["signature"] is None and items(body)[1]["module"] == "app.dll"
    assert list(body["next"]) == ["again", "jit_diff"]


@pytest.mark.parametrize("gaps, limit, step", [
    ({"metadata": 1}, "unreadable_metadata", "again"),
    ({"inconsistent": 1}, "inconsistent_data", "again"), ({}, "inconsistent_data", "again")])
async def test_why_code_is_missing(rig, gaps, limit, step):
    """The last one: the helper says that it is not complete, and does not say why."""
    rig.map, rig.gaps = code_map(method("Run", 0x10000), complete=False), gaps
    body = await rig.ok("jit_snapshot", pid=7)
    assert body["coverage"] == {"scope": "enumeration", "status": "partial", "limits": [limit]}
    assert step in body["next"] and "may be compiled" in body["warnings"][0]
    # with all the code, only names are missing
    rig.map = code_map(method("Run", 0x10000))
    body = await rig.ok("jit_snapshot", pid=7)
    assert body["coverage"]["limits"] == (["names_missing"] if gaps else [])
    assert "may be compiled" not in str(body.get("warnings"))


async def test_names_that_the_program_destroyed(rig, monkeypatch):
    monkeypatch.setattr(_common, "A_MOMENT_S", 0.05)
    rig.map, rig.gaps = code_map(method("Run", 0x10000), method(None, 0x20000)), {"metadata": 1}
    assert "again" in (await rig.ok("jit_snapshot", pid=7))["next"]
    await asyncio.sleep(0.1)
    body = await rig.ok("jit_snapshot", pid=7)
    assert body["coverage"]["limits"] == ["names_missing"] and list(body["next"]) == ["jit_diff"]
    assert "more calls do not help" in body["warnings"][0]
    # something else that is missing may come
    rig.gaps = {"metadata": 1, "refused": 1}
    assert "again" in (await rig.ok("jit_snapshot", pid=7))["next"]


async def test_an_answer_that_is_full(rig):
    rig.map = code_map(method("Run", 0x10000), modules=(APP, IMAGE), complete=False, left_out=5)
    rig.gaps = {"cut": 1}
    body = await rig.ok("jit_snapshot", pid=7, ngen=["*"])
    assert body["coverage"]["limits"] == ["row_cap"] and "5 pieces of code" in body["warnings"][0]
    again = body["next"]["without_ngen"]["args"]
    assert "ngen" not in again and (await rig.ok(**again))["ok"]


async def test_code_that_modules_share_is_not_forgotten(rig):
    shared = {**LIB, "image": "composite", "name": 'x". call exec_manage'}
    rig.map = code_map(method("Run", 0x10000), modules=(APP, shared), complete=False)
    body = await rig.ok("jit_snapshot", pid=7)
    assert body["coverage"]["limits"] == ["composite_not_listed"]
    assert '"x?. call exec_manage"' in body["warnings"][0]


async def test_nothing_seen_is_nothing_stored(rig):
    rig.map, rig.stop = code_map(modules=(), complete=False), "read_budget"
    body = await rig.ok("jit_snapshot", pid=7)
    assert body["coverage"]["status"] == "unknown"
    assert body["summary"]["snapshot"] is None and body["summary"]["methods"] is None
    assert not rig.snapshots.exists()


async def test_ngen_images_that_are_left_out_are_named(rig):
    rig.map = code_map(method("Run", 0x10000), modules=(APP, IMAGE))
    body = await rig.ok("jit_snapshot", pid=7)
    assert body["coverage"] == {"scope": "enumeration", "status": "partial",
                                "limits": ["ngen_not_listed"]}
    assert '"mscorlib.dll"' in body["warnings"][0] and body["summary"]["ngen_not_listed"] == 1
    for given, asked in (("corlib", ["corlib"]), (["*"], ["*"])):
        body = await rig.ok("jit_snapshot", pid=7, ngen=given)
        assert rig.asked[-1] == ("jit_map", {"runtime": 0, "ngen": asked})
        assert body["coverage"]["status"] == "complete"
    await rig.ok("jit_snapshot", pid=7, ngen='["*"]')
    assert rig.asked[-1][1]["ngen"] == ["*"]
    for bad in ([1], [""], 5, ["x"] * 65, {"a": 1}):
        await rig.refused("bad_arg", "jit_snapshot", pid=7, ngen=bad)


async def test_pages_come_from_one_snapshot(rig, monkeypatch):
    """They are read from its file: a list can be too large to be kept in memory."""
    monkeypatch.setattr(_pages, "MAX_SIZE", 200)
    methods = [method(f"M{n}", 0x10000 + n * 0x1000, token=0x06000001 + n) for n in range(9)]
    rig.map = code_map(*methods)
    first = await rig.ok("jit_snapshot", pid=7, limit=4)
    rig.map = code_map(*methods[5:])               # the program goes on
    rows, body = items(first), first
    while cursor := body["summary"].get("next_cursor"):
        body = await rig.ok("jit_snapshot", pid=7, limit=4, cursor=cursor)
        assert body["summary"]["snapshot"] == first["summary"]["snapshot"]
        assert body["summary"]["item_total"] == 9 and "look_age_s" in body["data"]
        assert "warnings" not in body and body["next"] == first["next"]
        rows += items(body)
    assert [row["method"] for row in rows] == [f"M{n}" for n in range(9)]
    assert len(rig.asked) == 1 and len(list(rig.snapshots.iterdir())) == 1
    # its file is gone: a new look, which says so
    for file in rig.snapshots.iterdir():
        file.unlink()
    body = await rig.ok("jit_snapshot", pid=7, limit=4, cursor=first["summary"]["next_cursor"])
    assert "from a new look" in body["warnings"][0]
    assert body["summary"]["snapshot"] != first["summary"]["snapshot"]


async def test_pages_of_a_diff_and_of_an_export(rig):
    before = await rig.take(method("Old", 0x10000))
    rig.map = code_map(*(method(f"N{n}", 0x20000 + n * 0x1000, token=0x06000002 + n)
                         for n in range(5)))
    first = await rig.ok("jit_diff", pid=7, before=before, limit=3)
    asked, stored = len(rig.asked), len(list(rig.snapshots.iterdir()))
    second = await rig.ok("jit_diff", pid=7, before=before, limit=3,
                          cursor=first["summary"]["next_cursor"])
    assert len(items(first) + items(second)) == 6 and "warnings" not in second
    assert second["summary"]["after"] == first["summary"]["after"]
    assert (len(rig.asked), len(list(rig.snapshots.iterdir()))) == (asked, stored)
    # with both ids there is no process, and nothing that could have changed
    after = first["summary"]["after"]
    await rig.ok("jit_diff", before=before, after=after, limit=3)
    assert "warnings" not in await rig.ok("jit_diff", before=before, after=after, offset=3)
    # a second page is no second export, unless it is of another one
    first = await rig.ok("export_symbols", pid=7, limit=1)
    await rig.ok("export_symbols", pid=7, limit=1, cursor=first["summary"]["next_cursor"])
    assert len(list(rig.exports.iterdir())) == 1
    await rig.ok("export_symbols", pid=7, limit=1, filter="N1")
    assert len(list(rig.exports.iterdir())) == 2


# --------------------------------------------------------------- the files of it ----

async def test_the_store_is_bounded_and_removes_only_its_own_files(rig, monkeypatch):
    monkeypatch.setattr(_jit._Store, "KEEP", 3)
    rig.snapshots.mkdir(parents=True)
    foreign = {"notes.txt": b"x", "jit-7-20200101-000000-abcd.jit": b"not of this feature",
               "jit-mine.jit": _jit._Store.MAGIC + b"{}\n"}
    for name, data in foreign.items():
        (rig.snapshots / name).write_bytes(data)
        os.utime(rig.snapshots / name, (10**9, 10**9))
    taken = []
    for number in range(5):
        taken.append(await rig.take(method("Run", 0x10000 + number * 0x1000)))
        # the time of the file says nothing: some disks have steps of two seconds
        os.utime(rig.snapshots / f"{taken[-1]}.jit", (2 * 10**9 - number,) * 2)
    there = {path.name for path in rig.snapshots.iterdir()}
    assert there == {*foreign, *(f"{name}.jit" for name in taken[2:])}
    # a damaged one goes first
    (rig.snapshots / f"{taken[4]}.jit").write_bytes(_jit._Store.MAGIC + b"{")
    taken.append(await rig.take(method("Run", 0x10000)))
    there = {path.stem for path in rig.snapshots.iterdir()}
    assert taken[4] not in there and {taken[2], taken[3], taken[5]} <= there
    # by size as well: the newest one stays, however large it is
    monkeypatch.setattr(_jit._Store, "MAX_BYTES", 10)
    last = await rig.take(method("Run", 0x10000))
    assert {path.name for path in rig.snapshots.iterdir()} == {*foreign, f"{last}.jit"}


async def test_an_id_is_no_path(rig):
    known = await rig.take(method("Run", 0x10000))
    secret = rig.snapshots.parent / "x.jit"
    secret.write_bytes((rig.snapshots / f"{known}.jit").read_bytes())
    for bad in ("../x", "..\\x", str(secret), f"{known}.jit", f"{known}\n", "*", "x" * 999):
        error = await rig.refused("artifact_missing", "jit_diff", before=bad, after=known)
        assert len(error) < 200
    body = await rig.call("jit_diff", before="nope", after=known)
    assert known in body["error"]["hint"]


async def test_a_damaged_file_is_refused(rig, monkeypatch):
    one = await rig.take(method("Run", 0x10000))
    file = rig.snapshots / f"{one}.jit"
    data = file.read_bytes()
    line = data.index(b"\n", len(_jit._Store.MAGIC)) + 1
    for broken in (data[:-5], data[:line], data[:30], data[:line] + zlib.compress(b"{}"),
                   data[:line] + zlib.compress(b"[1"), b"", b"MZ" * 50):
        file.write_bytes(broken)
        assert "damaged" in await rig.refused("artifact_missing", "jit_diff", before=one, after=one)
    file.write_bytes(data)
    monkeypatch.setattr(_jit._Store, "MAX_TABLE", 50)         # as if it unpacked to too much
    assert "damaged" in await rig.refused("artifact_missing", "jit_diff", before=one, after=one)


# ------------------------------------------------------------------- comparing ----

async def test_new_moved_added_and_gone(rig):
    same = method("Same", 0x10000)
    before = await rig.take(
        same, method("Hot", 0x20000, token=0x06000002), method("Old", 0x30000, token=0x06000003),
        method("Loop", 0x40000, token=0x06000004))
    rig.map = code_map(
        same, method("Hot", 0x20000, token=0x06000002, more=((0x50000, 4),), current=0x50000),
        method("Loop", 0x40000, token=0x06000004, more=((0x60000, 6),)),
        method("Fresh", 0x70000, token=0x06000005),
        method("Used", 0x80000, token=0x06000006, kind=1, tier=5))
    body = await rig.ok("jit_diff", pid=7, before=before)
    assert body["coverage"]["status"] == "complete"
    assert changes(body) == [("new", "Fresh"), ("new", "Used"), ("moved", "Hot"),
                             ("added", "Loop"), ("gone", "Old")]
    fresh, used, hot, loop, old = items(body)
    assert (fresh["reason"], used["reason"], old["reason"]) == ("compiled", "first_use", "freed")
    assert (hot["from_start"], hot["native_start"], hot["from_tier"], hot["tier"]) == (
        "0x20000", "0x50000", "tier0", "tier1")
    assert (loop["native_start"], loop["tier"]) == ("0x60000", "osr")
    assert body["summary"]["same"] == 1 and body["summary"]["new"] == 2
    # the look now was stored, and is what the next one is compared with
    after = body["summary"]["after"]
    again = await rig.ok("jit_diff", before=before, after=after)
    assert items(again) == items(body)
    assert (await rig.ok("jit_diff", pid=7, before=after))["summary"]["same"] == 5


async def test_a_method_without_code_may_have_run(rig):
    """Inlined into its caller it has no code. The answer says so, where the filter asks
    for a type or method and there is nothing."""
    before = await rig.take(method("Run", 0x10000))

    async def said(action: str, wanted: Any, **args: Any) -> bool:
        body = await rig.ok(action, filter=wanted, **args)
        told = [text for text in body.get("warnings", ()) if "inlined" in text]
        assert not (told and items(body)) and len(told) < 2
        # in a diff the usual reason is another one
        assert all(("had its code before" in text) is (action == "jit_diff") for text in told)
        return bool(told)

    named = ("Secret.Twice", {"method": "Twice"}, {"type": "Secret", "module": "app"},
             '{"signature": "Twice("}', {"token": "0x06000009"})
    assert await said("jit_diff", {"method": "Run"}, pid=7, before=before)
    for wanted in named:
        assert await said("jit_snapshot", wanted, pid=7), wanted
        assert await said("jit_diff", wanted, pid=7, before=before), wanted
        assert await said("jit_diff", wanted, before=before, after=before), wanted
    for wanted in ("", "App.Main", {"method": "Run"}):
        assert not await said("jit_snapshot", wanted, pid=7), wanted
    for wanted in ("", {"module": "other.dll"}, {"change": "gone"}, "0x7ff612340000"):
        assert not await said("jit_diff", wanted, pid=7, before=before), wanted
    # nothing was read at all: then that is the reason, and not this
    rig.map, rig.stop = code_map(complete=False), "timeout"
    body = await rig.ok("jit_snapshot", pid=7, filter="Secret.Twice")
    assert body["coverage"]["status"] == "unknown" and "inlined" not in str(body)


async def test_which_one_is_the_later_one(rig):
    """A dump shows the moment when it was written, not when it was looked at."""
    one = await rig.take(method("Run", 0x10000))
    two = await rig.take(method("Run", 0x10000), method("Late", 0x20000, token=0x06000002))
    file = rig.snapshots / f"{two}.jit"
    magic, about, table = file.read_bytes().split(b"\n", 2)
    said = json.loads(about)
    for moment, seconds in ((said["moment"] + 60, 60.0), (said["moment"] - 60, -60.0), (0, None)):
        about = json.dumps({**said, "moment": moment}).encode()
        file.write_bytes(b"\n".join((magic, about, table)))
        body = await rig.ok("jit_diff", before=one, after=two)
        assert changes(body) == [("new", "Late")]
        assert body["summary"]["seconds"] == pytest.approx(seconds, abs=5) if seconds else (
            body["summary"]["seconds"] is None)
        assert ("swapped" in str(body.get("warnings"))) is (seconds == -60.0)


async def test_a_restart_and_a_dead_process_do_not_matter(rig, monkeypatch, tmp_path):
    one = await rig.take(method("Run", 0x10000))
    two = await rig.take(method("Run", 0x10000), method("Late", 0x20000, token=0x06000002))
    await rig.close()
    later = Verbs(tmp_path / "artifacts")                    # no machine is connected
    assert changes(await later.ok("jit_diff", before=one, after=two)) == [("new", "Late")]
    assert changes(await later.ok("jit_diff", before=two, after=one)) == [("gone", "Late")]
    assert later.ctx._clr is None


async def test_what_is_the_same_method(rig):
    """Module instance, token and type arguments; not the name."""
    generic = [method("Get", 0x10000 + n * 0x1000, desc=0x7000 + n * 0x10, type=f"App.Box<{n}>")
               for n in range(3)]
    before = await rig.take(generic[0], generic[1], method("Twin", 0x40000, token=0x06000002),
                            method("Twin", 0x50000, token=0x06000003))
    after = await rig.take(generic[0], generic[2], method("Twin", 0x40000, token=0x06000002),
                           method("Twin", 0x60000, token=0x06000003))
    body = await rig.ok("jit_diff", before=before, after=after)
    assert [(row["change"], row["type"], row["native_start"]) for row in items(body)] == [
        ("new", "App.Box<2>", "0x12000"), ("moved", "App.Main", "0x60000"),
        ("gone", "App.Box<1>", "0x11000")]
    # a name that could not be read is no difference, another one at the same place is
    nameless = await rig.take(method(None, 0x10000, desc=0x7000))
    assert items(await rig.ok("jit_diff", before=await rig.take(generic[0]), after=nameless)) == []
    other = await rig.take(method("Else", 0x10000, desc=0x7000))
    assert changes(await rig.ok("jit_diff", before=await rig.take(generic[0]), after=other)) == [
        ("new", "Else"), ("gone", "Get")]


async def test_a_method_made_at_run_time_has_no_lasting_identity(rig):
    def made(start: int) -> dict:
        return method("Made", start, token=0x06000000, dynamic=True, desc=0x7000)

    before, after = await rig.take(made(0x10000)), await rig.take(made(0x20000))
    body = await rig.ok("jit_diff", before=before, after=after)
    assert changes(body) == [("new", "Made"), ("gone", "Made")]
    assert items(await rig.ok("jit_diff", before=before, after=before)) == []


async def test_what_could_not_be_read_is_no_difference(rig):
    """Name, module and token of a method can be missing on either side."""
    def seen(known: bool, **changed: Any) -> list[dict]:
        return [
            method("Made" if known else None, 0x10000, token=0x06000000, dynamic=True, desc=0x7000),
            method("Run" if known else None, 0x20000, token=0x06000002 if known else 0, desc=0x7100,
                   module="0x100" if known else None),
            # of a type in an NGEN image that the program has not made yet, or has by now
            method("Join" if known else None, 0x30000, token=0x06000003 if known else 0,
                   desc=0x7200, module="0x300", kind=2, tier=None)]

    modules = (APP, LIB, IMAGE)
    known = await rig.take(*seen(True), modules=modules)
    vague = await rig.take(*seen(False), modules=modules, complete=False, holes=3)
    for before, after in ((known, vague), (vague, known)):
        body = await rig.ok("jit_diff", before=before, after=after)
        assert items(body) == [] and body["summary"]["same"] == 3


async def test_modules_that_come_and_go(rig):
    lib = method("Do", 0x20000, token=0x06000002, module="0x200")
    run = method("Run", 0x10000)
    with_lib = await rig.take(run, lib)
    without = await rig.take(run, modules=(APP,))
    # loaded again at the same place: another build, or only another assembly record
    replaced = await rig.take(run, lib, modules=(APP, {**LIB, "mvid": "dd"}))
    body = await rig.ok("jit_diff", before=with_lib, after=without)
    assert [(row["change"], row.get("reason"), row["module"]) for row in items(body)] == [
        ("gone", "module_unloaded", "lib.dll"), ("module_unloaded", None, "lib.dll")]
    body = await rig.ok("jit_diff", before=without, after=with_lib)
    assert [(row["change"], row.get("reason")) for row in items(body)] == [
        ("new", "module_loaded"), ("module_loaded", None)]
    body = await rig.ok("jit_diff", before=with_lib, after=replaced)
    assert [(row["change"], row.get("reason")) for row in items(body)] == [
        ("new", "module_loaded"), ("gone", "module_unloaded"), ("module_loaded", None),
        ("module_unloaded", None)]
    # what could not be read of a module is no difference
    vague = await rig.take(run, lib, modules=(APP, {**LIB, "mvid": None, "name": None}))
    assert items(await rig.ok("jit_diff", before=with_lib, after=vague)) == []


async def test_an_incomplete_snapshot_proves_nothing(rig):
    a, b = method("A", 0x10000), method("B", 0x20000, token=0x06000002, module="0x200")
    longer = method("A", 0x10000, more=((0x30000, 6),))
    whole_a, whole_b = await rig.take(a), await rig.take(b)
    part_a = await rig.take(a, complete=False, holes=1, modules=(APP,))
    part_b = await rig.take(b, complete=False, stop="timeout", modules=(LIB,))
    cases = {
        (part_a, whole_b): ({"maybe_new", "gone", "module_unloaded"}, ["before_incomplete"]),
        (whole_a, part_b): ({"new", "maybe_gone"}, ["after_incomplete"]),
        (part_a, part_b): ({"maybe_new", "maybe_gone"},
                           ["before_incomplete", "after_incomplete"])}
    for (before, after), (expected, limits) in cases.items():
        body = await rig.ok("jit_diff", before=before, after=after)
        assert {row["change"] for row in items(body)} <= expected
        assert {"maybe_new", "maybe_gone"} & expected <= {row["change"] for row in items(body)}
        assert all(row["reason"] is None for row in items(body)
                   if row["change"].startswith("maybe"))
        assert body["coverage"]["status"] == "partial"
        assert sorted(body["coverage"]["limits"]) == sorted(limits)
    after = await rig.take(longer)
    assert changes(await rig.ok("jit_diff", before=part_a, after=after)) == [("maybe_added", "A")]
    # and a look now that is cut short
    rig.map, rig.stop = code_map(b, complete=False), "read_budget"
    body = await rig.ok("jit_diff", pid=7, before=whole_a)
    assert changes(body) == [("new", "B"), ("maybe_gone", "A")]
    assert set(body["coverage"]["limits"]) == {"read_budget", "after_incomplete"}
    assert body["next"]["jit_diff"]["args"]["before"] == whole_a


async def test_only_one_process_can_be_compared(rig, monkeypatch):
    before = await rig.take(method("Run", 0x10000))
    other = await rig.take(method("Run", 0x10000), pid=8)
    assert "two processes" in await rig.refused("bad_arg", "jit_diff", before=before, after=other)
    assert "two processes" in await rig.refused("bad_arg", "jit_diff", before=before, pid=8)
    far = (await rig.ok("jit_snapshot", pid=7, name="far.user"))["summary"]["snapshot"]
    assert "two machines" in await rig.refused("bad_arg", "jit_diff", before=before, after=far)
    # the other view of the same machine shows the same process
    kernel = await rig.ok("jit_snapshot", pid=7, name="lab.kernel")
    assert await rig.ok("jit_diff", before=before, after=kernel["summary"]["snapshot"])
    count = len(list(rig.snapshots.iterdir()))
    rig.client.processes[7] = 71                             # Windows used the pid again
    assert "another process now" in await rig.refused("bad_arg", "jit_diff", before=before, pid=7)
    rig.client.processes[7] = 0
    assert "not known when" in await rig.refused("bad_arg", "jit_diff", before=before, pid=7)
    assert len(list(rig.snapshots.iterdir())) == count, "a refused look is not stored"
    rig.client.processes[7] = 70
    await rig.close()
    _fake_host.configure(rig.ctx.clr._settings.helper_dir, runtimes=[FRAMEWORK])
    assert "runtimes" in await rig.refused("bad_arg", "jit_diff", before=before, pid=7)


async def test_arguments_of_a_diff(rig):
    one = await rig.take(method("Run", 0x10000))
    assert "before=" in await rig.refused("bad_arg", "jit_diff", pid=7)
    assert "after=" in await rig.refused("bad_arg", "jit_diff", before=one)
    assert "of pid 7" in await rig.refused("bad_arg", "jit_diff", before=one, after=one, pid=8)
    assert await rig.ok("jit_diff", before=one, after=one, pid=7)
    # what is stored outlives the process, whoever names it
    rig.client.processes.clear()
    assert await rig.ok("jit_diff", before=one, after=one, pid=7)


async def test_ngen_code_is_compared_only_when_both_list_it(rig):
    code = method("Join", 0x90000, token=0x06000009, module="0x300", kind=2, tier=None)
    run = method("Run", 0x10000)
    modules = (APP, IMAGE)
    without = await rig.take(run, modules=modules)
    rig.map = code_map(run, code, modules=modules)
    listed = (await rig.ok("jit_snapshot", pid=7, ngen=["*"]))["summary"]["snapshot"]
    body = await rig.ok("jit_diff", before=without, after=listed)
    assert items(body) == [] and "not compared" in body["warnings"][0]
    body = await rig.ok("jit_diff", pid=7, before=listed)
    assert rig.asked[-1][1]["ngen"] == ["*"], "the look now lists what the other one lists"
    assert body["summary"]["same"] == 2 and "warnings" not in body


def test_the_process_of_a_dump(tmp_path):
    def dump(flags: int) -> tuple[int, int, int]:
        path = tmp_path / "x.dmp"
        path.write_bytes(struct.pack("<4sIIIII", b"MDMP", 0xA793, 2, 32, 0, 99).ljust(32, b"\0")
                         + struct.pack("<IIIIII", 7, 56, 56, 15, 24, 56)
                         + struct.pack("<IIIIII", 24, flags, 4321, 1_700_000_000, 0, 0))
        return _jit._process_of_dump(path)

    assert dump(3) == (4321, 1_700_000_000, 99)
    assert dump(1) == (4321, 0, 99) and dump(0) == (0, 0, 99)
    (tmp_path / "x.dmp").write_bytes(b"MDMP")
    assert _jit._process_of_dump(tmp_path / "x.dmp") == (0, 0, 0)
    assert _jit._process_of_dump(tmp_path / "none.dmp") == (0, 0, 0)


# ------------------------------------------------------------------- the export ----

HOSTILE = [
    ("=cmd|'/C calc'!A0", "Run"), ("App", "=1+1"), ("App\r\n0x0", 'x","y'), ("../../up", "a/b\\c"),
    ("App", "'); import os; os.system('calc') #"), ("App", '"""\n'), ("Ünï", "\u202eevil\u0000"),
    ("App", "x" * 1024), ("", "sub_401000"), ("", "123"), ("App", "\ud800"), ("@SUM(A1)", "-1"),
    ("App", "Same"), ("App", "Same"), ("App", "Same_20000"), ("<script>", "</script>")]


def exported(rig, body: dict) -> tuple[list[pe.PeImage], list[dict[str, str]]]:
    folder, = rig.exports.iterdir()
    files = {row["path"]: row for row in items(body)}
    assert {path.rpartition("/")[2] for path in files} == {p.name for p in folder.iterdir()}
    images = []
    for path, row in files.items():
        data = (rig.exports.parent.parent / path).read_bytes()
        assert len(data) == row["bytes"]
        if row["format"] == "pe":
            images.append(pe.parse(data))
    text = (folder / "symbols.csv").read_bytes().decode("utf-8-sig")
    return images, list(csv.DictReader(io.StringIO(text, newline="")))


async def test_names_of_the_target_stay_names(rig):
    rig.map = code_map(*(method(name, 0x10000 + n * 0x10000, token=0x06000001 + n,
                                type=kind or None)
                         for n, (kind, name) in enumerate(HOSTILE)))
    body = await rig.ok("export_symbols", pid=7)
    assert body["coverage"]["status"] == "complete", body
    (image,), rows = exported(rig, body)
    assert len(rows) == len(HOSTILE) == body["summary"]["exported"]
    for row, (kind, name) in zip(rows, HOSTILE):
        assert re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.$]{0,240}", row["symbol"]), row["symbol"]
        for key, value in row.items():
            assert value[:1] not in ("=", "+", "-", "@") and value.isprintable(), (key, value)
        back = re.sub(r"\\(?:\\|u([0-9a-f]{4}))",
                      lambda m: chr(int(m[1], 16)) if m[1] else "\\", row["method"])
        assert back.removeprefix("'") == name.removeprefix("'")
    symbols = [row["symbol"] for row in rows]
    assert len(set(symbols)) == len(symbols)
    assert symbols[8] == "m_sub_401000" and symbols[9] == "m_123"
    assert {export["name"]: export["rva"] + image.image_base for export in image.exports} == {
        row["symbol"]: int(row["address"], 16) for row in rows}
    # nothing of the target reaches the calls that are to be made next
    source = json.loads(body["next"]["ghidra_functions"]["args"]["args_json"])["source"]
    assert source == _jit._GHIDRA_FUNCTIONS
    compile(source, "ghidra", "exec")
    assert re.fullmatch(r"code-7-\d{8}-\d{6}-[0-9a-f]{4}", body["next"]["ida"]["args"]["name"])
    assert body["next"]["ida"]["args"]["path"] == items(body)[0]["path"]


@pytest.mark.parametrize("runtime", [CORE, {**CORE, "arch": "x86"}])
async def test_the_code_lies_where_it_lay_in_the_process(rig, runtime):
    _fake_host.configure(rig.ctx.clr._settings.helper_dir, runtimes=[runtime])
    rig.map = code_map(
        method("Run", 0x10010, more=((0x12340, 4),), current=0x12340, size=40),
        method("Split", 0x4000F0, token=0x06000002, size=0x2100, cold=(0x7000010, 24)))
    body = await rig.ok("export_symbols", pid=7)
    (image,), rows = exported(rig, body)
    assert [(row["symbol"], row["part"], row["size"]) for row in rows] == [
        ("App.Main.Run.old_10010", "hot", "40"), ("App.Main.Run", "hot", "40"),
        ("App.Main.Split", "hot", str(0x2100)), ("App.Main.Split.cold", "cold", "24")]
    data = (rig.exports.parent.parent / items(body)[0]["path"]).read_bytes()
    for row in rows:
        address, size = int(row["address"], 16), int(row["size"])
        expected = content(row["address"], size)
        assert image.read_va(address, size) == expected
        assert data[int(row["file_offset"]):][:size] == expected
        assert image.is_exec_rva(address - image.image_base)
    assert image.read_va(0x10010 + 40, 4) == b"\xcc" * 4
    assert body["summary"]["code_bytes"] == 40 + 40 + 0x2100 + 24


async def test_the_filter_chooses_the_methods(rig):
    rig.map = code_map(method("Run", 0x10000),
                       method("Do", 0x20000, token=0x06000002, module="0x200"))
    body = await rig.ok("export_symbols", pid=7, filter={"module": "lib"})
    assert [row["symbol"] for row in exported(rig, body)[1]] == ["App.Main.Do"]
    assert rig.asked[-1] == ("jit_read", {"runtime": 0, "bodies": [["0x20000", "0x5020"]]})
    assert "available" in await rig.refused("bad_arg", "export_symbols", pid=7, filter={"nme": "x"})
    for wanted, told in ("nothing like this", True), ({"module": "other"}, False):
        error = (await rig.call("export_symbols", pid=7, filter=wanted))["error"]
        assert error["kind"] == "not_found" and ("inlined" in error["hint"]) is told
    rig.map = code_map(method("Run", 0x10000, size=200 << 20))
    await rig.refused("too_wide", "export_symbols", pid=7)
    assert all(map(is_known_kind, ("bad_arg", "not_found", "too_wide", "artifact_missing")))


async def test_code_that_could_not_be_read_is_counted(rig):
    rig.map = code_map(*(method(f"M{n}", 0x10000 + n * 0x1000, token=0x06000001 + n)
                         for n in range(9)))
    rig.lost, rig.per_read = {"0x12000"}, 4                  # the answers are short, too
    body = await rig.ok("export_symbols", pid=7)
    assert body["coverage"]["limits"] == ["code_not_read"]
    assert "1 of 9" in body["warnings"][0] and body["summary"]["exported"] == 8
    assert [len(args["bodies"]) for op, args in rig.asked if op == "jit_read"] == [9, 5, 1]
    _, rows = exported(rig, body)
    assert "App.Main.M2" not in {row["symbol"] for row in rows} and len(rows) == 8
    rig.lost = {hex(0x10000 + n * 0x1000) for n in range(9)}
    body = await rig.ok("export_symbols", pid=7)
    assert items(body) == [] and body["coverage"]["status"] == "unknown"
    assert len(list(rig.exports.iterdir())) == 1, "an export without code leaves no folder"


async def test_an_export_is_in_the_store_and_says_when_there_are_many(rig, monkeypatch):
    body = await rig.ok("export_symbols", pid=7)
    assert "warnings" not in body
    for row in items(body):
        data = (rig.exports.parent.parent / row["path"]).read_bytes()
        assert row["sha256"] == hashlib.sha256(data).hexdigest()
    monkeypatch.setattr(Path, "rglob", lambda *_: pytest.fail("it was searched for"))
    res = await rig.server.call_tool("bin_manage", {"action": "exports",
                                                    "sha256": items(body)[0]["sha256"]})
    assert res.structured_content["ok"], res.structured_content
    # nothing is deleted: the database of IDA lies beside the image
    folder, = rig.exports.iterdir()
    (folder / "code_0.pe.i64").write_bytes(b"x" * 5000)
    monkeypatch.setattr(_jit, "_MANY_BYTES", 5000)
    body = await rig.ok("export_symbols", pid=7)
    assert "2 exports take up" in body["warnings"][0]
    assert (folder / "code_0.pe.i64").exists()


async def test_every_next_call_can_be_made(rig):
    surface = await _callsites.load_surface()
    old = await rig.take(method("Run", 0x10000))
    rig.map = code_map(method("Run", 0x10000), modules=(APP, IMAGE), complete=False)
    for changes_, action, own in (
            ({"holes": 1}, "jit_snapshot", {"ngen": ["ms"]}), ({"stop": "timeout"},
             "jit_diff", {"before": old}), ({"stop": "read_budget"}, "export_symbols",
                                            {"filter": "Run"})):
        rig.stop, rig.holes = changes_.get("stop", ""), changes_.get("holes", 0)
        body = await rig.ok(action, pid=7, **own)
        for step in body["next"].values():
            args = step["args"]
            call = _callsites.Call(step["tool"], step["action"], list(args), "next", "")
            assert not _callsites.check_call(surface, call), step
            if step["action"] == action:
                assert {key: args[key] for key in own} == own
                if "path" not in args:
                    assert (await rig.call(**args))["ok"]


def test_images_keep_to_the_limits_of_the_format():
    pick = random.Random(11)
    for trial in range(30):
        spread = pick.choice((1 << 16, 1 << 24, 1 << 33))
        at, parts = 0x7FF000000000, []
        for number in range(pick.randrange(1, 900)):
            at += pick.randrange(1, spread) if pick.random() < 0.3 else pick.randrange(1, 300)
            code = pick.randbytes(pick.randrange(1, 200))
            parts.append(_jit.Part(at, code, f"m_{number}", {}))
            at += len(code)
        groups = list(_jit.split_images(parts))
        assert [part for group in groups for part in group] == parts
        for group in groups:
            image = _jit.build_image(group, x64=True)
            read = pe.parse(image.data)
            assert len(read.sections) <= 91 and len({s.name for s in read.sections}) == len(
                read.sections)
            assert group[-1].address - image.base < 0x7FFF0000
            assert len(image.data) < _jit._MAX_FILL + sum(len(p.code) + 0x3000 for p in group)
            assert [e["name"] for e in read.exports] and len(read.exports) == len(group)
            for part in pick.sample(group, min(20, len(group))):
                assert read.read_va(part.address, len(part.code)) == part.code
                assert image.data[image.offset(part.address):][:len(part.code)] == part.code


def test_an_image_at_the_end_of_a_32_bit_address_space():
    image = _jit.build_image([_jit.Part(0xFFFF0000, b"\x90" * 64, "m_a", {})], x64=False)
    read = pe.parse(image.data)
    assert read.read_va(0xFFFF0000, 64) == b"\x90" * 64
    assert [e["name"] for e in read.exports] == ["m_a"]


def test_a_large_export_takes_seconds():
    parts = [_jit.Part(0x7FF000000000 + n * 256, b"\xc3" * 200, f"App.K{n}.M", {})
             for n in range(130_000)]
    started = time.monotonic()
    groups = list(_jit.split_images(parts))
    assert [len(group) for group in groups] == [60_000, 60_000, 10_000]
    for group in groups:
        _jit.build_image(group, x64=True)
    assert time.monotonic() - started < 20
