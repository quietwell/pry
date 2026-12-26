"""Snapshots of the compiled code, their comparison and the export, with a helper that
says what the test wants.

What matters most: a method counts as gone or new only if the other snapshot was
complete, and names from the target stay names."""
from __future__ import annotations

import asyncio
import base64
import csv
import gc
import hashlib
import io
import json
import os
import random
import re
import struct
import time
import weakref
import zlib
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import _callsites
import pytest

from clr import _fake_host
from clr._fake_host import CORE
from clr._jit_rig import Verbs, changes, items, say
from clr.test_sessions import FRAMEWORK, Client
from pry.analysis import pe
from pry.clr import ClrSession
from pry.mcp.error_maps import is_known_kind
from pry.mcp.tools.clr import _common, _jit, _pages
from pry.mcp.tools.mem.heap_open import Refused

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


class Memory:
    """The memory of a made-up process, and what the helper says about whole pages of it."""

    def __init__(self) -> None:
        self.pages: dict[int, bytearray] = {}
        self.torn: set[int] = set()             # pages that are not there to their end

    def put(self, address: int, data: bytes) -> None:
        for i in range(0, len(data) + address % PAGE, PAGE):
            page = self.pages.setdefault(address // PAGE * PAGE + i, bytearray(b"\xee" * PAGE))
            low = max(0, address % PAGE - i)
            piece = data[i + low - address % PAGE:i + PAGE - address % PAGE]
            page[low:low + len(piece)] = piece

    def at(self, address: int, size: int) -> bytes | None:
        """None if a part of it is not there."""
        pages = [self.pages.get(at) for at in range(address // PAGE * PAGE, address + size, PAGE)]
        if None in pages:
            return None
        return bytes(bytearray().join(pages)[address % PAGE:][:size])      # type: ignore[arg-type]

    def say(self, args: dict, most: int = 1 << 30) -> dict:
        have, data = "", b""
        asked = [at for start, end in args.get("pages", ())
                 for at in range(int(start, 16), int(end, 16), PAGE)]
        for at in asked[:most]:
            have += "2" if at in self.torn else "1" if at in self.pages else "0"
            data += bytes(self.pages[at]) if have[-1] == "1" else b""
        return {"have": have, "packed": packed(data), "free": self._free(**args) if args.get("free") else None}

    def _free(self, free: list, size: int, step: int, down: bool, **_: Any) -> str | None:
        for low, high in ([int(at, 16) for at in one] for one in free):
            places = range(-(-low // step) * step, high - size + 1, step)
            for at in reversed(places) if down else places:
                if not any(page in self.pages for page in range(at, at + size, PAGE)):
                    return hex(at)
        return None


PAGE = 0x1000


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
        self.lost_names: str | None = None
        self.asked: list[tuple[str, dict]] = []
        self.per_read = 1 << 30
        self.more: list[tuple[int, bytes]] = []         # memory that is not of a method
        self.torn: set[int] = set()
        self.no_pages = False
        rig = self

        async def call(session, op, args, **_kw):
            rig.asked.append((op, args))
            data = rig.map if op == "jit_map" else rig.read(args["bodies"]) \
                if op == "jit_read" else rig.memory().say(args, rig.per_read)
            if op == "jit_pages" and rig.no_pages:
                return {"data": {"have": "", "packed": packed(b""), "free": None},
                        "stop": "timeout", "holes": 0, "gaps": {}}
            gaps = rig.gaps or ({"refused": rig.holes} if rig.holes else {})
            return {"data": data, "stop": rig.stop, "holes": sum(gaps.values()), "gaps": gaps,
                    "lost": rig.lost_names}

        monkeypatch.setattr(ClrSession, "call", call)

    def memory(self) -> Memory:
        memory = Memory()
        for _, start, size, cold, cold_size, *_ in json.loads(zlib.decompress(
                base64.b64decode(self.map["packed"])))["bodies"]:
            memory.put(int(start, 16), content(start, size))
            if cold:
                memory.put(int(cold, 16), content(cold, cold_size))
        for address, data in self.more:
            memory.put(address, data)
        memory.torn = self.torn
        return memory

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
    for version, tier in (("8.0.1", "unknown_6"), (None, None)):       # None: it was not readable
        _fake_host.configure(rig.ctx.clr._settings.helper_dir,
                             runtimes=[{**CORE, "version": version}])
        assert [row["tier"] for row in items(await rig.ok("jit_snapshot", pid=7))] == [
            "tier1", tier]
        await rig.close()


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
    # the time to say it is before the click, not after it
    assert "maybe_new" in body["warnings"][0] and "before you trigger" in body["warnings"][0]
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
    assert "maybe_new" not in str(body["warnings"]), "a diff goes without names"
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
    for rig.lost_names in (None, None, "b", "a"):         # nobody says what, or it is something else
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
    assert "maybe_new" not in str(body["warnings"]), "a diff goes without them"
    for given, asked in (("corlib", ["corlib"]), (["*"], ["*"])):
        body = await rig.ok("jit_snapshot", pid=7, ngen=given)
        assert rig.asked[-1] == ("jit_map", {"runtime": 0, "ngen": asked})
        assert body["coverage"]["status"] == "complete"
    await rig.ok("jit_snapshot", pid=7, ngen='["*"]')
    assert rig.asked[-1][1]["ngen"] == ["*"]
    for bad in ([1], [""], 5, ["x"] * 65, {"a": 1}):
        await rig.refused("bad_arg", "jit_snapshot", pid=7, ngen=bad)


@pytest.mark.parametrize("wanted, can_match", [
    ("", True), ("Run", True), ("mscorlib", True), ("app.dll", True), ({"method": "Run"}, True),
    ({"module": "corlib"}, True), ({"module": "MSCORLIB", "method": "Run"}, True),
    ({"compilation": "ngen"}, True), ({"module": "app"}, False), ({"compilation": "jit"}, False),
    ({"module": "corlib", "compilation": "jit"}, False),
    ({"module": "app", "type": "App.Main"}, False)])
async def test_a_filter_that_no_left_out_method_can_match_gets_a_whole_answer(
        rig, wanted, can_match):
    rig.map = code_map(method("Run", 0x10000), modules=(APP, IMAGE))
    for _ in range(2):
        body = await rig.ok("jit_snapshot", pid=7, filter=wanted, limit=1)
        assert body["coverage"]["limits"] == (["ngen_not_listed"] if can_match else [])
        assert body["summary"]["ngen_not_listed"] == 1
    # an image without a readable name can be that of any module
    rig.map = code_map(method("Run", 0x10000), modules=(APP, {**IMAGE, "name": None}))
    can_match = wanted in ("", "Run", "mscorlib") or "jit" not in str(wanted)
    for ngen in ([], ["on"]):                   # "None" is no name
        body = await rig.ok("jit_snapshot", pid=7, filter=wanted, limit=1, ngen=ngen)
        assert body["coverage"]["limits"] == (["ngen_not_listed"] if can_match else [])
        assert ("(name not readable)" in str(body.get("warnings"))) is can_match
    # one kind of gap does not hide another one
    rig.map, rig.holes = code_map(method("Run", 0x10000), modules=(APP, IMAGE), complete=False), 1
    body = await rig.ok("jit_snapshot", pid=7, filter=wanted)
    assert "unreadable_memory" in body["coverage"]["limits"]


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
        # and that inside moves in steps, too: these are taken faster than any real ones
        say(rig.snapshots / f"{taken[-1]}.jit", time=1_700_000_000 + number)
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
    # with the one that it offers to be compared with
    assert {path.name for path in rig.snapshots.iterdir()} == {
        *foreign, f"{last}.jit", f"{taken[5]}.jit"}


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


@pytest.mark.parametrize("wanted, is_told", [
    ("Acme", True), ({"method": "Click"}, True), ({"type": "Acme"}, True),
    ({"token": "0x06"}, False), ({"signature": "Click("}, True),
    ({"module": "app", "method": "Click"}, True),
    ({"module": "lib"}, False), ({"module": "lib", "method": "Click"}, False), ("0x20000", False),
    ({"compilation": "jit"}, False), ("", False)])
async def test_a_row_without_a_name_is_not_dropped_in_silence(rig, wanted, is_told):
    """A page was refused, so the method that the filter looks for is there with null."""
    known = method("Click", 0x20000, token=0x06000002, type="Acme.Form")
    run, nameless = method("Run", 0x10000), {**known, "type": None, "name": None, "rest": None}
    before = await rig.take(run)
    rig.map, rig.holes = code_map(run, nameless), 1
    now = await rig.ok("jit_diff", pid=7, before=before, filter=wanted)
    stored = await rig.ok("jit_diff", before=before, after=now["summary"]["after"], filter=wanted)
    for body in (now, stored):
        told = str(body["warnings"])
        assert "1 of the changes have null" in told
        assert "no change matches" not in told or not is_told
        assert body["coverage"]["limits"] == (["names_missing"] if is_told else [])
        assert body["coverage"]["status"] == ("partial" if is_told else "complete")
        assert ("1 row(s) are left out" in told) is is_told
        assert not (is_told and items(body)) and body["summary"]["new"] == 1
    assert now["next"]["again"]["args"]["before"] == before and "again" not in stored.get("next", {})
    if is_told:
        for action in ("jit_snapshot", "export_symbols"):
            body = await rig.ok(action, pid=7, filter=wanted)
            assert body["coverage"]["limits"] == ["names_missing"], action
            assert "1 row(s) are left out" in str(body["warnings"])
            assert "no compiled method matches" not in str(body["warnings"])
    rig.map, rig.holes = code_map(run, known), 0
    body = await rig.ok("jit_diff", pid=7, before=before, filter=wanted)
    assert body["coverage"]["status"] == "complete" and "have null" not in str(body.get("warnings"))


async def test_null_is_a_gap_only_where_there_is_a_name(rig):
    run = method("Run", 0x10000)
    before = await rig.take(run)
    made = {**dict.fromkeys(APP), "id": "0x400", "assembly": "0x901"}
    stub = method("Stub", 0x20000, type=None, rest="", token=0x06000000, module="0x400")
    rig.map = code_map(run, stub, modules=(APP, LIB, made))
    for wanted in ("", "Acme", {"type": "Acme"}, {"module": "nix"}):
        body = await rig.ok("jit_diff", pid=7, before=before, filter=wanted)
        assert body["coverage"]["status"] == "complete" and "null" not in str(body.get("warnings"))
    # the same, but of a module whose name was not read
    rig.map, rig.holes = code_map(run, {**stub, "module": "0x200"},
                                  modules=(APP, {**LIB, "name": None})), 1
    body = await rig.ok("jit_diff", pid=7, before=before, filter={"module": "lib"})
    assert body["coverage"]["limits"] == ["names_missing"] and "no module has" not in str(body)


async def test_what_the_answer_names_is_not_swept_away(rig, monkeypatch):
    monkeypatch.setattr(_jit._Store, "KEEP", 2)
    run = method("Run", 0x10000)
    before = await rig.take(run)
    say(rig.snapshots / f"{before}.jit", time=1_600_000_000)
    await rig.take(run)
    rig.map = code_map(run, *(method(f"M{n}", 0x20000 + n * 0x100, token=0x06000010 + n)
                              for n in range(3)))
    first = await rig.ok("jit_diff", pid=7, before=before, limit=2)
    assert {path.stem for path in rig.snapshots.glob("*.jit")} == {before, first["summary"]["after"]}
    rest = await rig.ok("jit_diff", pid=7, before=before, limit=2,
                        cursor=first["summary"]["next_cursor"])
    assert "look_age_s" in rest["data"] and len(items(first) + items(rest)) == 3
    # also not the one that a snapshot offers to compare with, however large it is
    monkeypatch.setattr(_jit._Store, "MAX_BYTES", 10)
    step = (await rig.ok("jit_snapshot", pid=7))["next"]["jit_diff"]["args"]
    assert await rig.ok("jit_diff", before=step["before"], after=step["after"])


async def test_a_module_that_the_filter_does_not_find(rig):
    """The filter compares names of files. "Nothing was compiled" would be wrong for an
    assembly that is called otherwise."""
    before = await rig.take(method("Run", 0x10000), modules=(APP, LIB))
    rig.map = code_map(method("Run", 0x10000), method("New", 0x20000, token=0x06000002))

    async def said(wanted: Any) -> list[bool]:
        bodies = [await rig.ok("jit_snapshot", pid=7, filter=wanted),
                  await rig.ok("jit_diff", pid=7, before=before, filter=wanted)]
        return ["in its file name" in str(body.get("warnings")) for body in bodies]

    for name in ("My.Assembly", "nix"):
        assert await said({"module": name}) == [True, True]
        assert await said({"module": name, "method": "Run"}) == [True, True]
        body = await rig.call("export_symbols", pid=7, filter={"module": name})
        assert body["error"]["kind"] == "not_found" and "in its file name" in body["error"]["hint"]
    # of the last one nothing has run, which is an answer
    for wanted in ("", "nix", {"module": "app"}, {"module": "APP.dll", "method": "Else"},
                   {"module": "lib.dll"}):
        assert await said(wanted) == [False, False]


@pytest.mark.parametrize("action", ["jit_snapshot", "jit_diff"])
async def test_a_kept_look_does_not_keep_the_snapshots(rig, monkeypatch, action):
    """One with all NGEN images takes more than 100 MB, and a look is kept for minutes."""
    made: list[weakref.ref] = []
    prepare = _jit.Snapshot.__post_init__

    def noting(self) -> None:
        made.append(weakref.ref(self))
        prepare(self)

    monkeypatch.setattr(_jit.Snapshot, "__post_init__", noting)
    before = await rig.take(method("Run", 0x10000))
    rig.map = code_map(*(method(f"M{n}", 0x20000 + n * 0x100, token=0x06000010 + n)
                         for n in range(5)))
    args = {"before": before} if action == "jit_diff" else {}
    first = await rig.ok(action, pid=7, limit=2, **args)
    until = time.monotonic() + 5       # the thread that made one may hold it a moment longer
    while alive := sum(one() is not None for one in made):
        assert time.monotonic() < until, f"{alive} of {len(made)} are kept"
        await asyncio.sleep(0.01)
        gc.collect()
    assert made
    # and all the same the next page is of this look
    rig.map = code_map(method("Other", 0x90000))
    rest = await rig.ok(action, pid=7, limit=9, cursor=first["summary"]["next_cursor"], **args)
    assert "look_age_s" in rest["data"]
    assert {row["method"] for row in items(first) + items(rest)} >= {f"M{n}" for n in range(5)}


async def test_which_one_is_the_later_one(rig):
    """A dump shows the moment when it was written, not when it was looked at."""
    one = await rig.take(method("Run", 0x10000))
    two = await rig.take(method("Run", 0x10000), method("Late", 0x20000, token=0x06000002))
    files = [rig.snapshots / f"{name}.jit" for name in (one, two)]
    for sources, later, order in (
            (("live", "live"), 60, "right"), (("live", "live"), 0.04, "right"),
            (("live", "live"), -60, "wrong"), (("live", "live"), -0.04, "wrong"),
            (("dump", "dump"), 0, "right"), (("dump", "dump"), -1, "wrong"),
            # a dump has the time of another PC, and no fractions of a second
            (("live", "dump"), -0.9, "right"), (("dump", "live"), -60, "maybe wrong")):
        say(files[0], moment=1_700_000_000, source=sources[0])
        say(files[1], moment=1_700_000_000 + later, source=sources[1])
        if order == "wrong":
            body = await rig.call("jit_diff", before=one, after=two)
            assert body["error"]["kind"] == "bad_arg", (sources, later)
            assert f"before='{two}', after='{one}'" in body["error"]["hint"]
            assert changes(await rig.ok("jit_diff", before=two, after=one)) == [("gone", "Late")]
            continue
        body = await rig.ok("jit_diff", before=one, after=two)
        assert changes(body) == [("new", "Late")]
        assert body["summary"]["seconds"] == round(later, 1)
        assert ("swapped" in str(body.get("warnings"))) is (order == "maybe wrong")
    say(files[1], moment=0)
    body = await rig.ok("jit_diff", before=one, after=two)
    warning, = body["warnings"]
    assert body["summary"]["seconds"] is None and "not checked that before= is" in warning


async def test_a_restart_and_a_dead_process_do_not_matter(rig, monkeypatch, tmp_path):
    one = await rig.take(method("Run", 0x10000))
    two = await rig.take(method("Run", 0x10000), method("Late", 0x20000, token=0x06000002))
    await rig.close()
    later = Verbs(tmp_path / "artifacts")                    # no machine is connected
    assert changes(await later.ok("jit_diff", before=one, after=two)) == [("new", "Late")]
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
    assert items(await rig.between(await rig.take(generic[0]), nameless)) == []
    other = await rig.take(method("Else", 0x10000, desc=0x7000))
    assert changes(await rig.between(await rig.take(generic[0]), other)) == [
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
        body = await rig.between(before, after)
        assert items(body) == [] and body["summary"]["same"] == 3


async def test_what_was_not_compared_is_told(rig):
    """What one of the two does not say is no difference, but no proof of the opposite."""
    run = method("Run", 0x10000)
    made = {**dict.fromkeys(APP), "id": "0x400", "assembly": "0x901"}
    emitted = method("Emitted", 0x50000, token=0x06000009, module="0x400")

    async def compared(before: list[dict], after: list[dict], **about: Any) -> tuple[dict, str]:
        """The answer in both orders: it has to be the same."""
        one = await rig.take(*before)
        two = await rig.take(*after, **about)
        bodies = [await rig.between(*ids, limit=100) for ids in ((one, two), (two, one))]
        assert [items(body) for body in bodies] == [[], []]
        texts = [str(body.get("warnings", "")) for body in bodies]
        assert all(body["summary"]["same"] == len(before) for body in bodies)
        assert bodies[0]["coverage"] == bodies[1]["coverage"]
        # another look now helps only where the later one lacks it
        assert ["Two new" in text for text in texts] == [False, True] or not texts[0]
        return bodies[0]["coverage"], texts[0]

    whole = {"scope": "enumeration", "status": "complete", "limits": []}
    lacking = {**whole, "status": "partial", "limits": ["not_compared"]}
    assert await compared([run], [run]) == (whole, "")
    # another build can lie at the same place
    coverage, text = await compared([run], [run], modules=({**APP, "mvid": None}, LIB))
    assert coverage == lacking and "loaded again" in text and '"app.dll"' in text
    # its name is the target's own
    bad = {**APP, "name": '{0.x}{} "call\nthis"'}
    ids = [await rig.take(run, modules=(one, LIB)) for one in (bad, {**bad, "mvid": None})]
    warning, = (await rig.between(*ids))["warnings"]
    assert '"{0.x}{} ?call?this?"' in warning
    coverage, text = await compared([run], [{**run, "module": None}])
    assert coverage == lacking and "of 1 method(s) the module could not be read" in text
    # no method is of the module that was not compared
    assert (await compared([run], [run], modules=(APP, {**LIB, "mvid": None})))[0] == whole
    # what a program builds itself has no identity, which is another thing than one that was not read
    # (PowerShell always has such a module)
    for row, holes, coverage in ((made, 0, whole), (made, 1, whole), ({"id": "0x400"}, 0, lacking),
                                 ({**made, "metadata": "0x7ff820005000"}, 1, lacking)):
        ids = [await rig.take(run, emitted, modules=(APP, row), holes=holes) for _ in range(2)]
        assert (await rig.between(*ids))["coverage"] == coverage, row


async def test_where_calls_go_is_not_guessed(rig):
    """A method can have several pieces of code, and which one is used may not have been read."""
    second = ((0x20000, 4),)
    hot = {start: method("Hot", 0x10000, more=second, current=start) for start in (0x10000, 0x20000)}
    cold, unread = method("Hot", 0x10000), method("Hot", 0x10000, more=second, current=None)

    async def said(before: dict, after: dict, **first: Any) -> tuple[list, list[str]]:
        body = await rig.ok("jit_diff", before=await rig.take(before, **first),
                            after=await rig.take(after))
        return [(row["change"], row.get("reason"), row["native_start"], row.get("from_start"))
                for row in items(body)], body["coverage"]["limits"]

    assert await said(cold, hot[0x20000]) == ([("moved", None, "0x20000", "0x10000")], [])
    assert await said(cold, hot[0x10000]) == ([("added", None, "0x20000", None)], [])
    assert await said(cold, unread) == ([("added", "calls_unknown", "0x20000", None)],
                                        ["not_compared"])
    assert await said(unread, hot[0x20000]) == ([], ["not_compared"])
    # code that was not there before is used now: so it moved, from wherever that was
    third = method("Hot", 0x10000, more=(*second, (0x30000, 8)), current=0x30000)
    assert await said(unread, third) == ([("moved", None, "0x30000", None)], [])
    # the only piece that was seen need not be the one that is used
    alone = method("Hot", 0x10000, current=None)
    assert await said(alone, hot[0x20000]) == ([("moved", None, "0x20000", "0x10000")], [])
    changed, limits = await said(alone, hot[0x20000], complete=False, holes=1)
    assert changed == [("maybe_added", None, "0x20000", None)]
    assert limits == ["before_incomplete", "not_compared"]
    rig.map, rig.holes = code_map(alone, complete=False), 1
    assert [row["current"] for row in items(await rig.ok("jit_snapshot", pid=7))] == [None]


async def test_a_module_built_in_place_of_an_unread_one(rig):
    """The method of the new module is new, also if nobody knows of what module the old was."""
    before = await rig.take({**method(None, 0x20000, module=None), "desc": "0x7000"})
    after = await rig.take({**method("Do", 0x20000, module="0x200"), "desc": "0x7000"},
                           modules=(APP, {**LIB, "mvid": "dd"}))
    assert [row["change"] for row in items(await rig.ok("jit_diff", before=before, after=after))
            ] == ["new", "gone", "module_loaded", "module_unloaded"]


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
    body = await rig.between(without, with_lib)
    assert [(row["change"], row.get("reason")) for row in items(body)] == [
        ("new", "module_loaded"), ("module_loaded", None)]
    body = await rig.between(with_lib, replaced)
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
        body = await rig.between(before, after)
        assert {row["change"] for row in items(body)} <= expected
        assert {"maybe_new", "maybe_gone"} & expected <= {row["change"] for row in items(body)}
        assert all(row["reason"] is None for row in items(body)
                   if row["change"].startswith("maybe"))
        assert body["coverage"]["status"] == "partial"
        assert sorted(body["coverage"]["limits"]) == sorted(limits)
        # what is certain, and what to do
        told = str(body["warnings"])
        assert ("has code now" in told and "start the program again" in told) is (
            "before_incomplete" in limits)
        assert ("may still have its code" in told) is ("after_incomplete" in limits)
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
    for runtime in (FRAMEWORK, {**CORE, "version": "10.0.13"}, {**CORE, "base": "0x7ff900000000"},
                    {**CORE, "base": "0x7ff900000000", "version": None}):
        await rig.close()
        _fake_host.configure(rig.ctx.clr._settings.helper_dir, runtimes=[runtime])
        assert "two .NET runtimes" in await rig.refused("bad_arg", "jit_diff", before=before, pid=7)


async def test_what_is_not_known_makes_no_other_process(rig):
    """The version of .NET is on a page that may be refused, and a dump lacks some facts."""
    known = await rig.take(method("Run", 0x10000))
    await rig.close()
    _fake_host.configure(rig.ctx.clr._settings.helper_dir, runtimes=[{**CORE, "version": None}])
    now = await rig.ok("jit_diff", before=known, pid=7)
    unread = now["summary"]["after"]
    both = [await rig.between(*ids) for ids in ((known, unread), (unread, known),
                                                (unread, await rig.take(method("Run", 0x10000))))]
    for body in (now, *both):
        assert items(body) == [] and body["summary"]["same"] == 1
        assert body["coverage"]["status"] == "complete"
        warning, = body["warnings"]
        assert "version of .NET could not be read" in warning
    # and each is offered for a comparison with the other
    store = _jit._Store(rig.ctx)
    for name in (known, unread):
        assert {known, unread} <= set(store.of_process(store.load("", name).about))

    files = {name: rig.snapshots / f"{name}.jit" for name in (known, unread)}
    say(files[known], runtime=CORE)
    say(files[unread], runtime=CORE, source="dump", machine="")
    warning, = (await rig.between(known, unread))["warnings"]
    assert "same machine is not known" in warning
    # without these nothing tells that it is the same process
    for told, reason in (({"pid": 0}, "of which process"), ({"created": 0}, "not known when"),
                         ({"runtime": {**CORE, "base": None}}, "where their .NET runtime lies")):
        say(files[unread], **{"pid": 7, "created": 70, "runtime": CORE, **told})
        for ids in ((known, unread), (unread, known)):
            assert reason in await rig.refused("bad_arg", "jit_diff", before=ids[0], after=ids[1])
    say(files[unread], pid=0)
    assert "nobody knows whether that is 7" in await rig.refused(
        "bad_arg", "jit_diff", before=known, after=unread, pid=7)
    # two looks at one dump are of one process, whatever it does not say
    for file in files.values():
        say(file, pid=0, created=0, machine="", moment=0, source="dump",
            dump_key=["a.dmp", "1", "2"], runtime={**CORE, "version": None})
    body = await rig.ok("jit_diff", before=known, after=unread)
    assert body["summary"]["same"] == 1 and "warnings" not in body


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
    ("App", "Same"), ("App", "Same"), ("App", "Same_20000"), ("<script>", "</script>"),
    ("_", "_3App"), ("_Z3runv", "x"), ("", "_Z3runv"), ("App", "run__Fi"), ("App", "Same_"),
    ("App", "Same__"), ("App.<>c", "<Main>g__Fill|0_0"), ("$s4mainAAyyF", "x")]


def exported(rig, body: dict, others: int = 0) -> tuple[list[pe.PeImage], list[dict[str, str]]]:
    folder, = {(rig.exports.parent.parent / row["path"]).parent for row in items(body)}
    assert len(list(rig.exports.iterdir())) == 1 + others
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
        assert re.fullmatch(r"[A-Za-z][A-Za-z0-9_.$]{0,240}", row["symbol"]), row["symbol"]
        assert "__" not in row["symbol"], "IDA would take the file for one of GNU C++"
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
    assert image.read_va(0x10010 + 40, 4) == b"\xee" * 4, "what the process has there"
    assert body["summary"]["code_bytes"] == 40 + 40 + 0x2100 + 24


def assert_like(memory: Memory, image: pe.PeImage, free: bool = True) -> None:
    """Wherever the image has something, it is what the process has there, or the process has
    nothing there."""
    for section in image.sections:
        start = image.image_base + section.va
        assert start % PAGE == 0
        size = section.vsize
        for at in range(start, start + size, PAGE):
            have = image.read_va(at, min(PAGE, start + size - at))
            if section.name == ".edata":
                assert not free or at not in memory.pages, hex(at)
            else:
                assert have == memory.at(at, PAGE), hex(at)
    assert not free or image.image_base not in memory.pages, "the header"


@pytest.mark.parametrize("runtime", [CORE, {**CORE, "arch": "x86"}])
async def test_an_image_has_what_the_process_has_or_nothing(rig, runtime):
    """Also at addresses of what was not asked for: somebody may follow a call there."""
    _fake_host.configure(rig.ctx.clr._settings.helper_dir, runtimes=[runtime])
    base = 0x7100000
    rig.map = code_map(
        method("Run", base + 0x10), method("Beside", base + 0x100, token=0x06000002),
        method("Behind", base + 0x1000, token=0x06000003),
        method("Far", base + 0x5000, token=0x06000004),
        method("FarBeside", base + 0x5F00, token=0x06000005, size=0x300))
    # the places next to the code, where the header and the symbols would go first
    rig.more = [(base + 0x7000, b"stub"), (base + 0x8000, b"data"), (base - 0x10000, b"heap")]
    body = await rig.ok("export_symbols", pid=7, filter="Main.Run")
    (image,), rows = exported(rig, body)
    assert [row["symbol"] for row in rows] == ["App.Main.Run"]
    assert_like(rig.memory(), image)
    assert image.read_va(base + 0x100, 32) == content(hex(base + 0x100), 32)
    assert [s.va + image.image_base for s in image.sections
            if s.name != ".edata"] == [base]
    assert "warnings" not in body and body["coverage"]["status"] == "complete"
    (image,), _ = exported(rig, await rig.ok("export_symbols", pid=7), 1)
    assert_like(rig.memory(), image)


async def test_code_in_several_images(rig, monkeypatch):
    monkeypatch.setattr(_jit, "_MAX_NAMES", 10)
    # most pages end in the middle of one, the first time that one does not is after eight
    rig.map = code_map(*(method(f"M{n}", 0x7100000 + n * 0x600, token=0x06000001 + n, size=0x500)
                         for n in range(24)), method("Far", 0x7FF000000000, token=0x06000100))
    body = await rig.ok("export_symbols", pid=7)
    images, rows = exported(rig, body)
    files = [row for row in items(body) if row["format"] == "pe"]
    count = body["summary"]["images"]
    assert count == len(images) == len(files) == 4
    assert f"in {count} images" in body["warnings"][0] and "column image" in body["warnings"][0]
    seen: set[int] = set()
    for file, image in zip(files, images):
        assert_like(rig.memory(), image)
        there = {at for s in image.sections for at in range(
            image.image_base + s.va,
            image.image_base + s.va + s.vsize, PAGE)}
        assert not there & seen, "an address is in one image only"
        seen |= there
        mine = [row for row in rows if f"/{row['image']}" in file["path"]]
        assert len(mine) == file["symbols"] == len(image.exports) <= 8
        assert all(int(file["first"], 16) <= int(row["address"], 16) <= int(file["last"], 16)
                   for row in mine)
        for row in rows:
            address, size = int(row["address"], 16), int(row["size"])
            assert image.read_va(address, size) == (
                content(row["address"], size) if row in mine else b""), (row["symbol"], file)
    assert len(rows) == 25 == body["summary"]["exported"]
    # each of them can be opened, under its own name
    steps = {key: step["args"] for key, step in body["next"].items()}
    for tool in ("ida", "ghidra", "ghidra_functions"):
        mine = [steps[f"{tool}_{n}" if n else tool] for n in range(count)]
        assert len({args["name"] for args in mine}) == count
        assert all(re.fullmatch(r"[A-Za-z0-9_.\-]{1,64}", args["name"]) for args in mine)
        if tool != "ghidra_functions":
            assert [args["path"] for args in mine] == [file["path"] for file in files]
    monkeypatch.setattr(_jit, "_MAX_NAMES", 1)
    body = await rig.ok("export_symbols", pid=7)
    assert body["summary"]["images"] > 9 and len(body["next"]) == 3 * 8
    assert "the first 8" in body["warnings"][0]


async def test_code_that_is_scattered_too_far(rig, monkeypatch):
    monkeypatch.setattr(_jit, "_MAX_IMAGES", 3)
    code = [method(f"M{n}", 0x100000000 * (n + 1), token=0x06000001 + n) for n in range(4)]
    rig.map = code_map(*code[:3])
    assert (await rig.ok("export_symbols", pid=7))["summary"]["images"] == 3
    rig.map = code_map(*code)
    assert "far apart" in await rig.refused("too_wide", "export_symbols", pid=7)
    assert len(list(rig.exports.iterdir())) == 1


async def test_no_time_for_what_lies_around(rig, monkeypatch):
    monkeypatch.setattr(_jit._Memory, "_goes_on", lambda _: False)
    body = await rig.ok("export_symbols", pid=7)
    assert body["coverage"]["limits"] == ["timeout"] and body["summary"]["exported"] == 1
    assert "on 1 page(s)" in body["warnings"][0] and "surely free" in body["warnings"][1]


@pytest.mark.parametrize("late", ["code", "around"])
async def test_the_longest_export_is_not_to_be_longer(rig, monkeypatch, late):
    """The time is up while the methods are read, or what lies around them."""
    if late == "code":
        rig.map, rig.per_read = code_map(method("Run", 0x10000), method("Go", 0x20000)), 0
    else:
        monkeypatch.setattr(_jit._Memory, "_goes_on", lambda _: False)
    for seconds in (0, 55):
        body = await rig.call("export_symbols", pid=7, timeout_s=seconds)
        told = str(body.get("warnings") or body["error"])
        assert "the time was up" in told, body
        assert ("raise timeout_s" in told) is (not seconds)
        assert ("no call can have more" in told) is bool(seconds)


def bomb(size: int, start: bytes = b"") -> str:
    return packed(start + bytes(size))


@pytest.mark.parametrize("op", ["jit_map", "jit_read", "jit_pages"])
async def test_what_a_helper_packs_does_not_become_endless(rig, monkeypatch, op):
    """Code of the target may run in the helper: 16 MB of it could be 16 GB here."""
    call, taken = ClrSession.call, []
    inflate = zlib.decompressobj

    class Watched:
        def __init__(self) -> None:
            self.real = inflate()

        def decompress(self, data: bytes, most: int) -> bytes:
            taken.append(len(out := self.real.decompress(data, most)))
            return out

        @property
        def eof(self) -> bool:
            return self.real.eof

    async def packs(session, asked, args, **kw):
        result = await call(session, asked, args, **kw)
        if asked == op:
            result["data"] = {**result["data"], "packed": bomb(50 << 20)}
        return result

    monkeypatch.setattr(ClrSession, "call", packs)
    monkeypatch.setattr(_jit.zlib, "decompressobj", Watched)
    monkeypatch.setattr(_jit._Store, "MAX_TABLE", 1 << 20)
    body = await rig.call("export_symbols", pid=7)
    assert (body["ok"], body["error"]["kind"]) == (False, "clr_helper_failed"), body
    assert max(taken) <= 1 << 20


async def test_a_table_with_too_many_rows_is_not_read(rig, monkeypatch):
    monkeypatch.setattr(_jit, "_MAX_LISTS", 1000)
    rig.map["packed"] = packed(b"[" + b"[]," * 2000 + b"[]]")
    body = await rig.call("jit_snapshot", pid=7)
    assert (body["ok"], body["error"]["kind"]) == (False, "clr_helper_failed"), body


async def test_images_share_a_page_when_there_is_no_other_way(rig, monkeypatch):
    monkeypatch.setattr(_jit, "_MAX_NAMES", 4)
    rig.map = code_map(*(method(f"M{n}", 0x7100000 + n * 0x40, token=0x06000001 + n)
                         for n in range(10)))
    images, rows = exported(rig, await rig.ok("export_symbols", pid=7))
    assert [len(image.exports) for image in images] == [4, 4, 2]
    for image in images:
        assert_like(rig.memory(), image)
        for row in rows:
            assert image.read_va(int(row["address"], 16), 32) == content(row["address"], 32)


async def test_what_lies_around_the_methods_cannot_be_read(rig):
    rig.map = code_map(method("Run", 0x7100010), method("Do", 0x7104010, token=0x06000002))
    rig.torn = {0x7104000}
    body = await rig.ok("export_symbols", pid=7)
    assert "on 1 page(s)" in body["warnings"][0] and "cc" in body["warnings"][0]
    (image,), _ = exported(rig, body)
    assert image.read_va(0x7100000, 0x10) == b"\xee" * 0x10
    assert image.read_va(0x7104000, 0x10) == b"\xcc" * 0x10
    assert image.read_va(0x7104010, 32) == content("0x7104010", 32)
    # the time is up when the methods are there and nothing else
    rig.no_pages = True
    body = await rig.ok("export_symbols", pid=7)
    assert body["summary"]["exported"] == 2 and body["coverage"]["limits"] == ["timeout"]
    told = " ".join(body["warnings"])
    assert "on 2 page(s)" in told and "code_0.pe the header" in told
    assert "methods are whole" in told and "methods are missing" not in told
    (image,), _ = exported(rig, body, 1)
    assert image.read_va(0x7100010, 32) == content("0x7100010", 32)
    assert not {at for at in rig.memory().pages if image.image_base <= at < image.image_base + PAGE}


async def test_scattered_code_saves_sections_only_with_memory_of_the_process(rig, monkeypatch):
    monkeypatch.setattr(_jit, "_MAX_SECTIONS", 4)
    rig.map = code_map(*(method(f"M{n}", 0x7100000 + n * 0x3000, token=0x06000001 + n)
                         for n in range(9)))
    rig.more = [(0x7100000 + n * 0x3000 + at, b"data") for n in range(5) for at in (0x1000, 0x2000)]
    rig.more += [(0x7100000 + 6 * 0x3000 + 0x1000, b"half of the gap")]
    images, rows = exported(rig, await rig.ok("export_symbols", pid=7))
    assert [len(image.sections) - 1 for image in images] == [4]
    rig.more = rig.more[:4]
    images, rows = exported(rig, await rig.ok("export_symbols", pid=7), 1)
    assert [len(image.sections) - 1 for image in images] == [4, 3]
    for image in images:
        assert_like(rig.memory(), image)
    assert len(rows) == 9 == sum(len(image.exports) for image in images)


async def test_the_filter_chooses_the_methods(rig):
    rig.map = code_map(method("Run", 0x10000),
                       method("Do", 0x20000, token=0x06000002, module="0x200"))
    body = await rig.ok("export_symbols", pid=7, filter={"module": "lib"})
    assert [row["symbol"] for row in exported(rig, body)[1]] == ["App.Main.Do"]
    assert [args for op, args in rig.asked if op == "jit_read"] == [
        {"runtime": 0, "bodies": [["0x20000", "0x5020"]]}]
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


async def planned(parts: list[_jit.Part], memory: Memory, x64: bool = True) -> list[_jit.Plan]:
    async def ask(op, args, runtime):
        return SimpleNamespace(data=memory.say(args))

    look = SimpleNamespace(ask=ask, left=60, limits={}, read_mb=256, warnings=[], action="x")
    plans = await _jit._plan(look, SimpleNamespace(runtime={"index": 0}),
                             SimpleNamespace(bodies=[], modules={}), parts, x64)
    assert not look.warnings
    return plans


async def test_images_keep_to_the_limits_of_the_format(monkeypatch):
    monkeypatch.setattr(_jit, "_MAX_IMAGES", 1000)
    pick = random.Random(11)
    for trial in range(30):
        spread = pick.choice((1 << 16, 1 << 24, 1 << 33))
        at, parts, memory = 0x7E0000000000, [], Memory()
        for number in range(pick.randrange(1, 900)):
            if pick.random() < 0.3:
                gap = pick.randrange(1, spread)
                if gap < 1 << 18 and pick.random() < 0.8:
                    memory.put(at, b"\xdd" * gap)
                at += gap
            else:
                at += pick.randrange(1, 300)
            code = pick.randbytes(pick.randrange(1, 200))
            parts.append(_jit.Part(at, code, f"m_{number}", {}))
            memory.put(at, code)
            at += len(code)
        plans = await planned(parts, memory)
        assert [part for plan in plans for part in plan.parts] == parts
        for plan in plans:
            image = _jit.build_image(plan, x64=True)
            read = pe.parse(image.data)
            assert len(read.sections) <= 91 and len({s.name for s in read.sections}) == len(
                read.sections)
            assert_like(memory, read)
            assert max(s.va + s.vsize for s in read.sections) < 0x7FFFF000
            assert len(image.data) < _jit._MAX_FILL + sum(
                len(p.code) + 0x3000 for p in plan.parts)
            assert {e["name"] for e in read.exports} == {p.symbol for p in plan.parts}
            for part in pick.sample(plan.parts, min(20, len(plan.parts))):
                assert read.read_va(part.address, len(part.code)) == part.code
                assert image.data[image.offset(part.address):][:len(part.code)] == part.code


@pytest.mark.parametrize("address", [0xFFFF0000 - PAGE, 0x10000])
async def test_an_image_at_the_ends_of_a_32_bit_address_space(address):
    memory = Memory()
    memory.put(address, b"\x90" * 64)
    plan, = await planned([_jit.Part(address, b"\x90" * 64, "m_a", {})], memory, x64=False)
    read = pe.parse(_jit.build_image(plan, x64=False).data)
    assert read.read_va(address, 64) == b"\x90" * 64
    assert [e["name"] for e in read.exports] == ["m_a"]
    assert_like(memory, read)


async def test_no_room_for_the_symbols(rig):
    """A process with 32 bits can be so full that nothing is left near the code."""
    look = SimpleNamespace(read_mb=256, left=60, limits={}, action="export_symbols")
    plan = _jit.Plan([_jit.Part(0x20000, b"x", "m_a", {})], [(0x20000, 0x21000)], {})

    async def ask(*_, **__):
        return SimpleNamespace(data={"free": None})

    look.ask = ask
    memory = _jit._Memory(look, SimpleNamespace(runtime={"index": 0}))
    with pytest.raises(Refused, match="no room"):
        await _jit._find_places(memory, plan, [(0, 0x20000), (0x21000, 1 << 32)], x64=False)
    assert await _jit._find_places(memory, plan, [(0x10000, 0x20000)], x64=False) is False
    assert (plan.base, plan.table) == (0, 0x21000)


async def test_a_large_export_takes_seconds():
    parts = [_jit.Part(0x7FF000000000 + n * 256, b"\xc3" * 200, f"App.K{n}.M", {})
             for n in range(130_000)]
    memory = Memory()
    for part in parts:
        memory.put(part.address, part.code)
    started = time.process_time()          # that of the processor: others may be busy, too
    plans = await planned(parts, memory)
    assert [len(plan.parts) for plan in plans] == [60_000, 60_000, 10_000]
    for plan in plans:
        _jit.build_image(plan, x64=True)
    assert time.process_time() - started < 20
