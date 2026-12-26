"""The real helper behind the real bridge, on real .NET programs of this PC.

``test_clr_real.py`` looks at the tool; here it is ``pry.clr`` alone, and every
row is compared with the manifest of the program, with the files it was built
from or with a second judge. ``scripts/build_clrhost.ps1`` and
``scripts/build_clr_fixture.ps1`` build what it needs. The first look at each
runtime fetches its debugging DLL from Microsoft's symbol server."""
from __future__ import annotations

import contextlib
import os
import random
import re
import struct
import subprocess
import sys
import time
from collections.abc import AsyncIterator, Iterator
from itertools import pairwise
from pathlib import Path
from typing import Any

import pytest

from pry.clr import ClrError, ClrSessions
from pry.clr.frames import FrameType, encode
from pry.clr.sessions import ClrSession
from pry.config import PryConfig

from . import _r2r
from ._fixture import (  # noqa: F401 — pytest finds the fixtures by name
    BUILD,
    VARIANTS,
    Target,
    ask_debugger,
    in_job,
    start_debugger,
    start_target,
    target,
)
from ._local_client import LocalClient

HELPERS = BUILD.parent
NO_WINDOW = 0x08000000
NOWHERE = "0x10"            # Windows maps nothing there

pytestmark = [
    pytest.mark.skipif(sys.platform != "win32", reason="Windows only"),
    *(pytest.mark.skipif(not (HELPERS / arch / "pry-clrhost.exe").is_file(),
                         reason=f"helper {arch} is not built: run scripts/build_clrhost.ps1")
      for arch in ("win-x64", "win-x86"))]


@pytest.fixture(scope="module")
def store(tmp_path_factory) -> Path:
    """One artifacts folder for all tests, so that each debugging DLL is fetched once."""
    return tmp_path_factory.mktemp("store")


@contextlib.asynccontextmanager
async def opened(store: Path, on: Target | Path, client: LocalClient | None = None,
                 ) -> AsyncIterator[ClrSession]:
    sessions = ClrSessions(PryConfig(), store)
    try:
        if isinstance(on, Path):
            yield await sessions.dump(on, timeout_s=50)
        else:
            yield await sessions.live(client or on.client, view="user", pid=on.pid, timeout_s=50)
    finally:
        await sessions.close_all()


async def ask(session: ClrSession, op: str, *, threads: bool = False,
              **args: Any) -> dict[str, Any]:
    """The data of an answer that has to be complete. A running program may need a
    second look: .NET 10 ends a thread of its own about 4 s after the start, and
    the stack that is being read goes with it."""
    result = await session.call(op, {"runtime": 0, **args}, timeout_s=50, threads=threads)
    if session.source == "live" and result["holes"] and not result["stop"]:
        result = await session.call(op, {"runtime": 0, **args}, timeout_s=50, threads=threads)
    assert (result["stop"], result["holes"]) == ("", 0), result
    return result["data"]


def still(on: Target, data: dict[str, Any]) -> dict[str, Any]:
    """Without the rows of threads that the runtime itself starts and ends."""
    ours = {t["os_tid"] for t in parked(on)}
    return {**data, "rows": [row for row in data["rows"] if row.get("tid") in {None, *ours}]}


async def is_there(on: Target, address: int) -> bool:
    try:
        return bool(await on.client.mem_read(on.pid, address, 1))
    except RuntimeError:
        return False


def parked(on: Target) -> list[dict[str, Any]]:
    return on.manifest["threads"]


# ------------------------------------------------ what the program says ----

async def test_the_runtime(target, store):
    async with opened(store, target) as session:
        assert (session.opened["stop"], session.opened["holes"]) == ("", 0)
        row, = session.runtimes
    said = target.manifest
    single = target.variant.endswith("-single")
    loaded = {m["base"]: m for m in await target.client.mem_modules(target.pid)}
    assert (row["flavor"], row["arch"], row["status"], row["single_file"]) == (
        said["runtime"], said["arch"], "ready", single)
    assert row["reason"] is None
    assert row["module"] == ("clr.dll" if said["runtime"] == "framework" else
                             "pry-clr-fixture.exe" if single else "coreclr.dll")
    assert loaded[int(row["base"], 16)]["name"].lower() == row["module"]
    if said["runtime"] == "core":            # 10.0.1626.57010 is 10.0.16
        major, minor, build, _ = map(int, row["version"].split("."))
        assert f"{major}.{minor}.{build // 100}" == said["runtime_version"]
    assert row["dac"]["origin"] in ("symbol_server", "cache", "target")
    kept, = (store / "clr" / "dac" / row["dac"]["sha256"]).iterdir()
    assert kept.name == row["dac"]["name"]


async def test_modules(target, store):
    async with opened(store, target) as session:
        rows = (await ask(session, "modules"))["rows"]
    loaded = {m["base"]: m for m in await target.client.mem_modules(target.pid)}
    core = target.manifest["runtime"] == "core"
    for row in rows:
        assert row["name"] and row["assembly"] and row["app_domain"] and row["size"], row
        assert row["dynamic"] is False and "truncated" not in row
        assert row["layout"] in (("mapped", "flat") if core else (None,))
        head = await target.client.mem_read(target.pid, int(row["metadata_va"], 16), 4)
        assert head == b"BSJB" and row["metadata_size"] > 100, row
        file = loaded.get(int(row["base"], 16))
        if file is not None:                 # Windows loaded it, so it says the same
            # native code made ahead of time lies in X.ni.dll
            assert row["name"].lower() == file["name"].lower().replace(".ni.", ".")
            assert (row["size"], row["in_memory"]) == (file["size"], False)
    if core and not target.variant.endswith("-single"):
        # the runtime maps some files by itself, which Windows does not list
        assert all((row["in_memory"] is False) == Path(row["assembly"]).is_file() for row in rows)
    main, = [row for row in rows if row["name"] == target.manifest["module"]]
    assert Path(main["pdb"]).name == "pry-clr-fixture.pdb"
    hidden, = [row for row in rows if row["name"].startswith(target.manifest["memory_assembly"])]
    if target.variant.endswith("-single"):   # its own assemblies look the same as hidden ones
        assert (main["in_memory"], hidden["in_memory"]) == (None, None)
    else:
        assert (main["in_memory"], hidden["in_memory"]) == (False, True)


async def test_methods(target, store):
    said = parked(target)
    runtime_code = next(m["base"] + 0x1800 for m in await target.client.mem_modules(target.pid)
                        if m["name"].lower() == "ntdll.dll")
    asked = [hex(runtime_code), *(t["code_address"] for t in said), NOWHERE]
    async with opened(store, target) as session:
        rows = (await ask(session, "method_at", addresses=asked))["rows"]
        assert [row["address"] for row in rows] == asked
        for row in (rows[0], rows[-1]):
            assert row["status"] == "not_managed"
            assert all(value is None for key, value in row.items() if key not in ("address", "status"))
        for thread, row in zip(said, rows[1:-1], strict=True):
            assert (row["status"], row["module"]) == ("method", target.manifest["module"])
            assert f"{row['type']}.{row['method']}" == thread["method"]
            assert row["signature"].startswith(thread["method"] + "(")
            assert int(row["native_start"], 16) + row["offset"] == int(row["address"], 16)
            assert 0 < row["offset"] < row["native_size"] and row["compilation"] == "jit"
            assert row["il_offset"] is not None and row["token"].startswith("0x06")
        assert len({row["token"] for row in rows[1:-1]}) == len(said)

        # where there is nothing at all, and the runtime has no code either, no method can be:
        # that its memory is refused is no gap, and says nothing about its neighbours
        nothing = [at for at in range(0x7FFF0000, 0x7FFE0000, -0x1000)
                   if not await is_there(target, at)][0]
        asked = [asked[0], hex(nothing), asked[1]]
        result = await session.call("method_at", {"runtime": 0, "addresses": asked}, timeout_s=50)
        assert [row["status"] for row in result["data"]["rows"]] == ["not_managed", "not_managed", "method"]
        assert (result["stop"], result["holes"], result["gaps"]) == ("", 0, {})


async def image_of(on: Target, base: int, size: int) -> bytes:
    """A module as it is in memory; what cannot be read is zero."""
    memory, step = bytearray(size), 1 << 20
    for at in range(0, size, step):
        wanted = min(step, size - at)
        try:
            memory[at:at + wanted] = await on.client.mem_read(on.pid, base + at, wanted)
        except RuntimeError:
            for page in range(at, at + wanted, 4096):
                with contextlib.suppress(RuntimeError):
                    memory[page:page + 4096] = await on.client.mem_read(on.pid, base + page, 4096)
    assert len(memory) == size
    return bytes(memory)


async def methods_at(session: ClrSession, addresses: list[int]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for i in range(0, len(addresses), 1000):
        some = [hex(a) for a in addresses[i:i + 1000]]
        rows += (await ask(session, "method_at", addresses=some))["rows"]
    return rows


async def test_precompiled_code_belongs_to_the_method_that_its_image_says(target, store):
    """Also when that method has not run yet. Microsoft's debugging DLL gives the name of a
    neighbour then, and so does SOS: the judge is the image (``_r2r.py``)."""
    if target.manifest["runtime"] != "core":
        pytest.skip("that is about .NET 10")
    pick, seen = random.Random(20261226), dict.fromkeys(
        ("methods", "generic", "funclets", "between", "anywhere"), 0)
    names = set()
    async with opened(store, target) as session:
        for module in (await ask(session, "modules"))["rows"]:
            if not module["base"] or module["layout"] == "flat":
                continue
            base = int(module["base"], 16)
            memory = await image_of(target, base, module["size"])
            if not _r2r.has_code(memory):
                continue
            image = _r2r.Image(memory)
            by_kind: dict[str, list[int]] = {kind: [] for kind in seen}
            for i, (begin, end) in enumerate(zip(image.begins, image.ends, strict=True)):
                owner = image.owner(i)
                assert owner is not None
                kind = ("funclets" if owner.first != i else
                        "generic" if owner.is_instance else "methods")
                by_kind[kind].append(pick.randrange(begin, end))
                if i + 1 < len(image.begins) and image.begins[i + 1] > end:
                    by_kind["between"] += [end, image.begins[i + 1] - 1]
            by_kind["anywhere"] = [pick.randrange(len(memory)) for _ in range(1500)]
            for kind, places in by_kind.items():
                if kind != "methods":           # all of these: one of them is looked for below
                    places = pick.sample(places, min(len(places), 1500))
                rows = await methods_at(session, [base + at for at in places])
                seen[kind] += len(rows)
                for at, row in zip(places, rows, strict=True):
                    index = image.at(at)
                    if index is None:
                        assert row["status"] == "not_managed", (module["name"], hex(at), row)
                        continue
                    owner = image.owner(index)
                    assert (row["status"], row["token"], row["compilation"]) == (
                        "method", f"0x{0x06000000 | owner.rid:08x}", "r2r"), (hex(at), row)
                    start = image.begins[owner.first]
                    assert (int(row["native_start"], 16), row["offset"]) == (base + start, at - start)
                    assert row["module"] == module["name"] and row["type"] and row["signature"], row
                    names.add(row["signature"])
    assert seen["methods"] > 20_000 and min(seen.values()) > 1000, seen
    # which the program has not called
    assert {"System.IO.File.Delete(System.String)", "System.Environment.Exit(Int32)"} <= names


async def test_behind_the_end_of_a_precompiled_function_there_is_no_method(target, store):
    """In the native images of .NET Framework, too, there is room between two functions."""
    if target.variant != "net48-x64":
        pytest.skip("only a 64-bit image has a table of its functions that says where they end")
    pick = random.Random(20261226)
    base, size = next((m["base"], m["size"]) for m in await target.client.mem_modules(target.pid)
                      if m["name"].lower() == "mscorlib.ni.dll")
    memory = await image_of(target, base, size)
    header = struct.unpack_from("<I", memory, 0x3C)[0]
    start, length = struct.unpack_from("<II", memory, header + 24 + 112 + 3 * 8)
    functions = sorted(struct.iter_unpack("<III", memory[start:start + length // 12 * 12]))
    behind = [end for (_, end, _), (begin, _, _) in pairwise(functions) if begin > end]
    inside = [pick.randrange(begin, end) for begin, end, _ in functions]
    async with opened(store, target) as session:
        rows = await methods_at(session, [base + at for at in pick.sample(behind, 1500)])
        assert {row["status"] for row in rows} == {"not_managed"}
        # of some methods in there the runtime cannot make the type, and they have no name
        found = await session.call("method_at", {"runtime": 0, "addresses": [
            hex(base + at) for at in pick.sample(inside, 1000)]}, timeout_s=50)
    known = [row for row in found["data"]["rows"] if row["status"] == "method"]
    assert len(known) > 950 and {row["compilation"] for row in known} == {"ngen"}


@pytest.mark.parametrize("variant", ["net10-x64", "net10-x86", "net48-x64", "net48-x86"])
async def test_a_program_that_overwrites_its_headers_hides_no_method(start_target, store, variant):
    """As protectors do, so that nobody can save the program out of its memory. The runtime does
    not need the headers any more. .NET Framework can still tell every method; for .NET 10
    those in use, and what it cannot tell is unknown, and never no method."""
    made = start_target(variant)
    core = made.manifest["runtime"] == "core"
    file = "System.Private.CoreLib.dll" if core else "mscorlib.ni.dll"
    base, size = next((m["base"], m["size"]) for m in await made.client.mem_modules(made.pid)
                      if m["name"].lower() == file.lower())
    async with opened(store, made) as session:
        asked = random.Random(26).sample(range(base, base + size), 400)
        # not ask(): the debugging DLL of .NET Framework takes a few in a thousand for a stub
        first = await session.call(
            "method_at", {"runtime": 0, "addresses": list(map(hex, asked))}, timeout_s=50)
        before = {row["address"]: row for row in first["data"]["rows"]}
        methods = {at for at, row in before.items() if row["status"] == "method"}
        assert len(methods) > 50
        # each of them leads to the next one, so what is behind has to be there until its turn
        for part in ("tables", "signature", "native", "cor", "directory", "pe", "dos", "page"):
            assert made.command(f"wipe {file} {part}")["ok"]
            result = await session.call(
                "method_at", {"runtime": 0, "addresses": list(before)}, timeout_s=50)
            assert not result["stop"]
            rows = {row["address"]: row for row in result["data"]["rows"]}
            for at in methods:
                row = rows[at]
                assert row["status"] == "method" and row["token"] == before[at]["token"] \
                    or core and row["status"] == "unknown" and "has overwritten" in row["note"], \
                    (part, before[at], row)
            listed = await session.call("modules", {"runtime": 0}, timeout_s=50)
            row = next(row for row in listed["data"]["rows"] if row["base"] == hex(base))
            assert listed["holes"] or None not in (row["size"], row["metadata_va"], row["pdb"]), part
            lost = [row for row in rows.values() if row["status"] == "unknown"]
            assert not lost or result["holes"], part
            assert all(row["status"] != "method" for at, row in rows.items() if at not in methods)
            if core:
                assert len(lost) > len(methods) / 2 and result["gaps"]["unsupported"] == len(lost)
    made.proc.kill()                 # it may not find the way out without its headers


async def test_every_entry_that_reflection_gives_is_its_method(start_target, target, store):
    """Most are not the code of the method but a small piece of code that leads there, and there
    are a dozen kinds of them. Those of MarshalByRefObject are special on .NET Framework."""
    made = start_target(target.variant)     # the command changes the heap of the shared one
    entries = made.command("entries")["entries"]
    assert len(entries) > 200 and {"System.IO.DirectoryInfo", "System.String"} <= {
        entry["type"] for entry in entries}
    async with opened(store, made) as session:
        rows = await methods_at(session, [int(entry["address"], 16) for entry in entries])
    wrong = [(entry, row) for entry, row in zip(entries, rows, strict=True)
             if (row["status"], row["token"], row["type"]) != (
                 "method", entry["token"], entry["type"])]
    assert not wrong, (len(wrong), wrong[:3])


async def test_types_made_at_run_time_are_called_by_their_arguments(start_target, store, target):
    """The debugging DLL has no name for them, and that of the definition would be the same for all."""
    made = start_target(target.variant)
    counts = made.command("emit")["counts"]
    async with opened(store, made) as session:
        rows = (await ask(session, "heap_stat", min_count=1))["rows"]
    seen = {row["type"]: row["count"] for row in rows if "Made." in (row["type"] or "")}
    # those that Reflection.Emit itself has made are of the same definitions
    assert {name: seen.get(name) for name in counts} == counts, seen


async def test_threads(target, store):
    async with opened(store, target) as session:
        rows = (await ask(session, "threads", threads=True))["rows"]
    by_tid = {row["tid"]: row for row in rows}
    for thread in [*parked(target), target.manifest["main_thread"]]:
        row = by_tid[thread["os_tid"]]
        assert (row["managed_id"], row["alive"], row["finalizer"], row["gc_thread"]) == (
            thread["managed_id"], True, False, False)
        assert row["exception"] == thread.get("exception")
        assert row["stable"] is True
        # .NET 10 does not tell how many locks a thread holds
        assert row["lock_count"] == (0 if target.manifest["runtime"] == "framework" else None)
    assert sum(row["finalizer"] for row in rows) == 1


async def test_stacks(target, store):
    async with opened(store, target) as session:
        rows = (await ask(session, "stack", threads=True, tids=[], max_frames=200))["rows"]
        one = parked(target)[0]["os_tid"]
        only = (await ask(session, "stack", threads=True, tids=[one], max_frames=200))["rows"]
        assert only == [row for row in rows if row["tid"] == one] != []
        cut = (await ask(session, "stack", threads=True, tids=[one], max_frames=2))["rows"]
        assert cut == only[:2]
    for thread in [*parked(target), target.manifest["main_thread"]]:
        mine = [row for row in rows if row["tid"] == thread["os_tid"]]
        assert [row["frame"] for row in mine] == list(range(len(mine)))
        assert all(row["stable"] and row["managed_id"] == thread["managed_id"] for row in mine)
        assert {row["kind"] for row in mine} <= {"managed", "runtime"}
        assert all(row["method"] and row["ip"] and row["sp"] for row in mine), mine
        ours = [row["method"].partition("(")[0].removeprefix("DynamicClass.") for row in mine
                if row["kind"] == "managed" and "PryFixture" in row["method"].replace(".", "")]
        if thread.get("exception"):          # the frames of the throw lie between
            assert ours[0] == thread["frames"][0]
            ours = ours[-len(thread["frames"]):]
        assert ours == thread["frames"], mine


async def test_the_heap(target, store):
    async with opened(store, target) as session:
        data = await ask(session, "heap_stat", top=0, min_count=0)
        top = await ask(session, "heap_stat", top=3, min_count=0)
        many = await ask(session, "heap_stat", top=0, min_count=1000)
    rows = data["rows"]
    widget, = [row for row in rows if row["type"] == "Pry.Fixture.Widget"]
    assert widget["count"] == target.manifest["widgets"] == 1234
    assert widget["module"] == target.manifest["module"]
    assert sum(row["count"] for row in rows) == data["objects"]
    assert sum(row["bytes"] for row in rows) == data["bytes"]
    assert data["segments"] > 0 and all(row["type"] for row in rows)
    assert [row["bytes"] for row in rows] == sorted((row["bytes"] for row in rows), reverse=True)
    assert [row["bytes"] for row in top["rows"]] == [row["bytes"] for row in rows[:3]]
    assert (data["omitted_types"], top["omitted_types"]) == (0, len(rows) - 3)
    assert (top["objects"], top["bytes"]) == (data["objects"], data["bytes"])
    assert {row["type"] for row in many["rows"]} == {
        row["type"] for row in rows if row["count"] >= 1000}


@pytest.mark.parametrize("variant", ("net48-x64", "net48-x86"))
async def test_the_heap_as_sos_counts_it(start_target, store, variant):
    """Microsoft's own debugger extension, on every type and not only on ours."""
    made = start_target(variant)
    async with opened(store, made) as session:
        rows = (await ask(session, "heap_stat", top=0, min_count=0))["rows"]
    text, = ask_debugger(made, "!dumpheap -stat")
    sos = {int(mt, 16): (int(count), int(size)) for mt, count, size in re.findall(
        r"^([0-9a-f]+)\s+(\d+)\s+(\d+)\s+\S", text, re.M)}
    ours = {int(row["method_table"], 16): (row["count"], row["bytes"]) for row in rows}
    free, = [int(row["method_table"], 16) for row in rows if row["type"] == "Free"]
    # The x86 SOS says 612 bytes for 58 free objects, and none is smaller than 12.
    assert ours.pop(free)[0] == sos.pop(free)[0]
    assert len(sos) > 100 and ours == sos


@pytest.mark.parametrize("variant", VARIANTS)
async def test_code_that_was_compiled_again(start_target, store, variant):
    """.NET 10 moves a busy method. ClrMD describes its newest code only; an address in
    the old one is still in the old one, and has the same numbers as before."""
    made = start_target(variant)
    method = made.manifest["on_demand"]["method"]
    first = made.command(made.manifest["on_demand"]["compile"])["code_address"]
    async with opened(store, made) as session:
        row, = (await ask(session, "method_at", addresses=[first]))["rows"]
        assert f"{row['type']}.{row['method']}" == method and row["native_start"]
        heated = made.command(made.manifest["on_demand"]["heat"])
        old, new = (await ask(session, "method_at",
                              addresses=[first, heated["code_address"]]))["rows"]
    assert f"{new['type']}.{new['method']}" == method
    assert int(new["native_start"], 16) + new["offset"] == int(heated["code_address"], 16)
    if heated["moved"]:
        assert new["native_start"] != row["native_start"]
        assert old["status"] in ("method", "not_managed")       # the old code may be gone
        if old["status"] == "method":
            assert old == {**row, "il_offset": None}            # that map is the newest one's
    else:
        assert old == new


# ------------------------------------------------ what it could not see ----

async def test_a_budget_never_gives_a_false_answer(target, store):
    async with opened(store, target) as session:
        for op, args in {
                "modules": {}, "threads": {}, "stack": {"tids": [], "max_frames": 200},
                "method_at": {"addresses": [t["code_address"] for t in parked(target)]},
                "heap_stat": {"top": 0, "min_count": 0}}.items():
            whole = still(target, await ask(session, op, threads=op == "stack", **args))
            cut = 0
            for size in (1 << 12, 1 << 16, 1 << 18, 1 << 20):
                try:
                    result = await session.call(op, {"runtime": 0, **args}, timeout_s=50,
                                                threads=op == "stack", max_bytes=size)
                except ClrError as exc:
                    assert "budget" in str(exc), exc
                    cut += 1
                    continue
                if (result["stop"], result["holes"]) == ("", 0):
                    assert still(target, result["data"]) == whole
                    continue
                cut += 1
                assert result["stop"] == "read_budget"
                assert "not_managed" not in [r.get("status") for r in result["data"]["rows"]]
            assert cut, f"{op} needs less than 4 KiB?"
            again = await ask(session, op, threads=op == "stack", **args)
            assert still(target, again) == whole


class Liar(LocalClient):
    """A target whose private memory has wrong values in places, always the same."""

    def __init__(self, pid: int, seed: int, images: list[tuple[int, int]]) -> None:
        super().__init__(pid)
        self.seed, self.images, self.lies = seed, images, 0

    async def mem_read(self, pid: int, address: int, size: int, space: str = "user",
                       timeout: float | None = None, **kw: Any) -> bytes:
        data = bytearray(await super().mem_read(pid, address, size, space, timeout, **kw))
        for page in range(address & ~0xFFF, address + len(data), 0x1000):
            rng = random.Random(self.seed << 64 | page)
            if rng.random() > 0.05 or any(a <= page < b for a, b in self.images):
                continue
            for _ in range(4):
                at = page + rng.randrange(0, 0x1000, 4) - address
                if 0 <= at <= len(data) - 4:
                    lie = rng.choice((0, 1, 0xFFFFFFFF, 0x7FFFFFFF, rng.getrandbits(32),
                                      page & 0xFFFFFFFF))
                    struct.pack_into("<I", data, at, lie)
                    self.lies += 1
        return bytes(data)


@pytest.mark.parametrize("variant", ("net48-x64", "net10-x86", "net10-x64"))
async def test_a_lying_target_does_no_harm(start_target, store, variant):
    """It may cost the helper, but neither pry nor much time."""
    made = start_target(variant)
    images = [(m["base"], m["base"] + m["size"]) for m in await made.client.mem_modules(made.pid)]
    async with opened(store, made):
        pass                                 # the debugging DLL is in the cache now
    lies = answers = 0
    for seed in range(12):
        liar = Liar(made.pid, seed, images)
        try:
            async with opened(store, made, liar) as session:
                for op, args in {"modules": {}, "threads": {}, "stack": {"tids": []},
                                 "heap_stat": {}}.items():
                    start = time.monotonic()
                    try:
                        result = await session.call(op, {"runtime": 0, **args}, timeout_s=20,
                                                    threads=op == "stack")
                        assert set(result) >= {"data", "stop", "holes"}
                        assert len(result["data"]["rows"]) < 100_000
                        answers += 1
                    except ClrError as exc:
                        assert exc.kind in ("clr_helper_failed", "clr_starting", "clr_unsupported",
                                            "deadline_exceeded"), exc
                    assert time.monotonic() - start < 25
        except ClrError as exc:              # already at the open
            assert exc.kind in ("clr_helper_failed", "clr_starting", "clr_unsupported", "dac_missing", "no_clr",
                                "deadline_exceeded", "read_failed"), exc
        finally:
            lies += liar.lies
            liar.close()
    assert lies > 100 and answers > 12


# ------------------------------------------------------------------ dumps ----

def write_dump(on: Target, path: Path, arch: str) -> Path:
    """Full memory, written by the cdb of this bitness."""
    proc = start_debugger(arch, on.pid, "-c", f".dump /ma {path}; qd", stdin=subprocess.DEVNULL)
    out, _ = proc.communicate(timeout=120)
    assert path.is_file(), out
    return path


@pytest.fixture
def dump_path(tmp_path) -> Iterator[Path]:
    path = tmp_path / "fixture.dmp"
    yield path
    path.unlink(missing_ok=True)             # 200 to 400 MB


async def test_a_full_dump_says_what_the_process_says(target, store, dump_path):
    ops = {"modules": {}, "threads": {}, "stack": {"tids": [t["os_tid"] for t in parked(target)]},
           "method_at": {"addresses": [t["code_address"] for t in parked(target)]},
           "heap_stat": {"top": 0, "min_count": 0}}
    write_dump(target, dump_path, target.manifest["arch"])
    async with opened(store, target) as live, opened(store, dump_path) as dump:
        assert dump.runtimes == live.runtimes or [
            {**row, "dac": None} for row in dump.runtimes] == [
            {**row, "dac": None} for row in live.runtimes]
        for op, args in ops.items():
            ours = await ask(dump, op, threads=op == "stack", **args)
            theirs = await ask(live, op, threads=op == "stack", **args)
            assert still(target, ours) == still(target, theirs), op


@pytest.mark.parametrize("variant", ("net48-x86", "net10-x86"))
async def test_a_dump_of_a_32_bit_program_by_a_64_bit_one(start_target, store, dump_path, variant):
    """The dump claims to be from a 64-bit program, whose registers it holds. So
    it cannot be inspected, and that is said instead of "no .NET in there"."""
    made = start_target(variant)
    write_dump(made, dump_path, "x64")
    async with opened(store, dump_path) as session:
        row, = session.runtimes
        assert (row["arch"], row["status"]) == ("x86", "unsupported")
        assert "a dump written by a 32-bit one can be inspected" in row["reason"]
        assert row["module"] == ("clr.dll" if variant.startswith("net48") else "coreclr.dll")
        with pytest.raises(ClrError, match="32-bit code in a dump that a 64-bit program wrote") as said:
            await session.call("threads", {"runtime": 0}, timeout_s=50)
        assert said.value.kind == "clr_unsupported"


# ------------------------------------------------------ the process itself ----

@pytest.fixture(params=("win-x64", "win-x86"))
def helper(request, tmp_path) -> Iterator[Any]:
    """``helper()`` starts one whose temporary folder is ``tmp_path``."""
    made: list[subprocess.Popen] = []

    def start() -> subprocess.Popen:
        proc = subprocess.Popen(
            [str(HELPERS / request.param / "pry-clrhost.exe")], stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, creationflags=NO_WINDOW,
            env={**os.environ, "TMP": str(tmp_path), "TEMP": str(tmp_path)})
        in_job(proc)
        made.append(proc)
        size, kind = struct.unpack("<IB", proc.stdout.read(12)[:5])
        assert kind == FrameType.HELLO
        assert b'"arch":"' + request.param.removeprefix("win-").encode() in proc.stdout.read(size)
        return proc

    yield start
    for proc in made:
        proc.kill()
        proc.communicate()


def folders(tmp_path: Path, wanted: int) -> list[Path]:
    """What helpers have in the temporary folder, once there are this many."""
    end = time.monotonic() + 10
    while len(found := list(tmp_path.glob("pry-clrhost-*"))) != wanted and time.monotonic() < end:
        time.sleep(0.05)
    assert len(found) == wanted
    return found


def test_the_helper_ends_with_its_input_and_leaves_nothing(helper, tmp_path):
    proc = helper()
    folders(tmp_path, 1)
    proc.stdin.close()
    assert proc.wait(2) == 0                 # pry waits 2 s before it kills
    folders(tmp_path, 0)
    assert proc.stdout.read() == b""


def test_the_next_helper_cleans_up_after_a_killed_one(helper, tmp_path):
    first = helper()
    old, = folders(tmp_path, 1)
    first.kill()
    first.wait()
    second = helper()
    end = time.monotonic() + 10
    while old.exists() and time.monotonic() < end:
        time.sleep(0.05)
    assert not old.exists()
    assert folders(tmp_path, 1)[0].name.startswith(f"pry-clrhost-{second.pid}-")


@pytest.mark.parametrize("sent", (
    b"GET / HTTP/1.1\r\n\r\n",
    struct.pack("<IBBHI", (16 << 20) + 1, FrameType.CALL, 0, 0, 1),
    encode(FrameType.CALL, 1, b"{}") + encode(FrameType.RESULT, 1, b"{}")))
def test_a_broken_protocol_ends_the_helper(helper, sent):
    proc = helper()
    proc.stdin.write(sent)
    proc.stdin.flush()
    assert proc.wait(5) == 2
    assert b"protocol error" in proc.stderr.read()
