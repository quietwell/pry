"""Which module, and what is certain without all of one: the verbs about objects with the
real helper on real programs, whose modules are called otherwise than their assemblies,
or of whose metadata a page is missing."""
from __future__ import annotations

import asyncio
import subprocess
import sys

import pytest

from pry.mcp.tools.clr import _common

from ._fixture import (  # noqa: F401 — pytest finds the fixtures by name
    VARIANTS,
    in_job,
    start_target,
)
from ._local_client import LocalClient
from .test_assemblies_real import CSC, POWERSHELL
from .test_clr_real import HELPERS, Tool, store  # noqa: F401

pytestmark = [
    pytest.mark.skipif(sys.platform != "win32", reason="Windows only"),
    *(pytest.mark.skipif(not (HELPERS / arch / "pry-clrhost.exe").is_file(),
                         reason=f"helper {arch} is not built: run scripts/build_clrhost.ps1")
      for arch in ("win-x64", "win-x86"))]

SAME = """public class Same {{
    public static Same Only = new Same();
    public static string Text = "of {0}";
    static Same() {{ }}                             // so that the first object starts it
    public string Own = "own of {0}";
}}"""
HOOK = """internal static class StartupHook {
    public static void Initialize() {
        foreach (string file in System.Environment.GetEnvironmentVariable("PRY_TEST_LOAD").Split('|'))
            System.Reflection.Assembly.Load(System.IO.File.ReadAllBytes(file)).CreateInstance("Same");
    }
}"""


NEUTRAL = """using System; using System.Collections.Generic; using System.Threading;
public class Neutral : System.Windows.Application {
    public string Text = "all of it";
    [ThreadStatic] public static string Mine; [ThreadStatic] public static List<int> Nothing;
    public static int Ordinary = 5;
    static Neutral() { Ordinary = 6; }
    [STAThread, LoaderOptimization(LoaderOptimization.MultiDomain)]
    public static void Main() {
        new Neutral();                          // Application._appInstance
        Mine = "of the main thread";
        Console.Out.WriteLine(Thread.CurrentThread.ManagedThreadId); Console.Out.Flush();
        Console.In.ReadLine();
    }
}"""


@pytest.fixture(scope="module", params=["x64", "x86"])
def neutral(request, tmp_path_factory):
    """A program with WPF, whose modules belong to all application domains, like PowerShell ISE."""
    wpf = CSC.parent / "WPF"
    if not (wpf / "PresentationFramework.dll").is_file():
        pytest.skip(f"no WPF in {wpf}")
    folder = tmp_path_factory.mktemp("neutral")
    (folder / "Neutral.cs").write_text(NEUTRAL)
    subprocess.run([str(CSC), "-nologo", "-target:exe", f"-platform:{request.param}",
                    f"-lib:{wpf}", "-r:WindowsBase.dll", "-r:PresentationCore.dll",
                    "-r:PresentationFramework.dll", "-r:System.Xaml.dll",
                    f"-out:{folder / 'Neutral.exe'}", str(folder / "Neutral.cs")],
                   check=True, timeout=60)
    proc = subprocess.Popen([str(folder / "Neutral.exe")], stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE, text=True, creationflags=0x08000000)
    try:
        in_job(proc)
        yield proc, int(proc.stdout.readline())
    finally:
        proc.kill()
        proc.wait()
        proc.stdin.close()
        proc.stdout.close()


@pytest.fixture(scope="module")
def made(tmp_path_factory) -> dict[str, str]:
    """Assemblies with the same type, whose modules are all called mixed.dll. That name takes
    the place of theirs, so it has as many letters."""
    folder, files = tmp_path_factory.mktemp("made"), {}
    for name, source in (*((n, SAME.format(n)) for n in ("Alpha", "Delta", "Gamma")), ("Hook", HOOK)):
        (folder / f"{name}.cs").write_text(source)
        file = folder / f"{name}.dll"
        subprocess.run([str(CSC), "-nologo", "-target:library", f"-out:{file}",
                        str(folder / f"{name}.cs")], check=True, timeout=60)
        if name != "Hook":
            data, old = file.read_bytes(), b"\0" + file.name.encode() + b"\0"
            assert data.count(old) == 1
            file.write_bytes(data.replace(old, b"\0mixed.dll\0"))
        files[name] = str(file)
    return files


async def _check_places(tool: Tool, pid: int, *, are_mixed: bool) -> None:
    body = await tool.call("read_path", pid=pid, value="Same.Text")
    assert body["error"]["kind"] == "ambiguous_module", body
    there = body["data"]["candidates"]
    assert [name.removesuffix(".dll") for name in there] == ["Alpha", "Delta", "Gamma"]
    for place in (*there, "alpha", "Delta.dll", "GAMMA.DLL"):
        name = place.split(".")[0].capitalize()
        [row] = await _rows(tool, "read_path", pid=pid, value=f"{place}!Same.Text")
        assert row["value"] == f"of {name}"
        rows = await _rows(tool, "statics", pid=pid, type=f"{place}!Same")
        assert {r["name"]: r.get("value") for r in rows}["Text"] == f"of {name}"
        objects = await _rows(tool, "find_objects", pid=pid, type=f"{place}!Same")
        assert objects and all(f"own of {name}" in found["preview"] for found in objects)
        found = objects[0]
        [own] = await _rows(tool, "object", pid=pid, address=found["address"], type=f"{place}!Same")
        assert own["value"] == f"own of {name}"
        other = "Delta" if name == "Alpha" else "Alpha"
        body = await tool.call("object", pid=pid, address=found["address"], type=f"{other}!Same")
        assert body["error"]["kind"] == "invalid_address", body
    if are_mixed:                       # the name of the file is that of all three
        body = await tool.call("read_path", pid=pid, value="mixed.dll!Same.Text")
        assert body["error"]["kind"] == "ambiguous_module"
        assert body["data"]["candidates"] == there
        objects = await _rows(tool, "find_objects", pid=pid, type="mixed!Same")
        assert len({found["preview"] for found in objects}) == 3
    for verb, args in (("read_path", {"value": "Dlta!Same.Text"}), ("statics", {"type": "Dlta.dll!Same"}),
                       ("find_objects", {"type": "Dlta!Same"}), ("object", {
                           "address": found["address"], "type": "Dlta!Same"})):
        body = await tool.call(verb, pid=pid, **args)
        assert body["error"]["kind"] == "type_not_found", body
        assert [n.removesuffix(".dll") for n in body["data"]["similar"]][0] == "Delta", body


async def _rows(tool: Tool, verb: str, **args) -> list[dict]:
    body = await tool.call(verb, **args)
    assert body["ok"] and body["coverage"]["status"] == "complete", body
    return body["data"]["items"]


@pytest.mark.parametrize("variant", [v for v in VARIANTS if "net10" in v])
async def test_the_name_of_the_assembly_is_a_place(
        start_target, store, made, monkeypatch, variant):  # noqa: F811
    monkeypatch.setenv("DOTNET_STARTUP_HOOKS", made["Hook"])
    monkeypatch.setenv("PRY_TEST_LOAD", "|".join(made[n] for n in ("Alpha", "Delta", "Gamma")))
    target = start_target(variant)
    async with Tool(store, target.client) as tool:
        rows = await _rows(tool, "modules", pid=target.pid, limit=256)
        assert sorted(r["assembly_name"] for r in rows if r["name"] == "mixed.dll") == [
            "Alpha", "Delta", "Gamma"]
        await _check_places(tool, target.pid, are_mixed=True)


async def test_the_same_assembly_twice_needs_its_address(
        start_target, store, made, monkeypatch):  # noqa: F811
    monkeypatch.setenv("DOTNET_STARTUP_HOOKS", made["Hook"])
    monkeypatch.setenv("PRY_TEST_LOAD", "|".join(made[n] for n in ("Alpha", "Delta", "Delta")))
    target = start_target("net10-x64")
    async with Tool(store, target.client) as tool:
        bases = {r["base"]: r["assembly_name"] for r in
                 await _rows(tool, "modules", pid=target.pid, filter="mixed.dll")}
        body = await tool.call("read_path", pid=target.pid, value="Same.Text")
        assert set(body["data"]["candidates"]) == {     # the shortest that means only one of them
            name if name == "Alpha" else base for base, name in bases.items()} and len(bases) == 3
        body = await tool.call("read_path", pid=target.pid, value="Delta!Same.Text")
        assert set(body["data"]["candidates"]) == {b for b, name in bases.items() if name == "Delta"}
        for base, name in bases.items():
            [row] = await _rows(tool, "read_path", pid=target.pid, value=f"{base}!Same.Text")
            assert row["value"] == f"of {name}"


async def test_assemblies_from_bytes_on_the_framework(store, made):  # noqa: F811
    """.NET Framework calls such a module by the full name of its assembly."""
    load = "; ".join(f"$x{i} = [Reflection.Assembly]::Load([IO.File]::ReadAllBytes('{made[n]}'))"
                     ".CreateInstance('Same')" for i, n in enumerate(("Alpha", "Delta", "Gamma")))
    proc = subprocess.Popen(
        [str(POWERSHELL), "-NoProfile", "-NonInteractive", "-Command",
         f"{load}; 'ready'; [Console]::ReadLine()"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, creationflags=0x08000000)
    client = None
    try:
        in_job(proc)
        assert proc.stdout.readline().strip() == "ready"
        client = LocalClient(proc.pid)
        async with Tool(store, client) as tool:
            await _check_places(tool, proc.pid, are_mixed=False)
    finally:
        if client is not None:
            client.close()
        proc.kill()
        proc.wait()


# ------------------------------------------ a page of metadata is missing ----

NAMES = {"type", "method", "signature"}


@pytest.mark.parametrize("variant", VARIANTS)
async def test_a_hole_in_the_metadata_of_dotnet_costs_only_names(
        start_target, store, variant):  # noqa: F811
    """The debugging DLL of .NET Framework has no name for anything in a module then. What needs none stays
    complete, and the limit says why the names are missing."""
    target = start_target(variant)
    async with Tool(store, target.client) as tool:
        modules = await _rows(tool, "modules", pid=target.pid, limit=256)
        name = "mscorlib.dll" if "net48" in variant else "System.Private.CoreLib.dll"
        [core] = [m for m in modules if m["name"] == name]
        frames = [r for r in await _rows(tool, "stack", pid=target.pid, limit=256)
                  if r["kind"] == "managed"]
        calls = {"heap_stat": {"limit": 1000}, "stack": {"limit": 256},
                 "method_at": {"addresses": sorted({r["ip"] for r in frames}), "limit": 256}}
        whole = {}
        for verb, args in calls.items():
            whole[verb] = await _rows(tool, verb, pid=target.pid, verbosity="full", **args)

        page = int(core["metadata_va"], 16) + core["metadata_size"] // 2 & ~0xFFF
        read = target.client.mem_read

        async def refusing(pid, address, size, *args, **kwargs):
            if address < page + 0x1000 and page < address + size:
                raise RuntimeError("ReadProcessMemory gle=299")
            return await read(pid, address, size, *args, **kwargs)

        target.client.mem_read = refusing
        try:
            await tool.ctx.close_clr()
            for verb, args in calls.items():
                body = await tool.call(verb, pid=target.pid, verbosity="full", **args)
                assert body["ok"], body
                assert body["coverage"]["status"] == "partial"
                assert body["coverage"]["limits"] == ["unreadable_metadata"], body
                assert "names may be null" in body["warnings"][-1]
                rows, right = body["data"]["items"], whole[verb]
                key = {"heap_stat": "method_table", "stack": "sp", "method_at": "address"}[verb]
                there = {(row[key], row.get("frame")): row for row in rows}
                lost = named = 0
                for row in right:
                    if row.get("stable") is False:
                        continue                    # the thread goes on meanwhile
                    got = there[row[key], row.get("frame")]
                    if "net10" in variant and "DynamicClass" in str(row):
                        # without the metadata .NET 10 does not find a DynamicMethod at all
                        assert got["method"] in (row["method"], None)
                        assert got.get("status") in (row.get("status"), "unknown")
                        continue
                    for name, value in row.items():
                        if name in NAMES and got[name] != value:
                            assert got[name] is None or value.startswith(got[name] + " ("), got
                            lost += 1
                        elif name == "ip" and row.get("frame") == 0:
                            continue                # where the thread is just now in Windows
                        elif name not in ("count", "bytes", "stable"):
                            assert got[name] == value, f"{verb} {name}: {row} is {got}"
                            named += name in NAMES and value is not None
                assert named, "what is not in the module with the hole keeps its name"
                assert lost or verb != "heap_stat"
        finally:
            target.client.mem_read = read
        for verb, args in calls.items():
            assert len(await _rows(tool, verb, pid=target.pid, **args)) >= len(whole[verb]) - 2


@pytest.mark.parametrize("variant", ["net10-x64", "net48-x64"])
async def test_as_much_is_missing_but_something_else(start_target, store, variant):  # noqa: F811
    """Then the next call may well be complete, so nobody says that it is of no use."""
    target = start_target(variant)
    async with Tool(store, target.client) as tool:
        modules = {m["name"]: m for m in await _rows(tool, "modules", pid=target.pid, limit=256)}
        library = "mscorlib.dll" if "net48" in variant else "System.Private.CoreLib.dll"
        pages, read = set(), target.client.mem_read

        async def refusing(pid, address, size, *args, **kwargs):
            if any(address < page + 0x1000 and page < address + size for page in pages):
                raise RuntimeError("ReadProcessMemory gle=299")
            return await read(pid, address, size, *args, **kwargs)

        target.client.mem_read = refusing
        said = []
        for name in (library, library, target.manifest["module"], "", library):
            module = modules.get(name)
            pages.clear()
            if module:
                pages.add(int(module["metadata_va"], 16) + module["metadata_size"] // 2 & ~0xFFF)
            body = await tool.call("heap_stat", pid=target.pid)
            assert body["coverage"]["limits"] == (["unreadable_metadata"] if module else []), body
            said.append("".join(body.get("warnings", ())).count("more calls do not help"))
            assert ("again" in body.get("next", {})) == bool(module and not said[-1])
            await asyncio.sleep(_common.A_MOMENT_S + 0.2)
        assert said == [0, 1, 0, 0, 0]


async def test_the_state_of_a_type_is_that_of_the_domain_of_the_thread(neutral, store):  # noqa: F811
    """In the domain that is shared by all of them nothing runs, so no static constructor has
    ever ended there; and the debugging DLL looks at address 0x80 to find that out."""
    proc, thread = neutral
    client = LocalClient(proc.pid)
    try:
        async with Tool(store, client) as tool:
            rows = {r["name"]: r for r in await _rows(tool, "statics", pid=proc.pid, type="Neutral")}
            assert (rows["Mine"]["value"], rows["Mine"]["managed_id"]) == ("of the main thread", thread)
            assert rows["Nothing"]["kind"] == "null" and rows["Ordinary"]["value"] == 6
            assert not any("static_constructor" in row or "note" in row for row in rows.values()), rows
            rows = await _rows(tool, "statics", pid=proc.pid, type="System.Windows.Application", limit=256)
            assert not [r for r in rows if "static_constructor" in r]
            assert [r["managed_id"] for r in rows if r["name"] == "s_NestedBamlLoadInfo"] in ([], [thread])
    finally:
        client.close()


async def test_one_field_that_cannot_be_read_does_not_take_the_others_along(neutral, store):  # noqa: F811
    """The first path that a person tries in a WPF program. The type of _appMimeType is only
    in an image that was made in advance, and those are not searched."""
    proc, _ = neutral
    client = LocalClient(proc.pid)
    try:
        async with Tool(store, client) as tool:
            path = await tool.call("read_path", pid=proc.pid, value="System.Windows.Application._appInstance")
            [row] = path["data"]["items"]
            whole = await tool.call("object", pid=proc.pid, address=row["address"])
            for body, own in ((path, row["fields"]), (whole, whole["data"]["items"])):
                fields = {f["name"]: f for f in own}
                assert fields["Text"]["value"] == "all of it" and len(fields) > 20
                lost = [name for name, f in fields.items() if f["kind"] == "unreadable"]
                assert lost in (["_appMimeType"], []), "a PC may have no such images"
                if not lost:
                    assert body["coverage"]["status"] == "complete", body
                    continue
                assert "native image" in fields["_appMimeType"]["note"]
                assert body["coverage"]["limits"] == ["not_supported"], body
                assert 'only the value of "_appMimeType"; the other fields are complete' in body["warnings"][-1]
    finally:
        client.close()
