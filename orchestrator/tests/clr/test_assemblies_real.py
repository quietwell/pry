"""``dump_assembly`` and ``decompile`` with the real helper on real .NET programs
of this PC. What was saved is compared with the file that the program was started
from, byte by byte, and read by other programs than the ones that made it."""
from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import os
import random
import re
import struct
import subprocess
import sys
import time
from pathlib import Path

import pytest

from pry.analysis import dotnet, pe
from pry.clr import ClrError

from ._fake_host import gone
from ._fixture import (  # noqa: F401 — pytest finds the fixtures by name
    BUILD,
    VARIANTS,
    WINFORMS_VARIANTS,
    WITHOUT_NATIVE_IMAGES,
    debugger,
    in_job,
    native_images,
    start_debugger,
    start_target,
    target,
)
from ._local_client import LocalClient
from .test_clr_real import (  # noqa: F401
    HELPERS,
    Tool,
    dump,
    helpers,
    store,
    write_dump,
    write_dump_32,
)

pytestmark = [
    pytest.mark.skipif(sys.platform != "win32", reason="Windows only"),
    *(pytest.mark.skipif(not (HELPERS / arch / "pry-clrhost.exe").is_file(),
                         reason=f"helper {arch} is not built: run scripts/build_clrhost.ps1")
      for arch in ("win-x64", "win-x86"))]

POWERSHELL = Path(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe")
PAYLOAD = "Pry.Fixture.Payload"
COMPUTE = """	public static int Compute(int seed)
	{
		Calls++;
		int num = 0;
		for (int i = 1; i <= seed; i++)
		{
			num += i * i;
		}
		return num;
	}"""


class Program(Tool):
    """The tool; ``where`` is the process or dump it looks at."""

    def __init__(self, store: Path, client: LocalClient | None, **where) -> None:  # noqa: F811
        super().__init__(store, client)
        self.store, self.where = store, where

    async def verb(self, action: str, **args) -> dict:
        where = {} if {"pid", "path", "sha256"} & set(args) else self.where
        return await self.call(action, **{**where, **args})

    async def saved(self, module: str, **args) -> tuple[dict, bytes]:
        """The row of dump_assembly, and the file it names."""
        body = await self.verb("dump_assembly", module=module, **args)
        assert body["ok"], body
        row, = body["data"]["items"]
        data = (self.store / row["path"]).read_bytes()
        assert hashlib.sha256(data).hexdigest() == row["sha256"] == Path(row["path"]).stem
        assert len(data) == row["size"]
        if not row["unreadable_bytes"]:
            assert body["coverage"]["status"] == "complete", body
        return row, data

    async def text(self, **args) -> str:
        body = await self.verb("decompile", **args)
        assert body["ok"], body
        assert body["coverage"]["status"] == "complete", body
        assert not body["summary"]["truncated"], body["summary"]
        return body["data"]["text"]


@pytest.fixture(params=["live", "dump"])
async def program(request, target, store):  # noqa: F811
    where = {"pid": target.pid} if request.param == "live" else {
        "path": request.getfixturevalue("dump")}
    async with Program(store, target.client, **where) as made:
        yield made


def file_of(variant: str, module: str) -> Path:
    return BUILD / variant / module


def code_of(data: bytes) -> tuple[bytes, dict[str, bytes]]:
    """The metadata, and the IL body of every method, by its place in the table."""
    image = pe.parse(data)
    parsed = dotnet.parse(image)
    assert parsed is not None and parsed.meta is not None
    start = image.rva_to_off(parsed.cor[3])
    bodies = {}
    for row in parsed.listing("methods").rows:
        if row["code"] != "il":
            continue
        at = image.rva_to_off(row["rva"])
        if data[at] & 3 == 2:                                    # a tiny header
            size = 1 + (data[at] >> 2)
        else:
            flags, _stack, length = struct.unpack_from("<HHI", data, at)
            size = 12 + length
            if flags & 8:                                        # exception clauses follow
                more = (at + size + 3) & ~3
                kind = data[more]
                many = int.from_bytes(data[more + 1:more + 4], "little") if kind & 0x40 \
                    else data[more + 1]
                size = more - at + many
        bodies[f"{len(bodies)} {row['type']}.{row['name']}"] = data[at:at + size]
    return data[start:start + parsed.cor[4]], bodies


# ---------------------------------------------------------- dump_assembly ----

async def test_an_assembly_that_never_was_a_file(target, program):  # noqa: F811
    said = target.manifest["memory_assembly_info"]
    row, data = await program.saved(PAYLOAD)
    assert (row["sha256"], row["size"]) == (said["sha256"], said["size"])
    assert (row["identical"], row["rebuilt"], row["differs"]) == (True, False, [])
    assert (row["kind"], row["layout"], row["assembly"]) == ("il", "flat", PAYLOAD)
    # what bin_manage needs, as the answer gives it
    step = (await program.verb("dump_assembly", module=PAYLOAD))["next"]["types"]
    body = await program.call(step["action"], tool=step["tool"],
                              **{k: v for k, v in step["args"].items() if k != "action"})
    assert said["type"] in [item["name"] for item in body["data"]["items"]], body
    body = await program.call("dotnet", tool="bin_manage", sha256=row["sha256"])
    assert body["ok"] and body["data"]["assembly"]["version"] == "3.1.4.0"


async def test_the_main_module_is_that_of_the_file(target, program):  # noqa: F811
    module = target.manifest["module"]
    row, data = await program.saved(module)
    assert row["kind"] == "il" and row["module"] == module
    if "single" in target.variant:
        assert row["identical"] is True and not row["rebuilt"]
        body = await program.call("dotnet", tool="bin_manage", category="assemblies",
                                  path=put(program.store, file_of(target.variant,
                                                                  "pry-clr-fixture.exe")),
                                  limit=256, verbosity="full")
        inside, = [item for item in body["data"]["items"] if item["name"] == module]
        start = int(str(inside["file_offset"]), 0)
        exe = file_of(target.variant, "pry-clr-fixture.exe").read_bytes()
        original = exe[start:start + int(str(inside["size"]), 0)]
        assert data == original
    else:
        assert row["rebuilt"] and row["identical"] is None
        original = file_of(target.variant, module).read_bytes()
    assert code_of(data) == code_of(original)
    assert len(code_of(data)[1]) > 50


def put(store: Path, file: Path) -> str:  # noqa: F811
    """A copy below artifacts/, and its path there."""
    to = store / "files" / file.name
    to.parent.mkdir(exist_ok=True)
    to.write_bytes(file.read_bytes())
    return f"files/{file.name}"


async def test_every_module_can_be_saved(target, store):  # noqa: F811
    async with Program(store, target.client, pid=target.pid) as tool:
        rows = (await tool.call("modules", pid=target.pid, limit=256))["data"]["items"]
        for module in rows:
            row, data = await tool.saved(module["base"])
            assert row["kind"] in ("il", "readytorun", "ngen") and not row["unreadable_bytes"]
            file = Path(module["assembly"] or "")
            if row["kind"] != "ngen" and file.is_absolute() and file.is_file():
                metadata, bodies = code_of(data)
                original = code_of(file.read_bytes())
                assert metadata == original[0] and bodies == original[1], module


@pytest.mark.parametrize("variant, may_have_images", [
    *((variant, True) for variant in WINFORMS_VARIANTS),
    *((variant, False) for variant in WINFORMS_VARIANTS if "net48" in variant)])
async def test_winforms_itself(start_target, store, monkeypatch, variant,  # noqa: F811
                               may_have_images):
    """From its native image where the machine has one, and without."""
    if not may_have_images:
        monkeypatch.setenv(*WITHOUT_NATIVE_IMAGES)
    made = start_target(variant)
    images = await native_images(made)
    assert may_have_images or not images
    kind = "readytorun" if "net10" in variant else \
        "ngen" if "system.windows.forms" in images else "il"
    async with Program(store, made.client, pid=made.pid) as tool:
        rows = (await tool.call("modules", pid=made.pid, limit=256))["data"]["items"]
        module, = [row for row in rows if row["name"] == "System.Windows.Forms.dll"]
        row, data = await tool.saved("System.Windows.Forms.dll")
        metadata, bodies = code_of(data)
        original, code = code_of(Path(module["assembly"]).read_bytes())
        assert len(code) > 20_000
        assert row["kind"] == kind
        if kind != "ngen":
            assert metadata == original
        assert list(bodies) == list(code)
        assert [name for name in code if bodies[name] != code[name]] == []

        body = await tool.verb("decompile", module="System.Windows.Forms",
                               type="System.Windows.Forms.Control")
        assert body["ok"] and body["coverage"]["status"] == "complete", body
        assert body["summary"]["truncated"] and body["summary"]["lines"] > 10_000
        assert "public class Control" in body["data"]["text"]
        paged = body["data"]["text"]
        for _ in range(3):
            args = body["next"]["rest"]["args"]
            body = await tool.call(**args)
            paged += body["data"]["text"]
        whole = await tool.verb("decompile", module="System.Windows.Forms", limit=1_000_000,
                                type="System.Windows.Forms.Control")
        spilled = next((store / "spill").glob(whole["artifact"]["sha256"] + "*"))
        text = spilled.read_bytes().decode()
        assert text.startswith(paged) and text.count("\n") == whole["summary"]["lines"]
        # one method of it, by the token that the refusal of its name gives
        body = await tool.verb("decompile", module="System.Windows.Forms",
                               type="System.Windows.Forms.Control.OnClick")
        token, = re.findall(r"token='(0x06\w+)' \(method\)", body["error"]["hint"])
        clicked = await tool.text(module="System.Windows.Forms", token=token)
        assert "protected virtual void OnClick(EventArgs e)" in clicked
        body = clicked[clicked.index("protected"):].strip()
        assert body.replace("\n", "\n\t") in text


async def test_windows_itself_reads_a_saved_assembly(start_target, store):  # noqa: F811
    """A second judge, which shares no code with the helper."""
    made = start_target("net10-x64")
    said = made.manifest["memory_assembly_info"]
    async with Program(store, made.client, pid=made.pid) as tool:
        row, _ = await tool.saved(PAYLOAD)
    script = (f"$a = [Reflection.Assembly]::ReflectionOnlyLoadFrom('{store / row['path']}');"
              "$m = $a.GetTypes() | % { $t = $_; $t.GetMethods('Public,Static,DeclaredOnly') | "
              "% { $t.FullName + '.' + $_.Name + ' ' + $_.GetMethodBody().GetILAsByteArray()"
              ".Length } }; $a.FullName; $m")
    out = subprocess.run([str(POWERSHELL), "-NoProfile", "-NonInteractive", "-Command", script],
                         capture_output=True, text=True, timeout=60).stdout.split("\n")
    assert out[0].startswith(f"{PAYLOAD}, Version=3.1.4.0")
    method, size = out[1].split()
    assert method == said["method"] and int(size) > 10


async def test_an_assembly_that_was_built_at_run_time(store):  # noqa: F811
    script = ("$n = New-Object Reflection.AssemblyName 'BuiltByEmit';"
              "$a = [AppDomain]::CurrentDomain.DefineDynamicAssembly($n, 'Run');"
              "$t = $a.DefineDynamicModule('BuiltByEmit').DefineType('Made', 'Public');"
              "$x = [Activator]::CreateInstance($t.CreateType()); 'ready'; [Console]::ReadLine()")
    proc = subprocess.Popen([str(POWERSHELL), "-NoProfile", "-NonInteractive", "-Command", script],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
                            creationflags=0x08000000)
    try:
        in_job(proc)
        assert proc.stdout.readline().strip() == "ready"
        client = LocalClient(proc.pid)
        async with Program(store, client, pid=proc.pid) as tool:
            rows = (await tool.call("modules", pid=proc.pid, limit=256))["data"]["items"]
            assert [row["name"] for row in rows if row["dynamic"]] == [None] * 2     # and one of PS
            for action, args in (("dump_assembly", {}), ("decompile", {"type": "Made"})):
                body = await tool.verb(action, module="BuiltByEmit", **args)
                assert body["ok"] is False and body["error"]["kind"] == "module_not_found", body
                assert "2 more without a name came from Reflection.Emit" in body["error"]["error"]
        client.close()
    finally:
        proc.kill()
        proc.wait()


# -------------------------------------------------------------- decompile ----

async def test_known_code(target, program):  # noqa: F811
    text = await program.text(module=PAYLOAD, type=f"{PAYLOAD}.Hidden")
    assert f"namespace {PAYLOAD};" in text and "public static class Hidden" in text
    assert COMPUTE in text
    thread = target.thread("plain")
    row = (await program.call("method_at", address=thread["code_address"], **program.where)
           )["data"]["items"][0]
    text = await program.text(module=row["module"], token=row["token"])
    assert "public static int ParkPlain(Parked me)" in text
    assert "me.Arrive(CodeAddress.Capture());" in text and "Gate.WaitOne();" in text
    assert "return me.ManagedId;" in text


async def test_types_and_members_by_name_and_token(target, program):  # noqa: F811
    main = target.manifest["module"]
    for name in ("Pry.Fixture.Box`1", "Pry.Fixture.Box<T>", "Pry.Fixture.Box<System.Int32>"):
        text = await program.text(module=main, type=name)
        assert "public sealed class Box<T>" in text and "public T[] More;" in text
    body = await program.verb("decompile", module=main, type="Pry.Fixture.Node", limit=5)
    members = body["data"]["items"][0]["members"]
    tokens = {member.split(",")[0].split(" ", 2)[2]: member.split()[0] for member in members}
    assert (await program.text(module=main, token=tokens["Next"])).strip() == "public Node Next;"
    assert (await program.text(module=main, token=tokens["Title"])).strip() == \
        "public string Title { get; set; }"
    assert "Origin = \"base of \" + value;" in await program.text(module=main,
                                                                  token=tokens[".ctor"])


async def test_names_that_are_not_there(target, program):  # noqa: F811
    main = target.manifest["module"]
    body = await program.verb("decompile", module=main, type="Pry.Fixture.Wigdet")
    assert body["error"]["kind"] == "type_not_found"
    assert "Pry.Fixture.Widget" in body["error"]["hint"]
    body = await program.verb("decompile", module=main, type="Pry.Fixture.Parking.ParkPlain")
    assert re.search(r"token='0x06\w{6}' \(method\)", body["error"]["hint"])
    body = await program.verb("decompile", module=main, token=0x06FFFFFF)
    assert body["error"]["kind"] == "member_not_found"
    for action, args in (("decompile", {"type": "A"}), ("dump_assembly", {})):
        body = await program.verb(action, module="pry-clr-fixtur", **args)
        assert body["error"]["kind"] == "module_not_found"
        assert main in body["error"]["hint"]


async def test_a_dump_gives_the_same_text(target, dump, store):  # noqa: F811
    names = ("Pry.Fixture.Known", "Pry.Fixture.Parking", "Pry.Fixture.Describer")
    texts = []
    for client, where in ((target.client, {"pid": target.pid}), (None, {"path": dump})):
        async with Program(store, client, **where) as tool:
            texts.append([await tool.text(module=target.manifest["module"], type=name)
                          for name in names])
    assert texts[0] == texts[1]


async def test_a_file_gives_nearly_the_same_text(target, program):  # noqa: F811
    """From the saved file, without any process, and from the module itself."""
    row, _ = await program.saved(target.manifest["module"])
    name = {"type": "Pry.Fixture.Known"}
    inside = await program.text(module=target.manifest["module"], **name)
    for where in ({"sha256": row["sha256"]}, {"path": row["path"]}):
        body = await program.verb("decompile", **name, **where)
        assert body["data"]["consistency"] == "file" and body["coverage"]["status"] == "complete"
        assert body["data"]["items"][0]["references_used"] == []
        assert body["data"]["items"][0]["references_missing"]
        # an array's contents can only be shown with what the references say
        lines = body["data"]["text"].splitlines()
        lost = [line for line in inside.splitlines() if line not in lines]
        assert len(lost) <= 2 and all("Primes" in line for line in lost), lost
        assert any("not there" in text for text in body["warnings"])
    assert "Items = new List<string>();" in inside and "Color = Shade.Blue;" in inside


# ------------------------------------ names and texts that no compiler makes ----

CSC = Path(r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe")
HOOK = """
internal static class StartupHook {
    public static void Initialize() {
        foreach (string file in System.Environment.GetEnvironmentVariable("PRY_TEST_LOAD").Split('|'))
            System.Reflection.Assembly.Load(System.IO.File.ReadAllBytes(file));
    }
}"""
PART = "P" * 400                       # the compiler takes no longer name, but any number of them
BIG = 3_000_000                        # characters that a text shows as six each


@pytest.fixture(scope="module")
def made_up(tmp_path_factory) -> dict[str, Path]:
    """Assemblies whose module is called differently, as tools that merge them leave it."""
    folder = tmp_path_factory.mktemp("made")
    nested = "".join(f"public class {PART}{n} {{ " for n in range(4)) \
             + "public static int One() { return 1; } } } } }"
    # the compiler takes no longer line, but joins these
    literal = '" +\n"'.join(["\\u0001" * (BIG // 6)] * 6)
    big = f'public static class Big {{ public static string Text() {{ return "{literal}"; }} }}'
    files = {}
    for name, source in (("Names", f"namespace Made {{ {nested} {big} }}"),
                         ("Twice", "public class Twin { }"), ("Hook", HOOK)):
        (folder / f"{name}.cs").write_text(source)
        file = files[name] = folder / f"{name}.dll"
        subprocess.run([str(CSC), "-nologo", "-target:library", f"-out:{file}",
                        str(folder / f"{name}.cs")], check=True, timeout=60)
        if name != "Hook":
            data = file.read_bytes()
            assert data.count(b"\0" + file.name.encode() + b"\0") == 1
            file.write_bytes(data.replace(b"\0" + file.name.encode() + b"\0", b"\0mixed.dll\0"))
    return files


@pytest.mark.parametrize("variant", [v for v in VARIANTS if "net10" in v])
async def test_the_name_of_the_assembly_finds_it(
        start_target, store, made_up, monkeypatch, variant):  # noqa: F811
    monkeypatch.setenv("DOTNET_STARTUP_HOOKS", str(made_up["Hook"]))
    monkeypatch.setenv("PRY_TEST_LOAD", "|".join(
        str(made_up[name]) for name in ("Names", "Twice", "Twice")))
    made = start_target(variant)
    async with Program(store, made.client, pid=made.pid) as tool:
        body = await tool.call("modules", pid=made.pid, limit=256)
        assert body["coverage"]["status"] == "complete", body["coverage"]
        rows = body["data"]["items"]
        mixed = [row for row in rows if row["name"] == "mixed.dll"]
        assert sorted(row["assembly_name"] for row in mixed) == ["Names", "Twice", "Twice"]
        # others are called like their file, so nothing is said about them
        assert all("assembly_name" not in row for row in rows if row not in mixed)

        row, data = await tool.saved("names")
        assert (row["assembly"], row["module"]) == ("Names", "mixed.dll")
        assert data == made_up["Names"].read_bytes()
        twins = {row["base"] for row in mixed if row["assembly_name"] == "Twice"}
        for name, bases in (("Twice", twins), ("mixed.dll", {row["base"] for row in mixed})):
            body = await tool.verb("dump_assembly", module=name)
            assert body["error"]["kind"] == "ambiguous_module", body
            told = body["error"]["hint"].partition(". ")
            assert set(re.findall(r"0x\w+", told[0])) == bases
            assert '"mixed.dll" "Twice"' in told[2]
        body = await tool.verb("decompile", module="Namess", type="A")
        assert body["error"]["kind"] == "module_not_found" and '"Names"' in body["error"]["hint"]


async def test_a_program_that_loads_from_bytes(store, made_up):  # noqa: F811
    """.NET Framework calls such a module by the full name of its assembly."""
    script = (f"foreach ($i in 1, 2) {{ $x = [Reflection.Assembly]::Load([IO.File]::ReadAllBytes("
              f"'{made_up['Twice']}')) }}; $x = [Reflection.Assembly]::Load("
              f"[IO.File]::ReadAllBytes('{made_up['Names']}')); 'ready'; [Console]::ReadLine()")
    proc = subprocess.Popen([str(POWERSHELL), "-NoProfile", "-NonInteractive", "-Command", script],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
                            creationflags=0x08000000)
    try:
        in_job(proc)
        assert proc.stdout.readline().strip() == "ready"
        client = LocalClient(proc.pid)
        async with Program(store, client, pid=proc.pid) as tool:
            _, data = await tool.saved("Names")
            assert data == made_up["Names"].read_bytes()
            body = await tool.verb("dump_assembly", module="Twice")
            assert body["error"]["kind"] == "ambiguous_module", body
        client.close()
    finally:
        proc.kill()
        proc.wait()


async def test_a_long_text_is_whole_in_the_artifact(
        start_target, store, made_up, monkeypatch):  # noqa: F811
    """18 million characters: more than one answer of the helper can hold."""
    monkeypatch.setenv("DOTNET_STARTUP_HOOKS", str(made_up["Hook"]))
    monkeypatch.setenv("PRY_TEST_LOAD", str(made_up["Names"]))
    made = start_target("net10-x64")
    literal = "\\u0001" * BIG

    def artifact(body: dict) -> str:
        return next((store / "spill").glob(body["artifact"]["sha256"] + "*")).read_bytes().decode()

    async with Program(store, made.client, pid=made.pid) as tool:
        for where in ({"module": "Names"}, {"path": put(store, made_up["Names"])}):
            body = await tool.verb("decompile", type="Made.Big", limit=1_000_000, **where)
            assert body["ok"] and body["coverage"]["status"] == "complete", body
            whole = artifact(body)
            assert f'return "{literal}";' in whole and whole.endswith("}\n")
            assert len(whole) == body["summary"]["chars"]
            assert whole.count("\n") == body["data"]["line_count"] == body["summary"]["lines"]

            # read as it comes, the long line is cut, and the way to all of it is one that works
            body = await tool.verb("decompile", type="Made.Big", **where)
            while "whole_line" not in body["next"]:
                body = await tool.call(**body["next"]["rest"]["args"])
            assert f"of the {len(literal) + 12:,} characters of the line" in str(body["warnings"])
            body = await tool.call(**body["next"]["whole_line"]["args"])
            assert body["ok"] and body["coverage"]["status"] == "complete", body
            assert artifact(body) == f'\t\treturn "{literal}";\n'


async def test_the_parts_of_a_text_are_all_of_it(store, tmp_path):  # noqa: F811
    """Texts that take more bytes in the answer than they have characters."""
    texts = {"ascii": "x", "chinese": "\u4e2d", "emoji": "\U0001f600", "quotes": '\\"',
             "mix": 'ab\\"\\\\\u4e2d\U0001f600\\u0001\u00e9'}
    (tmp_path / "Wide.cs").write_text("public static class Wide { " + "\n".join(
        f'public static string {name}{size}() {{ return "{one * (size // len(one))}"; }}'
        for size in (3_000, 100_000) for name, one in texts.items()) + " }", "utf-8-sig")
    subprocess.run([str(CSC), "-nologo", "-target:library", f"-out:{tmp_path / 'Wide.dll'}",
                    str(tmp_path / "Wide.cs")], check=True, timeout=60)

    def text_of(body: dict) -> str:
        assert body["ok"] and body["coverage"]["status"] == "complete", body
        if "artifact" not in body:
            return body["data"]["text"]
        return next((store / "spill").glob(body["artifact"]["sha256"] + "*")).read_bytes().decode()

    async with Program(store, None) as tool:
        where = {"path": put(store, tmp_path / "Wide.dll"), "type": "Wide"}
        every = text_of(await tool.verb("decompile", limit=1_000_000, **where))
        assert "\u4e2d" * 100_000 in every and "x" * 100_000 in every
        assert "\\ud83d\\ude00" * 100_000 in every        # so the decompiler writes an emoji
        parts, cut, body = [], 0, await tool.verb("decompile", **where)
        while True:
            text = body["data"]["text"]
            assert isinstance(text, str) and "artifact" not in body
            assert body["summary"]["size_bytes"] <= 32768
            steps = body.get("next", {})
            if "whole_line" in steps:
                cut += 1
                assert f"only the first {len(text):,} " in str(body["warnings"])
                line = text_of(await tool.call(**steps["whole_line"]["args"]))
                assert line.startswith(text)
                text = line
            parts.append(text)
            if "rest" not in steps:
                break
            body = await tool.call(**steps["rest"]["args"])
        assert "".join(parts) == every
        long = [line for line in every.split("\n") if len(json.dumps(line)) - 2 > 32768 * 6 // 10]
        assert cut == len(long) == len(texts) + 1            # the emoji are long in both


async def test_a_long_name_is_no_obstacle(store, made_up):  # noqa: F811
    """Four nested types of 401 characters each: 1612 with the namespace."""
    path = put(store, made_up["Names"])
    name = "Made." + "+".join(f"{PART}{n}" for n in range(4))
    async with Program(store, None) as tool:
        body = await tool.verb("decompile", path=path, type=name)
        assert body["ok"], body
        text = body["data"]["text"]
        assert "public static int One()" in text and f"class {PART}3" in text
        row, = body["data"]["items"]
        assert name.startswith(row["name"]) and len(row["name"]) == 1024 and row["truncated"]
        assert await tool.text(path=path, token=row["token"]) == text
        body = await tool.verb("decompile", path=path, type=name[:-1] + "9")
        assert body["error"]["kind"] == "type_not_found", body


# ----------------------------------------------------- machine code of C++/CLI ----

USBVIEW = Path(r"C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\usbview.exe")


async def test_native_methods_of_usbview(store):  # noqa: F811
    """A program in C++/CLI from Microsoft's debuggers. It is only read."""
    if not USBVIEW.exists():
        pytest.skip("no usbview.exe (Windows SDK debuggers)")
    net = dotnet.parse(pe.parse(USBVIEW.read_bytes()))
    listed = {row["token"]: row for row in net.listing("methods").rows
              if row["code"] in ("native", "marked_native")}
    async with Program(store, None) as tool:
        path = put(store, USBVIEW)
        body = await tool.verb("decompile", path=path, type="<Module>")
        assert body["ok"] and body["coverage"]["status"] == "complete", body
        row, = body["data"]["items"]
        assert "problems" not in row and row["native_count"] == len(listed) > 30
        assert f"{len(listed)} method(s) are machine code" in str(body["warnings"])
        for line in row["native"]:
            token, _, name, *_, rva = line.split()
            assert (listed[token]["name"], hex(listed[token]["rva"])) == (name.rstrip(","), rva)
            body = await tool.verb("decompile", path=path, token=token)
            assert body["coverage"]["status"] == "complete" and "extern" in body["data"]["text"]
        # what is there is code, and the address is one that the disassembler takes
        res = await tool.server.call_tool("bin_manage", {
            "action": "disasm_func", "path": path, "func": rva})
        assert res.structured_content["ok"], res.structured_content


@pytest.mark.parametrize("arch", ["x64", "x86"])
@pytest.mark.parametrize("ngen", [False, True])
async def test_native_methods_of_a_loaded_module(store, arch, ngen):  # noqa: F811
    """Windows has put it at another address, and .NET has made it ready to be called.
    ``ngen``: .NET Framework may load a native image, which lacks the machine code."""
    folder = CSC.parents[2] / ("Framework64" if arch == "x64" else "Framework") / "v4.0.30319"
    shell = POWERSHELL if arch == "x64" else Path(str(POWERSHELL).replace("System32", "SysWOW64"))
    file = folder / "Microsoft.VisualBasic.Activities.Compiler.dll"
    script = (f"$x = [Reflection.Assembly]::LoadFrom('{file}'); $x.GetTypes().Length; "
              "[Console]::ReadLine()")
    proc = subprocess.Popen([str(shell), "-NoProfile", "-NonInteractive", "-Command", script],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
                            env={**os.environ, "COMPLUS_ZapDisable": "" if ngen else "1"},
                            creationflags=0x08000000)
    try:
        in_job(proc)
        assert int(proc.stdout.readline()) > 0
        client = LocalClient(proc.pid)
        async with Program(store, client, pid=proc.pid) as tool:
            rows, limits = [], []
            for where in ({"module": file.name}, {"path": put(store, file)}):
                body = await tool.verb("decompile", type="<Module>", **where)
                assert body["ok"] and "problems" not in body["data"]["items"][0], body
                rows.append(body["data"]["items"][0])
                limits.append(body["coverage"]["limits"])
            live, on_disk = rows
            assert live["native_count"] == on_disk["native_count"] > 200 and limits[1] == []
            if live["image"] == "ngen":
                assert ngen and limits[0] == ["native_elsewhere"]
                assert [line.split()[0] for line in live["native"][:30]] == [
                    line.split()[0] for line in on_disk["native"][:30]]
            else:
                assert live["image"] == "mixed" and limits[0] == []
                assert live["native"] == on_disk["native"]
        client.close()
    finally:
        proc.kill()
        proc.wait()


# --------------------------------------------- references, and this PC's files ----

@pytest.mark.parametrize("variant", ["net48-x64", "net10-x64"])
async def test_references_come_from_the_target_or_not_at_all(
        start_target, store, variant):  # noqa: F811
    """BindingFlags is defined in another assembly. All of them lie on this PC, beside the
    program and in the folders of .NET, so without its name none of those was used."""
    made = start_target(variant)
    async with Program(store, made.client, pid=made.pid) as tool:
        row, _ = await tool.saved(made.manifest["module"])
        named, numbers = "BindingFlags.", "(BindingFlags)"
        where = {"type": "Pry.Fixture.Describer"}
        inside = await tool.text(module=made.manifest["module"], **where)
        assert named in inside and numbers not in inside
        body = await tool.verb("decompile", sha256=row["sha256"], **where)
        assert numbers in body["data"]["text"] and named not in body["data"]["text"]
        missing = body["data"]["items"][0]["references_missing"]
        assert any(name.startswith(("mscorlib,", "System.Runtime,")) for name in missing)


async def test_no_file_is_opened_by_a_name_of_the_target(start_target, store):  # noqa: F811
    """A debugger lists every file that the helper opens or asks for. Files with the
    names of references, and one with documentation, lie where a decompiler looks."""
    if debugger("x64") is None:
        pytest.skip("no x64 cdb.exe (Windows SDK debuggers)")
    made = start_target("net48-x64")
    async with Program(store, made.client, pid=made.pid) as tool:
        row, _ = await tool.saved(made.manifest["module"])
        assert await tool.text(module=PAYLOAD, type=f"{PAYLOAD}.Hidden")     # all code is loaded
        helper, = helpers()
        seen = store / "opened.txt"
        points = "".join(f'bp ntdll!{name} ".printf \\"FILE %msu\\\\n\\", poi(@{reg}+10); gc";'
                         for name, reg in (("NtCreateFile", "r8"), ("NtOpenFile", "r8"),
                                           ("NtQueryAttributesFile", "rcx"),
                                           ("NtQueryFullAttributesFile", "rcx")))
        proc = start_debugger("x64", helper, "-logo", str(seen), "-c", f"{points}.echo READY;g",
                              attach=True, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL)
        try:
            while "READY" not in (seen.read_text(errors="replace") if seen.exists() else ""):
                await asyncio.sleep(0.1)
            text = await tool.text(module=made.manifest["module"], type="Pry.Fixture.Describer")
            assert "BindingFlags." in text                       # so references were looked up
            # The helper opens nothing by itself, so it gets a file: that shows that opening is seen.
            session, = tool.ctx.clr._sessions.values()
            with contextlib.suppress(ClrError):
                await session._host.call("decompile", {"file": str(store / row["path"]), "type": "none"},
                                         memory=None, timeout_s=50)
        finally:
            await tool.ctx.close_clr()                           # ends the helper, and cdb
            proc.kill()
            proc.wait()
            await gone(helper)
    opened = re.findall(r"FILE (.*)", seen.read_text(errors="replace"))
    assert any(row["sha256"] in name for name in opened), opened
    ours = [str(store).lower(), str(HELPERS).lower(), "pry-clrhost-"]
    others = [name for name in opened if not any(part in name.lower() for part in ours)]
    assert not [name for name in others if re.search(r"\.(dll|exe|xml|pdb|winmd)$", name, re.I)], \
        others


# ------------------------------------------------ what it could not see --------

def refuse(client: LocalClient, start: int, end: int) -> None:
    read = client.mem_read

    async def refusing(pid, address, size, space="user", timeout=None, **kw):
        if address < end and start < address + size:
            raise RuntimeError("ReadProcessMemory gle=299")
        return await read(pid, address, size, space, timeout, **kw)

    client.mem_read = refusing


def page_of_code(row: dict, data: bytes) -> tuple[int, str, set[str]] | None:
    """The address of a page with code and nothing that finds the code, a type that has some
    of it, and the methods of this type that have."""
    image = pe.parse(data)
    parsed = dotnet.parse(image)
    base, metadata = int(row["base"], 16), parsed.cor[3]

    def page(rva: int) -> int:
        return base + (rva if row["rebuilt"] else image.rva_to_off(rva)) & ~0xFFF

    taken = {base, page(image.directories[14][0]), *range(page(metadata), page(metadata + parsed.cor[4])
                                                   + 0x1000, 0x1000)}
    first, found = {}, {}
    for method in parsed.listing("methods").rows:
        if method["code"] == "il" and page(method["rva"]) not in taken and "+" not in method["type"]:
            at = first.setdefault(page(method["rva"]), method["type"])
            if at == method["type"]:
                found.setdefault(page(method["rva"]), set()).add(method["name"])
    return next(((at, first[at], names) for at, names in found.items()), None)


@pytest.mark.parametrize("variant", VARIANTS)
async def test_refused_memory(start_target, store, variant):  # noqa: F811
    made = start_target(variant)
    async with Program(store, made.client, pid=made.pid) as tool:
        for module in (made.manifest["module"], "System.Private.CoreLib.dll"):
            whole, data = await tool.saved(module)
            if place := page_of_code(whole, data):
                break
        page, owner, lost = place
        refuse(made.client, page, page + 0x1000)

        body = await tool.verb("dump_assembly", module=module)
        assert body["ok"] and body["coverage"]["status"] == "partial", body
        row, = body["data"]["items"]
        assert row["identical"] is False and row["sha256"] != whole["sha256"]
        piece, = row["unreadable"]
        assert 0 < piece["size"] == row["unreadable_bytes"] <= 0x1000
        saved = (store / row["path"]).read_bytes()
        end = piece["offset"] + piece["size"]
        assert saved[piece["offset"]:end] == bytes(piece["size"])
        assert saved[:piece["offset"]] + saved[end:] == data[:piece["offset"]] + data[end:]

        # the methods in the hole are named
        body = await tool.verb("decompile", module=module, type=owner)
        assert body["ok"] and body["coverage"]["status"] == "partial", body
        problems = body["data"]["items"][0]["problems"]
        assert lost <= {problem["name"] for problem in problems}, problems
        assert all("could not be read" in problem["problem"] for problem in problems), problems
        assert body["warnings"]

        modules = (await tool.call("modules", pid=made.pid, limit=256))["data"]["items"]
        metadata = next(int(m["metadata_va"], 16) for m in modules if m["base"] == whole["base"])
        refuse(made.client, metadata + 0x1000, metadata + 0x1001)
        body = await tool.verb("decompile", module=module, type=owner)
        assert body["ok"] is False and body["error"]["kind"] == "read_failed", body
        body = await tool.verb("dump_assembly", module=module)
        assert "metadata_incomplete" in body["coverage"]["limits"], body

        refuse(made.client, int(whole["base"], 16), int(whole["base"], 16) + 1)
        for action, args in (("dump_assembly", {}), ("decompile", {"type": owner})):
            body = await tool.verb(action, module=whole["base"], **args)
            assert body["ok"] is False and body["error"]["kind"] == "read_failed", body


@pytest.mark.parametrize("variant", ["net48-x86", "net10-x64-winforms"])
async def test_a_tiny_budget(start_target, store, variant):  # noqa: F811
    made = start_target(variant)
    async with Program(store, made.client, pid=made.pid) as tool:
        large = "mscorlib.dll" if "net48" in variant else "System.Windows.Forms.dll"
        for action, args in (("dump_assembly", {}), ("decompile", {"type": "System.String"})):
            body = await tool.verb(action, module=large, options={"max_read_mb": 1}, **args)
            assert body["ok"] is False and body["error"]["kind"] == "bad_arg", body
            assert "budget" in body["error"]["error"] and "max_read_mb" in body["error"]["hint"]
        body = await tool.verb("decompile", module=PAYLOAD, type=f"{PAYLOAD}.Hidden",
                               options={"max_read_mb": 1})
        assert not body["ok"] or COMPUTE in body["data"]["text"]


async def test_out_of_time(start_target, store):  # noqa: F811
    made = start_target("net10-x64-winforms")
    async with Program(store, made.client, pid=made.pid) as tool:
        await tool.call("runtimes", pid=made.pid)
        started = time.monotonic()
        body = await tool.verb("decompile", module="System.Windows.Forms", timeout_s=1.5,
                               type="System.Windows.Forms.DataGridView")
        assert time.monotonic() - started < 8
        if body["ok"]:
            assert body["data"]["text"] is None and body["coverage"]["limits"] == ["timeout"]
        else:
            assert body["error"]["kind"] == "deadline_exceeded" and body["error"]["hint"]
        assert COMPUTE in await tool.text(module=PAYLOAD, type=f"{PAYLOAD}.Hidden")


@pytest.mark.parametrize("action", ["dump_assembly", "decompile"])
async def test_the_process_ends_in_the_middle(start_target, store, action):  # noqa: F811
    made = start_target("net10-x64")
    args = {"type": "System.String"} if action == "decompile" else {}
    async with Program(store, made.client, pid=made.pid) as tool:
        await tool.call("runtimes", pid=made.pid)
        read, reads = made.client.mem_read, 0

        async def dying(*args, **kw):
            nonlocal reads
            reads += 1
            if reads == 40:
                made.proc.kill()
                made.proc.wait()
            return await read(*args, **kw)

        made.client.mem_read = dying
        body = await tool.verb(action, module="System.Private.CoreLib.dll", **args)
        assert reads >= 40
        assert body["error"]["kind"] in ("process_gone", "read_failed") if not body["ok"] \
            else body["coverage"]["status"] == "partial", body
        body = await tool.verb(action, module="System.Private.CoreLib.dll", **args)
        assert body["error"]["kind"] == "process_gone", body


# ------------------------------------------------------------- damaged files ----

@pytest.mark.parametrize("seed", range(4))
async def test_files_damaged_at_random(store, seed):  # noqa: F811
    """Whatever is in the file, there is an answer or a refusal, in time."""
    original = file_of("net10-x64", "pry-clr-fixture.dll")
    if not original.is_file():
        pytest.skip("the test programs are not built: run scripts/build_clr_fixture.ps1")
    data, dice = original.read_bytes(), random.Random(seed)
    image = pe.parse(data)
    start = image.rva_to_off(dotnet.parse(image).cor[3])
    folder = store / "damaged"
    folder.mkdir(exist_ok=True)
    seen: dict[str, int] = {}
    async with Program(store, None) as tool:
        for trial in range(20):
            made = bytearray(data)
            # IL, metadata tables, or anywhere
            low, high = [(0x200, start), (start, start + 0x1800), (0, len(data))][trial % 3]
            for _ in range(dice.choice((1, 5, 50))):
                made[dice.randrange(low, high)] = dice.randrange(256)
            path = folder / f"{seed}-{trial}.dll"
            path.write_bytes(made)
            started = time.monotonic()
            what = dice.choice(({"type": "Pry.Fixture.Known"}, {"type": "Pry.Fixture.Parked"},
                                {"token": 0x06000010}, {"type": "Pry.Fixture.Json"}))
            body = await tool.verb("decompile", path=f"damaged/{path.name}", timeout_s=15, **what)
            assert time.monotonic() - started < 21, (trial, body)
            kind = "ok" if body["ok"] else body["error"]["kind"]
            seen[kind] = seen.get(kind, 0) + 1
            assert kind in ("ok", "bad_arg", "pe_parse", "type_not_found", "member_not_found",
                            "decode_failed", "clr_helper_failed", "deadline_exceeded"), body
    assert seen.get("ok", 0) >= 5, seen
    assert not helpers()
