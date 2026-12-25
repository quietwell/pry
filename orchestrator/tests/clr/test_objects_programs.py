"""Builds the second test program of the verbs about objects.

``clrhost/tests/ObjectsZoo.cs`` has one of every kind of value that the main
fixture lacks. It goes to ``build/clrhost/fixture/<variant>-objects/`` with the
name of that fixture's program, so the C# tests and :class:`._fixture.Target` start
it like any other variant. Run this file to build all variants; the Python tests
build what they need by themselves.
"""
from __future__ import annotations

import hashlib
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
SOURCE = ROOT / "clrhost" / "tests" / "ObjectsZoo.cs"
BUILD = ROOT / "build" / "clrhost"
VARIANTS = ("net48-x64", "net48-x86", "net10-x64", "net10-x86", "net10-x64-single")

_NO_WINDOW = 0x08000000
_PROJECT = """<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <TargetFramework>net10.0-windows</TargetFramework>
    <OutputType>WinExe</OutputType>
    <AssemblyName>pry-clr-fixture</AssemblyName>
    <LangVersion>5</LangVersion>
    <Nullable>disable</Nullable>
    <ImplicitUsings>disable</ImplicitUsings>
    <AllowUnsafeBlocks>true</AllowUnsafeBlocks>
    <EnableDefaultCompileItems>false</EnableDefaultCompileItems>
    <DefineConstants>$(DefineConstants);OBJECTS_ZOO</DefineConstants>
    <SatelliteResourceLanguages>en</SatelliteResourceLanguages>
    <RuntimeIdentifier>win-{arch}</RuntimeIdentifier>
    <SelfContained>true</SelfContained>
    <PublishSingleFile>{single}</PublishSingleFile>
    <InvariantGlobalization>true</InvariantGlobalization>
  </PropertyGroup>
  <ItemGroup><Compile Include="{source}" /></ItemGroup>
</Project>
"""


def name_of(variant: str) -> str:
    return f"{variant}-objects"


def _dotnet() -> Path | None:
    for folder in (os.environ.get("PRY_DOTNET_ROOT"),
                   Path.home() / ".pry" / "toolchains" / "dotnet-10"):
        if folder and (Path(folder) / "dotnet.exe").is_file():
            return Path(folder) / "dotnet.exe"
    return None


def build(variant: str) -> str:
    """Why this variant cannot be had; empty when it is there."""
    if sys.platform != "win32":
        return "Windows only"
    out = BUILD / "fixture" / name_of(variant)
    stamp = hashlib.sha256(SOURCE.read_bytes() + _PROJECT.encode()).hexdigest()
    if (out / "zoo.sha256").is_file() and (out / "zoo.sha256").read_text() == stamp:
        return ""
    arch = "x64" if "x64" in variant else "x86"
    work = BUILD / "obj" / "objects" / variant
    work.mkdir(parents=True, exist_ok=True)
    out.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    if variant.startswith("net48"):
        csc = Path(os.environ["SystemRoot"], "Microsoft.NET",
                   "Framework64" if arch == "x64" else "Framework", "v4.0.30319", "csc.exe")
        if not csc.is_file():
            return f"no {arch} csc.exe of .NET Framework 4"
        command = [str(csc), "/nologo", "/target:winexe", f"/platform:{arch}", "/optimize+", "/unsafe",
                   "/langversion:5", "/define:OBJECTS_ZOO", "/nowarn:0067,0414,0649",
                   f"/out:{out / 'pry-clr-fixture.exe'}", str(SOURCE)]
    else:
        dotnet = _dotnet()
        if dotnet is None:
            return "no .NET 10 SDK: set PRY_DOTNET_ROOT"
        # its own folder, below no Directory.Build.props of another program
        (work / "Directory.Build.props").write_text("<Project />")
        (work / "nuget.config").write_bytes((ROOT / "clrhost" / "nuget.config").read_bytes())
        project = work / "zoo.csproj"
        project.write_text(_PROJECT.format(arch=arch, source=SOURCE,
                                           single=str("single" in variant).lower()))
        env.update(DOTNET_ROOT=str(dotnet.parent), DOTNET_CLI_TELEMETRY_OPTOUT="1", DOTNET_NOLOGO="1")
        command = [str(dotnet), "publish", str(project), "-c", "Release", "-o", str(out),
                   "-nodeReuse:false", "-p:UseSharedCompilation=false", "-v:minimal"]
    done = subprocess.run(command, cwd=work, env=env, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                          errors="replace", creationflags=_NO_WINDOW, timeout=600)
    assert done.returncode == 0, f"{variant} does not compile:\n{done.stdout}"
    (out / "zoo.sha256").write_text(stamp)
    return ""


@pytest.mark.skipif(sys.platform != "win32", reason="Windows only")
@pytest.mark.parametrize("variant", VARIANTS)
def test_the_program_builds(variant):
    reason = build(variant)
    if reason:
        pytest.skip(reason)
    assert (BUILD / "fixture" / name_of(variant) / "pry-clr-fixture.exe").is_file()


if __name__ == "__main__":
    for each in sys.argv[1:] or VARIANTS:
        started = time.monotonic()
        print(each, build(each) or f"built in {time.monotonic() - started:.0f} s", flush=True)
