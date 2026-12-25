"""How the tests call the verbs about objects before ``clr_manage`` knows them.

``Rig.call`` has the call path of the tool and the shape of ``Tool.call`` in
test_clr_real.py: once the verbs are wired in, that one can take its place. Has no
tests of its own."""
from __future__ import annotations

import math
import re
import subprocess
from pathlib import Path
from typing import Any

import _catalog
import pytest

from pry.mcp.tools._runtime.guard import _guard
from pry.mcp.tools.clr import _objects
from pry.mcp.tools.clr._common import Look, Page
from pry.mcp.tools.mem.heap_open import Refused

from . import test_objects_programs as programs
from ._fixture import Target, start_debugger, unavailable


class Rig:
    def __init__(self, store: Path, client: Any) -> None:
        self.ctx = _catalog._minimal_context()
        self.ctx.cfg.artifacts.dir = str(store)
        if client is not None:
            self.ctx.session.clients["lab.user"] = client

    async def call(self, action: str, *, pid: int = 0, path: str = "", sha256: str = "",
                   name: str = "user", limit: int = 0, offset: int = 0, filter: str = "",
                   fields: list[str] | None = None, summary: bool = False, options: Any = None,
                   timeout_s: float = 45.0, runtime: int = -1, **own: Any) -> dict:
        async def run() -> str:
            try:
                look = await Look.at(self.ctx, action, pid=pid, path=path, sha256=sha256, name=name,
                                     timeout_s=timeout_s, options=options)
                return await _objects.VERBS[action](
                    look, Page(limit, offset, fields, filter, summary), runtime=runtime, **own)
            except Refused as refused:
                return refused.body

        res = await _guard(self.ctx, "clr_manage", action, {"action": action, "pid": pid,
                           "name": name, "fields": fields or [], "filter": filter}, run)
        return res.structured_content

    async def __aenter__(self) -> Rig:
        return self

    async def __aexit__(self, *_exc: object) -> None:
        await self.ctx.close_clr()


def zoo(variant: str, *args: str) -> Target:
    """The second test program; the test is skipped where it cannot be built."""
    reason = programs.build(variant)
    if reason:
        pytest.skip(reason)
    return Target(programs.name_of(variant), *args)


def fixture_program(variant: str, *args: str) -> Target:
    reason = unavailable(variant)
    if reason:
        pytest.skip(reason)
    return Target(variant, *args)


def dump_of(target: Target, store: Path) -> str:
    """A full dump of the target, as path= takes it."""
    from .test_clr_real import write_dump
    (store / "dumps").mkdir(exist_ok=True)
    name = f"dumps/{target.variant}-{target.pid}.dmp"
    if target.manifest["arch"] == "x64":
        write_dump(target.pid, store / name)
        return name
    # only a 32-bit program writes a usable dump of one
    proc = start_debugger("x86", target.pid, "-c", f".dump /ma {store / name};q",
                          stdin=subprocess.DEVNULL)
    try:
        out, _ = proc.communicate(timeout=120)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
    assert (store / name).is_file(), out
    return name


def whole(value: Any) -> int:
    """A whole number of an answer: one that JSON readers would round comes as hex."""
    return int(value, 16) if isinstance(value, str) else value


def text_of(row: dict) -> str:
    """A value in the words of the zoo's manifest; for one with parts, its kind."""
    kind, value = row["kind"], row.get("value")
    if kind in ("null", "object", "struct", "array", "delegate", "unreadable", "uninitialized",
                "unstable", "in_window"):
        assert value is None, row
        return kind
    if kind == "string":
        return f"string:{value}"
    if kind == "char":
        return f"char:{chr(row['code'])}"
    if kind == "bool":
        return "true" if value else "false"
    if kind == "enum":
        return f"{whole(value)} {row['label'] or whole(value)}"
    if kind == "number":
        return str(value if not isinstance(value, str) or not value.lstrip("-").startswith("0x")
                   else whole(value))
    if kind == "datetime":
        found = re.fullmatch(r"([^.Z+]+?)(?:\.(\d+))?(Z|[+-]\d\d:\d\d)?", value)
        assert found, row
        text = f"{found[1]}.{(found[2] or '').ljust(7, '0')}"
        assert (found[3] == "Z") == (row["clock"] == "utc"), row
        return text + (found[3] if row["clock"] == "offset" else f" {row['clock'].capitalize()}")
    assert kind in ("decimal", "timespan", "guid", "pointer"), row
    return str(value)


def is_same(row: dict, wanted: str) -> bool:
    """Whether a row says what .NET says; it writes the last digit of a float in its own way."""
    text = text_of(row)
    if text == wanted:
        return True
    if row["kind"] != "number" or not isinstance(row["value"], float):
        return False
    single = row["type"] == "System.Single"
    return math.isclose(row["value"], float(wanted), rel_tol=1e-7 if single else 0.0, abs_tol=0.0)
