"""What the tests of the verbs about objects share: their programs, dumps of them, and
how a row of an answer compares with what .NET says of the value."""
from __future__ import annotations

import math
import re
import subprocess
from pathlib import Path
from typing import Any

import pytest

from ._fixture import Target, start_debugger, unavailable
from .test_clr_real import write_dump


def zoo(variant: str, *args: str) -> Target:
    """The second test program, ObjectsZoo.cs."""
    return fixture_program(f"{variant}-objects", *args)


def fixture_program(variant: str, *args: str) -> Target:
    reason = unavailable(variant)
    if reason:
        pytest.skip(reason)
    return Target(variant, *args)


def dump_of(target: Target, store: Path) -> str:
    """A full dump of the target, as path= takes it."""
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
