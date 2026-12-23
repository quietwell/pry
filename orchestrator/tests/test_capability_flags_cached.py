"""A verb gated on an agent capability reads the flag from the session's
cached machine info. A flag nobody stores there reads as 0, and the verb is
refused on every agent (heap_attrib was)."""

from __future__ import annotations

import ast
import inspect
import re
from pathlib import Path

import pytest

import pry
from pry.session.machines import SessionMachinesMixin

SRC = Path(pry.__file__).parent
STORERS = ("session/connect.py", "session/endpoint_heal.py",
           "mcp/tools/target/status.py")


def _gate_flags() -> set[str]:
    """The flags read from the cache. Files that never touch it ask the agent
    for its status on each call."""
    found: set[str] = set()
    for path in (SRC / "mcp" / "tools" / "mem").glob("*.py"):
        text = path.read_text(encoding="utf-8")
        if "_machine_info" in text:
            found |= set(re.findall(r'\.get\(\s*"(\w+_version)"\)', text))
    return found


def test_the_scan_sees_the_known_gates() -> None:
    assert {"scan_service_version", "pointer_map_version",
            "dissect_version"} <= _gate_flags()


def test_every_gate_flag_can_be_cached() -> None:
    params = inspect.signature(
        SessionMachinesMixin.note_machine_identity).parameters
    assert _gate_flags() <= set(params)


@pytest.mark.parametrize("rel", STORERS)
def test_every_storer_passes_every_gate_flag(rel: str) -> None:
    calls = [
        {kw.arg for kw in node.keywords}
        for node in ast.walk(ast.parse((SRC / rel).read_text(encoding="utf-8")))
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "note_machine_identity"]
    assert calls, f"{rel} no longer stores the machine identity"
    for passed in calls:
        assert _gate_flags() <= passed
