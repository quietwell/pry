"""debug_manage(action='cmd'): dbgeng answers a missing extension command
("No export X found") as ordinary output. The verb maps it to
kind='dbg_extension_unavailable' with an actionable hint, keeping the raw
output."""
from __future__ import annotations

import pytest

from pry.mcp._error_class import classify
from pry.mcp.error_maps import KNOWN_KINDS
from pry.mcp.tools.debug import _dbg_extension_hint, _dbg_missing_extension


@pytest.mark.parametrize("out, name", [
    ("No export address found", "address"),
    ("No export vad found\n", "vad"),
    ("0:000> !peb\nNo export peb found", "peb"),
    ("No export !analyze found", "analyze"),
])
def test_missing_extension_detected(out, name):
    assert _dbg_missing_extension(out) == name


@pytest.mark.parametrize("out", [
    "", "Module list ok", "export table: no export named x",
    "No export found",   # no name token
])
def test_ordinary_output_not_flagged(out):
    assert _dbg_missing_extension(out) == ""


def test_address_hint_points_at_regions_verb():
    h = _dbg_extension_hint("address")
    assert "memory_manage(action='regions'" in h


def test_vad_hint_says_kernel_debugger_only_and_points_at_vad_verb():
    h = _dbg_extension_hint("vad")
    assert "KERNEL" in h and "memory_manage(action='vad'" in h


def test_generic_hint_mentions_install_and_env():
    h = _dbg_extension_hint("peb")
    assert "Debugging Tools for Windows" in h and "PRY_DBGENG_DIR" in h


def test_kind_registered_and_unavailable():
    assert "dbg_extension_unavailable" in KNOWN_KINDS
    assert classify("dbg_extension_unavailable") == ("unavailable", False)
