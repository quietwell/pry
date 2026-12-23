"""The setup line pry adds to PowerShell must not break the script it is added
to: ``using`` and ``param()`` only work as the first statements."""

from __future__ import annotations

import base64
import os
import subprocess
from pathlib import Path

import pytest

from pry.powershell import PREAMBLE, with_preamble

POWERSHELL = Path(os.environ.get("SystemRoot", "C:/Windows"),
                  "System32/WindowsPowerShell/v1.0/powershell.exe")

SCRIPTS = {
    "plain": '"grüße"',
    "param": "param($x = 'grüße')\n$x",
    "param on one line": "param($x = 'grüße'); $x",
    "help and requires": "<# .SYNOPSIS\n param(x) #>\n#requires -version 5\n"
                         "param(\n  # a ) in a comment\n  $x = 'grüße'\n)\n$x",
    "advanced": "[CmdletBinding()]\n[OutputType([string])]\nparam(\n"
                "  [ValidateSet('grüße', \")\")] [string] $x = 'grüße',\n"
                "  $y = $(if (1) { ')' })\n)\n$x",
    "using": "using namespace System.Text\nparam($x = 'grüße')\n"
             "[StringBuilder]::new($x).ToString()",
    "type first": "[string]::Concat('grü', 'ße')",
}


@pytest.mark.parametrize("name", SCRIPTS)
def test_the_line_goes_where_powershell_allows_it(name):
    assert PREAMBLE in with_preamble(SCRIPTS[name])


@pytest.mark.skipif(not POWERSHELL.is_file(), reason="needs Windows PowerShell")
@pytest.mark.parametrize("name", SCRIPTS)
def test_the_script_still_runs(name):
    code = base64.b64encode(with_preamble(SCRIPTS[name]).encode("utf-16-le")).decode()
    ran = subprocess.run([str(POWERSHELL), "-NoProfile", "-NonInteractive",
                          "-OutputFormat", "Text", "-EncodedCommand", code],
                         capture_output=True, timeout=60)
    assert ran.stdout.decode("utf-8").strip() == "grüße", ran.stderr
    assert not ran.stderr.strip()


@pytest.mark.parametrize("script", [
    "begin { 1 } process { 2 } end { 3 }", "param($x)\nprocess { $_ }", "param($x"])
def test_a_script_without_room_for_it_stays_as_it_is(script):
    assert with_preamble(script) == script


def test_it_is_added_once():
    once = with_preamble("param($x)\n$x")
    assert with_preamble(once) == once
