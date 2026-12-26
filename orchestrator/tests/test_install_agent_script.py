"""install_agent_service.ps1 on a machine without the legacy tasks.

Runs only the script's own function, with the script's error settings; no
service or task is created or changed.
"""
from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

_SCRIPT = (Path(__file__).resolve().parents[2]
           / "scripts" / "install_agent_service.ps1")

pytestmark = pytest.mark.skipif(
    sys.platform != "win32" or shutil.which("powershell") is None,
    reason="needs Windows PowerShell")


def test_missing_legacy_task_does_not_stop_the_install():
    run = f"""
$ErrorActionPreference = "Stop"
$ast = [Management.Automation.Language.Parser]::ParseFile('{_SCRIPT}', [ref]$null, [ref]$null)
$fn = $ast.FindAll({{ $args[0] -is [Management.Automation.Language.FunctionDefinitionAst] }}, $false)
. ([scriptblock]::Create(($fn | Where-Object Name -eq 'Remove-LegacyTask').Extent.Text))
Remove-LegacyTask "pry-test-no-such-task"
"still running"
"""
    r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive",
                        "-Command", run], capture_output=True, text=True,
                       timeout=60)
    assert r.stdout.strip() == "still running", r.stderr


def test_the_old_service_is_removed_last():
    """Whatever can fail runs before the existing service is deleted."""
    body = _SCRIPT.read_text(encoding="utf-8")
    remove = body.index('\nRemove-ServiceIfExists "PryAgent"')
    assert body.index("\n    Remove-LegacyTask $legacy") < remove
    assert body.index("sc.exe create PryAgent") > remove
    code = [ln for ln in body.splitlines() if not ln.strip().startswith("#")]
    assert not any("2>$null" in ln for ln in code)
