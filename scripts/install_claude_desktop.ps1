# Register pry in Claude Desktop (%APPDATA%\Claude\claude_desktop_config.json).
#
# Thin wrapper kept for old docs and muscle memory: the work is done by
# `pry clients add claude-desktop`, which keeps the other mcpServers entries
# and the file's formatting, backs the file up first, and is safe to re-run.
# For every other client (Claude Code, opencode, Kilo, Cursor, Devin,
# Antigravity, pi) use `pry clients add` directly.
#
#   powershell -ExecutionPolicy Bypass -File scripts\install_claude_desktop.ps1
#   powershell -ExecutionPolicy Bypass -File scripts\install_claude_desktop.ps1 -Url http://127.0.0.1:8765/mcp
#   powershell -ExecutionPolicy Bypass -File scripts\install_claude_desktop.ps1 -StdioFallback
#   powershell -ExecutionPolicy Bypass -File scripts\install_claude_desktop.ps1 -Remove
#
# -StdioFallback wraps the endpoint through `npx mcp-remote` for Claude
# Desktop builds that predate streamable-HTTP support.

param(
    [string]$Url = "http://127.0.0.1:8765/mcp",
    [string]$Name = "pry",
    [switch]$StdioFallback,
    [switch]$Remove
)

$ErrorActionPreference = "Stop"
$repo = Split-Path -Parent $PSScriptRoot
$orch = Join-Path $repo "orchestrator"
$pryExe = Join-Path $orch ".venv\Scripts\pry.exe"
$py = Join-Path $orch ".venv\Scripts\python.exe"

if ($Remove) {
    $cliArgs = @("clients", "remove", "claude-desktop", "--name", $Name)
} else {
    $form = if ($StdioFallback) { "--stdio-fallback" } else { "--http" }
    $cliArgs = @("clients", "add", "claude-desktop", "--url", $Url, "--name", $Name, $form)
}

if (Test-Path $pryExe) {
    & $pryExe @cliArgs
} elseif (Test-Path $py) {
    & $py -m pry.cli @cliArgs
} else {
    & uv run --project $orch pry @cliArgs
}
exit $LASTEXITCODE
