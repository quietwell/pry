param(
    [string]$Dotnet = "",
    [string]$Configuration = "Release",
    [ValidateSet("all", "win-x64", "win-x86")]
    [string]$Runtime = "all",
    [switch]$UpdateLock
)

# Builds the .NET inspection helper (clrhost/) into build/clrhost/<runtime>/pry-clrhost.exe.
# Self-contained: the PC that runs it needs no .NET. There is one per bitness, because
# Microsoft's debugging DLL loads only into a process of the target's own bitness.

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$project = Join-Path $root "clrhost\src\pry-clrhost.csproj"

if (-not $Dotnet) {
    $Dotnet = Join-Path $env:USERPROFILE ".pry\toolchains\dotnet-10\dotnet.exe"
    if (-not (Test-Path $Dotnet)) {
        $onPath = Get-Command dotnet -ErrorAction SilentlyContinue
        if (-not $onPath) { throw "no .NET 10 SDK found: pass -Dotnet <path to dotnet.exe>" }
        $Dotnet = $onPath.Source
    }
}
$sdks = & $Dotnet --list-sdks
if (-not ($sdks -match "^10\.")) { throw "$Dotnet has no .NET 10 SDK (found: $($sdks -join '; '))" }

$env:DOTNET_CLI_TELEMETRY_OPTOUT = "1"
$env:DOTNET_NOLOGO = "1"
$env:DOTNET_ROOT = Split-Path -Parent $Dotnet

# The lock file pins every package by hash; -UpdateLock is for a deliberate version change.
if ($UpdateLock) { & $Dotnet restore $project --force-evaluate } else { & $Dotnet restore $project --locked-mode }
if ($LASTEXITCODE -ne 0) { throw "restore failed" }

$runtimes = if ($Runtime -eq "all") { @("win-x64", "win-x86") } else { @($Runtime) }
foreach ($rid in $runtimes) {
    $out = Join-Path $root "build\clrhost\$rid"
    # A leftover file of an older build would be shipped along.
    if (Test-Path $out) { Remove-Item -Recurse -Force $out }
    & $Dotnet publish $project -c $Configuration -r $rid --no-restore -o $out
    if ($LASTEXITCODE -ne 0) { throw "publish failed for $rid" }
    $exe = Join-Path $out "pry-clrhost.exe"
    if (-not (Test-Path $exe)) { throw "missing after publish: $exe" }
    Write-Host "built $exe"
}
