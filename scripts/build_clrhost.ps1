param(
    [Alias("DotnetRoot")]
    [string]$Dotnet = "",
    [string]$Configuration = "Release",
    [ValidateSet("all", "win-x64", "win-x86")]
    [string]$Runtime = "all",
    [switch]$UpdateLock
)

# Builds the .NET inspection helper (clrhost/) into build/clrhost/<runtime>/pry-clrhost.exe.
# Self-contained: the PC that runs it needs no .NET. There is one per bitness, because
# Microsoft's debugging DLL loads only into a process of the target's own bitness.
#
# The .NET 10 SDK is taken from -Dotnet (dotnet.exe or its folder), PRY_DOTNET_ROOT,
# ~\.pry\toolchains\dotnet-10 or PATH.
#
# The old helper stays until the new one is complete, and is never changed: both are
# whole folders that get renamed. When it is in use, the exit code is 1.

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$project = Join-Path $root "clrhost\src\pry-clrhost.csproj"
$build = Join-Path $root "build\clrhost"
$work = Join-Path $build "obj\helper"        # holds new-<runtime> and, for a moment, old-<runtime>

# The same in build.ps1 and build_clr_fixture.ps1.
function Find-Dotnet {
    $places = @($env:PRY_DOTNET_ROOT, (Join-Path $env:USERPROFILE ".pry\toolchains\dotnet-10"), "dotnet.exe")
    if ($Dotnet) { $places = @($Dotnet) }
    foreach ($place in $places | Where-Object { $_ }) {
        if (Test-Path $place -PathType Container) { $place = Join-Path $place "dotnet.exe" }
        $found = Get-Command $place -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($found -and ((& $found.Source --list-sdks) -match "^10\.")) { return $found.Source }
    }
    return ""
}

# Windows' own answer to "who uses these files": it also knows the processes of other users.
Add-Type -Namespace PryBuild -Name RestartManager -MemberDefinition @'
[StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
public struct Info {
    public int Id; public System.Runtime.InteropServices.ComTypes.FILETIME Started;
    [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)] public string Name;
    [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 64)] public string Service;
    public int Type; public int Status; public int Session; public int Restartable;
}
[DllImport("rstrtmgr", CharSet = CharSet.Unicode)]
static extern int RmStartSession(out uint session, int flags, System.Text.StringBuilder key);
[DllImport("rstrtmgr", CharSet = CharSet.Unicode)]
static extern int RmRegisterResources(uint session, int files, string[] names, int processes, IntPtr ids, int services, IntPtr serviceNames);
[DllImport("rstrtmgr")]
static extern int RmGetList(uint session, out int needed, ref int count, [In, Out] Info[] list, out int reasons);
[DllImport("rstrtmgr")]
static extern int RmEndSession(uint session);

public static Info[] UsersOf(string[] files) {
    uint session;
    int error = RmStartSession(out session, 0, new System.Text.StringBuilder(33));
    if (error != 0) throw new System.ComponentModel.Win32Exception(error);
    try {
        error = RmRegisterResources(session, files.Length, files, 0, IntPtr.Zero, 0, IntPtr.Zero);
        for (int needed = 8; error == 0; ) {
            int count = needed, reasons;
            Info[] list = new Info[count];
            error = RmGetList(session, out needed, ref count, list, out reasons);
            if (error == 234) { error = 0; needed += 8; continue; }      // there are more of them
            if (error == 0) { Array.Resize(ref list, count); return list; }
        }
        throw new System.ComponentModel.Win32Exception(error);
    } finally { RmEndSession(session); }
}
'@

function Stop-Build([string[]]$lines) {
    $lines | ForEach-Object { Write-Host $_ -ForegroundColor Red }
    exit 1
}

function Assert-NotInUse {
    foreach ($rid in $runtimes) {
        $out = Join-Path $build $rid
        if (-not (Test-Path $out)) { continue }
        $files = [string[]]@(Get-ChildItem $out -Recurse -File | ForEach-Object { $_.FullName })
        if (-not $files) { continue }
        $users = [PryBuild.RestartManager]::UsersOf($files)
        if (-not $users) { continue }
        $names = foreach ($user in $users) {
            $process = Get-CimInstance Win32_Process -Filter "ProcessId = $($user.Id)"
            $parent = if ($process) { Get-CimInstance Win32_Process -Filter "ProcessId = $($process.ParentProcessId)" }
            $name = if ($process) { $process.Name } else { $user.Name }
            "    $name (process $($user.Id))" + $(if ($parent) { ", started by $($parent.Name) (process $($parent.ProcessId))" })
        }
        Stop-Build (@("The helper in $out is in use, so it was not replaced:") + $names +
            "End that program and build again. For pry-clrhost.exe: stop pry (pry stop).",
            "The old helper is still complete.")
    }
}

# A virus scanner may still be busy with the new files, so this tries for some seconds.
function Move-Folder([string]$from, [string]$to) {
    for ($try = 1; ; $try++) {
        try { [IO.Directory]::Move($from, $to); return }
        catch { if ($try -eq 20) { throw }; Start-Sleep -Milliseconds 250 }
    }
}

$sdk = Find-Dotnet
if (-not $sdk) { throw "no .NET 10 SDK found: pass -Dotnet <dotnet.exe or its folder> or set PRY_DOTNET_ROOT" }
$env:DOTNET_CLI_TELEMETRY_OPTOUT = "1"
$env:DOTNET_NOLOGO = "1"
$env:DOTNET_ROOT = Split-Path -Parent $sdk

$runtimes = if ($Runtime -eq "all") { @("win-x64", "win-x86") } else { @($Runtime) }
Assert-NotInUse

if (Test-Path $work) {
    # Left by a build that was ended in the middle, perhaps between two renames.
    foreach ($old in Get-ChildItem $work -Directory -Filter "old-*") {
        $out = Join-Path $build $old.Name.Substring(4)
        if (-not (Test-Path $out)) { Move-Folder $old.FullName $out }
    }
    Remove-Item -Recurse -Force $work
}

# The lock file pins every package by hash; -UpdateLock is for a deliberate version change.
if ($UpdateLock) { & $sdk restore $project --force-evaluate } else { & $sdk restore $project --locked-mode }
if ($LASTEXITCODE -ne 0) { throw "restore failed" }

foreach ($rid in $runtimes) {
    $new = Join-Path $work "new-$rid"
    & $sdk publish $project -c $Configuration -r $rid --no-restore -o $new
    if ($LASTEXITCODE -ne 0) { throw "publish failed for $rid" }
    foreach ($name in "pry-clrhost.exe", "LICENSE", "THIRD-PARTY-NOTICES.md") {
        if (-not (Test-Path (Join-Path $new $name))) { throw "missing after publish: $new\$name" }
    }
    # The licence notice says that they are not there.
    if (Get-ChildItem $new | Where-Object { $_.Name -match "^(mscordaccore|mscordbi|createdump)" }) {
        throw "the debugging files of .NET are in $new again: look at LeaveOutDebuggingFiles in $project"
    }
}

Assert-NotInUse                              # one may have started meanwhile
try {
    foreach ($rid in $runtimes) {
        $out = Join-Path $build $rid
        if (Test-Path $out) { Move-Folder $out "$work\old-$rid" }
        Move-Folder "$work\new-$rid" $out
    }
} catch {
    $why = "The helper in $out was not replaced: $($_.Exception.GetBaseException().Message)"
    foreach ($rid in $runtimes | Where-Object { Test-Path "$work\old-$_" }) {
        $out = Join-Path $build $rid
        if (Test-Path $out) { Move-Folder $out "$work\new-$rid" }
        Move-Folder "$work\old-$rid" $out
    }
    Stop-Build $why,
        "Something uses that folder; a terminal or an Explorer window may be open in it. Close it and build again.",
        "The old helper is still complete."
}
Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
foreach ($rid in $runtimes) { Write-Host "built $(Join-Path $build $rid)\pry-clrhost.exe" }
