param(
    [ValidateSet("all", "user", "driver", "clrhost", "orchestrator")]
    [string]$Target = "all",
    [string]$Configuration = "Release",
    [Alias("DotnetRoot")]
    [string]$Dotnet = "",
    [switch]$SkipVcpkgCheck
)

# Pry build orchestrator: python stubs -> cmake (comm/exerciser/
# driver_mapper/agent) -> driver (WDK via cmake) -> .NET inspection helper
# (clrhost, .NET 10 SDK) -> orchestrator env sync.

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$presets = Join-Path $root "CMakePresets.json"
$failures = @()
$skipped = @()

function Invoke-Step([string]$name, [scriptblock]$body) {
    Write-Host ""
    Write-Host "==> $name" -ForegroundColor Cyan
    & $body
    if ($LASTEXITCODE -and $LASTEXITCODE -ne 0) {
        Write-Host "    step FAILED: $name" -ForegroundColor Red
        $script:failures += $name
    }
}

# Empty when there is no .NET 10 SDK. The same in build_clrhost.ps1 and build_clr_fixture.ps1.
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

# 1) python stubs (checked in, but regenerate to stay in sync)
if ($Target -ne "clrhost") {
    Invoke-Step "proto -> python stubs" {
        & (Join-Path $PSScriptRoot "gen_proto.ps1")
    }
}

# 2) vcpkg grpc presence
if (-not $SkipVcpkgCheck -and $Target -ne "clrhost") {
    Invoke-Step "vcpkg grpc check" {
        $env:VCPKG_DOWNLOADS = "C:\vcpkg-downloads"
        if (-not (Test-Path $env:VCPKG_DOWNLOADS)) {
            New-Item -ItemType Directory -Force -Path $env:VCPKG_DOWNLOADS | Out-Null
        }
        # CMakePresets.json pins the toolchain at D:/vcpkg; fall back to the
        # classic C:\vcpkg only when neither VCPKG_ROOT nor D:\vcpkg exists.
        $vcpkgRoot = if ($env:VCPKG_ROOT) { $env:VCPKG_ROOT }
                     elseif (Test-Path "D:\vcpkg\vcpkg.exe") { "D:\vcpkg" }
                     else { "C:\vcpkg" }
        $grpcInstalled = Test-Path (Join-Path $vcpkgRoot "installed\x64-windows-static-release\share\grpc\grpcConfig.cmake")
        if (-not $grpcInstalled) {
            Write-Host "    grpc:x64-windows-static not installed yet; building it now (this is slow on first run)" -ForegroundColor Yellow
            Write-Host "    (VCPKG_DOWNLOADS moved to NTFS C:\ - exFAT volumes break vcpkg tool extraction)" -ForegroundColor Yellow
            & (Join-Path $vcpkgRoot "vcpkg.exe") install grpc:x64-windows-static-release --overlay-ports="$root\vcpkg-overlays"
        }
    }

    # proc_trace store (agent/src/trace) links SQLite from the same triplet. Check it
    # here so the configure step does not fail with a bare find_package error.
    Invoke-Step "vcpkg sqlite3 check" {
        $vcpkgRoot = if ($env:VCPKG_ROOT) { $env:VCPKG_ROOT }
                     elseif (Test-Path "D:\vcpkg\vcpkg.exe") { "D:\vcpkg" }
                     else { "C:\vcpkg" }
        $sqliteInstalled = Test-Path (Join-Path $vcpkgRoot "installed\x64-windows-static-release\share\unofficial-sqlite3\unofficial-sqlite3-config.cmake")
        if (-not $sqliteInstalled) {
            Write-Host "    sqlite3:x64-windows-static-release is not installed; the proc_trace store needs it." -ForegroundColor Yellow
            Write-Host "    Install it once with: vcpkg install sqlite3:x64-windows-static-release" -ForegroundColor Yellow
            throw "sqlite3:x64-windows-static-release missing under $vcpkgRoot"
        }
    }
}

# 3) cmake configure + build
if ($Target -in @("all", "user")) {
    Invoke-Step "cmake configure (user-mode)" {
        cmake --preset win64-user -S $root -B (Join-Path $root "build")
    }
    Invoke-Step "cmake build (user-mode: comm, exerciser, driver_mapper, agent)" {
        cmake --build --preset win64-user-release
    }
}

if ($Target -in @("all", "driver")) {
    Invoke-Step "cmake configure (driver)" {
        cmake --preset win64 -S $root -B (Join-Path $root "build")
    }
    Invoke-Step "cmake build (pry_driver.sys)" {
        cmake --build --preset win64-release --target pry_driver
    }
}

# 4) .NET inspection helper (clr_manage). The rest of pry works without it, so
# a missing SDK is an error only when the helper was asked for.
if ($Target -in @("all", "clrhost")) {
    $sdk = Find-Dotnet
    if ($sdk) {
        Invoke-Step "dotnet publish (.NET inspection helper: pry-clrhost.exe, x64 and x86)" {
            try {
                & (Join-Path $PSScriptRoot "build_clrhost.ps1") -Dotnet $sdk -Configuration $Configuration
            } catch {
                Write-Host "    $_" -ForegroundColor Red
                $global:LASTEXITCODE = 1
            }
        }
    } else {
        Write-Host ""
        Write-Host "==> .NET inspection helper (pry-clrhost.exe): NOT BUILT, no .NET 10 SDK found" -ForegroundColor Yellow
        Write-Host "    Without it clr_manage answers 'clr_helper_missing'; everything else works." -ForegroundColor Yellow
        Write-Host "    Install the SDK (docs\CLR.md) or pass -Dotnet <dotnet.exe or its folder>, then run:" -ForegroundColor Yellow
        Write-Host "    .\scripts\build.ps1 -Target clrhost" -ForegroundColor Yellow
        if ($Target -eq "clrhost") { $failures += "no .NET 10 SDK for the .NET inspection helper" }
        else { $skipped += ".NET inspection helper (no .NET 10 SDK)" }
    }
}

# 5) orchestrator env
if ($Target -in @("all", "orchestrator")) {
    Invoke-Step "uv sync (orchestrator)" {
        Push-Location (Join-Path $root "orchestrator")
        try {
            # uv emits progress on stderr; with $ErrorActionPreference=Stop
            # each stderr line otherwise aborts the build. Merge to stdout.
            # codegen (keystone/unicorn/speakeasy) backs emulate_manage and
            # memory_manage assemble; a plain `--extra dev` sync uninstalls it.
            cmd /c "uv sync --extra dev --extra codegen 2>&1"
        } finally { Pop-Location }
    }
}

Write-Host ""
if ($failures.Count) {
    Write-Host "BUILD FAILED: $($failures -join ', ')" -ForegroundColor Red
    exit 1
}
Write-Host "BUILD OK" -ForegroundColor Green
if ($skipped.Count) { Write-Host "  NOT BUILT: $($skipped -join ', ')" -ForegroundColor Yellow }
Write-Host "  build\tools\Release\drv_exerciser.exe   (driver IOCTL gate - run on the target first)"
Write-Host "  build\driver_mapper\Release\driver_mapper.exe  (manual-map loader - needs driver_helper.sys beside it)"
Write-Host "  build\agent\Release\pry_agent.exe"
Write-Host "  build\driver\Release\pry_driver.sys  (test-signed only; TESTSIGNING ON on target)"
Write-Host "  build\clrhost\win-x64, win-x86\pry-clrhost.exe  (clr_manage; runs on this PC, not on the target)"
