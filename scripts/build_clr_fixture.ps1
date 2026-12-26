param(
    [string[]]$Variant = @(),
    [Alias("DotnetRoot")]
    [string]$Dotnet = "",
    [int]$Parallel = 4
)

# Builds the clr_manage test programs into build/clrhost/fixture/<variant>/:
# clrhost/fixture/Fixture.cs, and ObjectsZoo.cs as the variants *-objects. The .NET Framework variants use the C#
# compiler inside Windows; the .NET 10 ones need the .NET 10 SDK, taken from
# -Dotnet (dotnet.exe or its folder), PRY_DOTNET_ROOT, ~\.pry\toolchains\dotnet-10
# or PATH.
# A variant that cannot be built here is skipped and named. The exit code is 1
# when a build failed.

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$source = Join-Path $root "clrhost\fixture"
$build = Join-Path $root "build\clrhost"
$known = @("net48-x64", "net48-x86", "net10-x64", "net10-x86", "net10-x64-single",
           "net48-x64-winforms", "net48-x86-winforms", "net10-x64-winforms",
           "net48-x64-objects", "net48-x86-objects", "net10-x64-objects", "net10-x86-objects",
           "net10-x64-single-objects")
if (-not $Variant) { $Variant = $known }
$Variant = @($Variant | ForEach-Object { $_ -split "," } | Where-Object { $_ })
foreach ($name in $Variant) {
    if ($known -notcontains $name) { throw "unknown variant '$name'; known: $($known -join ', ')" }
}

function Find-Csc([string]$arch) {
    $folder = if ($arch -eq "x64") { "Framework64" } else { "Framework" }
    $path = Join-Path $env:SystemRoot "Microsoft.NET\$folder\v4.0.30319\csc.exe"
    if (Test-Path $path) { return $path }
    return ""
}

# The same in build.ps1 and build_clrhost.ps1.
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

# Quoted, because a path may contain spaces and Start-Process does not quote.
function Join-Arguments([string[]]$list) {
    return ($list | ForEach-Object { if ($_ -match "\s") { '"' + $_ + '"' } else { $_ } }) -join " "
}

function Get-SourceName([string]$variant) {
    if ($variant -like "*-objects") { return "ObjectsZoo.cs" }
    return "Fixture.cs"
}

# The tests refuse a program that was built from other files than these. Line endings do
# not count, because git may change them; tests/clr/_fixture.py reckons in the same way.
function Get-SourceStamp([string]$variant) {
    $names = "Directory.Build.props", (Get-SourceName $variant), "pry-clr-fixture.csproj"
    $bytes = [Text.Encoding]::GetEncoding(28591)      # Latin-1: each byte is one character
    $sha256 = [Security.Cryptography.SHA256]::Create()
    return ($names | ForEach-Object {
        $text = $bytes.GetString([IO.File]::ReadAllBytes((Join-Path $source $_))).Replace("`r`n", "`n")
        [BitConverter]::ToString($sha256.ComputeHash($bytes.GetBytes($text))).Replace("-", "").ToLowerInvariant() + "  " + $_
    }) -join "`n"
}

$logs = Join-Path $build "obj\fixture\logs"
New-Item -ItemType Directory -Force -Path $logs | Out-Null
$skipped = @{}
$failed = @()

# The assemblies that the two programs load from memory. The same bytes for all variants.
$csc = Find-Csc "x64"
if (-not $csc) { $csc = Find-Csc "x86" }
if (-not $csc) {
    Write-Host "SKIPPED all variants: no csc.exe of .NET Framework 4 in $env:SystemRoot" -ForegroundColor Yellow
    exit 0
}
$payloads = Join-Path $build "obj\fixture\payload-$PID"
New-Item -ItemType Directory -Force -Path $payloads | Out-Null
$payloadOf = @{ "Fixture.cs" = "Pry.Fixture.Payload.dll"; "ObjectsZoo.cs" = "Pry.Zoo.Plug.dll" }
foreach ($name in @($payloadOf.Keys)) {
    $payloadOf[$name] = Join-Path $payloads $payloadOf[$name]
    & $csc /nologo /target:library /platform:anycpu /optimize+ /warn:4 /warnaserror+ /langversion:5 `
        /define:PAYLOAD "/out:$($payloadOf[$name])" (Join-Path $source $name)
    if ($LASTEXITCODE -ne 0) { throw "the payload assembly of $name does not compile" }
}

$sdk = ""
if ($Variant -match "^net10") { $sdk = Find-Dotnet }
if ($sdk) {
    $env:DOTNET_ROOT = Split-Path -Parent $sdk
    $env:DOTNET_CLI_TELEMETRY_OPTOUT = "1"
    $env:DOTNET_NOLOGO = "1"
    # no build servers that stay behind
    $env:MSBUILDDISABLENODEREUSE = "1"
}

$queue = New-Object System.Collections.Queue
foreach ($name in $Variant) {
    $out = Join-Path $build "fixture\$name"
    $arch = if ($name -match "x64") { "x64" } else { "x86" }
    $payload = $payloadOf[(Get-SourceName $name)]
    if ($name -like "net48*") {
        $tool = Find-Csc $arch
        if (-not $tool) { $skipped[$name] = "no $arch csc.exe of .NET Framework 4"; continue }
        $arguments = @("/nologo", "/target:winexe", "/platform:$arch", "/optimize+", "/debug:pdbonly", "/warn:4",
                       "/warnaserror+", "/langversion:5", "/resource:$payload,payload", "/out:$out\pry-clr-fixture.exe")
        if ($name -like "*winforms") {
            $arguments += "/define:WINFORMS", "/r:System.Windows.Forms.dll", "/r:System.Drawing.dll"
        }
        if ($name -like "*-objects") { $arguments += "/unsafe", "/nowarn:0067,0169,0414,0649" }
        $arguments += (Join-Path $source (Get-SourceName $name))
    } else {
        $tool = $sdk
        if (-not $tool) { $skipped[$name] = "no .NET 10 SDK; pass -Dotnet"; continue }
        $arguments = @("publish", (Join-Path $source "pry-clr-fixture.csproj"), "-c", "Release", "-o", $out,
                       "-p:FixtureVariant=$name", "-p:FixturePayload=$payload", "-p:UseSharedCompilation=false",
                       "-nodeReuse:false", "-v:minimal")
    }
    $queue.Enqueue(@{ Name = $name; Out = $out; Tool = $tool; Arguments = (Join-Arguments $arguments) })
}

$running = @()
while ($queue.Count -or $running) {
    while ($queue.Count -and $running.Count -lt $Parallel) {
        $job = $queue.Dequeue()
        if (Test-Path $job.Out) { Remove-Item -Recurse -Force $job.Out }
        New-Item -ItemType Directory -Force -Path $job.Out | Out-Null
        $job.Log = Join-Path $logs "$($job.Name).log"
        $job.Process = Start-Process -FilePath $job.Tool -ArgumentList $job.Arguments -NoNewWindow -PassThru `
            -WorkingDirectory $source -RedirectStandardOutput $job.Log -RedirectStandardError "$($job.Log).err"
        $null = $job.Process.Handle      # keeps the exit code readable
        $running += $job
    }
    foreach ($job in @($running | Where-Object { $_.Process.HasExited })) {
        $running = @($running | Where-Object { $_.Name -ne $job.Name })
        if ($job.Process.ExitCode -eq 0 -and (Test-Path (Join-Path $job.Out "pry-clr-fixture.exe"))) {
            [IO.File]::WriteAllText((Join-Path $job.Out "source.sha256"), (Get-SourceStamp $job.Name) + "`n")
            Write-Host "built   $($job.Name)"
        } else {
            $failed += $job.Name
            Write-Host "FAILED  $($job.Name), exit code $($job.Process.ExitCode)" -ForegroundColor Red
            Get-Content $job.Log, "$($job.Log).err" | Write-Host
        }
    }
    Start-Sleep -Milliseconds 100
}
Remove-Item -Recurse -Force $payloads

foreach ($name in $skipped.Keys) {
    Write-Host "SKIPPED $name`: $($skipped[$name])" -ForegroundColor Yellow
}
if ($failed) { exit 1 }
