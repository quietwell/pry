# mitm_target.ps1 - target-side logic for pry's mitm_manage (system-root trust).
#
# Runs on the LAB VM as SYSTEM (uploaded + invoked through the kernel agent's
# exec path; later re-invoked by the scheduled-task janitor). Windows
# PowerShell 5.1 compatible: no ?:, ??, && or ||.
#
# Actions: begin | end | tick | sweep | audit | renew
#   begin  validate CA, preflight proxy, journal, arm janitor task, import CA
#          into the root store, apply proxy (+QUIC block); rolls back on any
#          failure (fail-closed).
#   end    restore proxy (only if still our value), remove firewall rule and
#          CA, verify, unregister the janitor ONLY after verified clean.
#   tick   janitor: tear down when expired, when the proxy has been
#          unreachable for >= GraceSeconds, or when the journal is gone but
#          the task args still identify the session.
#   sweep  remove every PRY-MITM-* cert / task / firewall rule by name
#          (proxy is never guessed here: reported as proxy_unknown_owner).
#   audit  read-only residue report.
#   renew  extend expires_utc (never beyond the CA's notAfter).
#
# Output: ONE JSON object on the last stdout line:
#   {ok, action, session_id, steps:[{name,ok,detail}], residue:[...], state, ...}
# Exit 0 whenever the request was handled (even ok=false); non-zero only when
# the script itself crashes.
#
# Test parameters (-CertStore, -ProxyRegRoot, -PolicyRegRoot, -TaskPrefix,
# -Root, -NowUtc, -NoTask, -NoFirewall, -NoAcl, -SkipWinHttp) let the unit
# tests run against a throwaway store / registry root.

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('begin', 'end', 'tick', 'sweep', 'audit', 'renew')]
    [string]$Action,
    [string]$SessionId = '',
    [string]$CertPath = '',
    [string]$Thumbprint = '',
    [string]$ProxyHost = '',
    [int]$ProxyPort = 0,
    [int]$TtlSeconds = 1800,
    [int]$GraceSeconds = 120,
    [int]$MaxTtlSeconds = 14400,
    [int]$BlockQuic = 1,
    [string]$Root = 'C:\ProgramData\pry\mitm',
    [string]$CertStore = 'LocalMachine\Root',
    [string]$ProxyRegRoot = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings',
    [string]$PolicyRegRoot = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings',
    [string]$WinHttpRegPath = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\Connections',
    [string]$UserHiveRoot = 'Registry::HKEY_USERS',
    [string]$TaskPrefix = 'PRY-MITM-',
    [string]$NowUtc = '',
    [string]$FailAt = '',
    [switch]$NoTask,
    [switch]$NoFirewall,
    [switch]$NoAcl,
    [switch]$SkipWinHttp
)

$ErrorActionPreference = 'Stop'
$Root = $Root.TrimEnd([char]92)
$ProgressPreference = 'SilentlyContinue'
$script:Version = '1'
$script:SubjectPrefix = 'PRY-MITM-'
$script:Steps = New-Object System.Collections.ArrayList
$script:Mutex = $null
$script:SlackSeconds = 600
$script:ScriptSelf = $PSCommandPath

# ---------------------------------------------------------------- helpers --

function Get-Now {
    if ($NowUtc) {
        return [datetime]::Parse($NowUtc, [Globalization.CultureInfo]::InvariantCulture,
            [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal)
    }
    return [datetime]::UtcNow
}

function Format-Utc([datetime]$d) { return $d.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') }

function ConvertFrom-Utc([string]$s) {
    if (-not $s) { return $null }
    return [datetime]::Parse($s, [Globalization.CultureInfo]::InvariantCulture,
        [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal)
}

# Test hook: -FailAt <step> makes begin throw at that step (rollback tests).
function Test-Fail([string]$Step) { if ($FailAt -and ($FailAt -eq $Step)) { throw "injected failure at $Step" } }

function Add-Step([string]$Name, [bool]$Ok, [string]$Detail = '') {
    [void]$script:Steps.Add([ordered]@{ name = $Name; ok = $Ok; detail = $Detail })
}

function Get-Sha256Hex([string]$Text) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $b = $sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Text))
        return (($b | ForEach-Object { $_.ToString('x2') }) -join '')
    } finally { $sha.Dispose() }
}

function ConvertTo-Hash($o) {
    if ($null -eq $o) { return $null }
    if ($o -is [System.Management.Automation.PSCustomObject]) {
        $h = [ordered]@{}
        foreach ($p in $o.PSObject.Properties) { $h[$p.Name] = ConvertTo-Hash $p.Value }
        return $h
    }
    if ($o -is [System.Collections.IDictionary]) {
        $h = [ordered]@{}
        foreach ($k in $o.Keys) { $h[$k] = ConvertTo-Hash $o[$k] }
        return $h
    }
    if (($o -is [System.Collections.IEnumerable]) -and ($o -isnot [string])) {
        $l = New-Object System.Collections.ArrayList
        foreach ($i in $o) { [void]$l.Add((ConvertTo-Hash $i)) }
        return , $l.ToArray()
    }
    return $o
}

function Test-ValidArgs {
    # Values end up in a scheduled-task command line: validate strictly.
    if ($SessionId -and $SessionId -notmatch '^[A-Za-z0-9-]{8,64}$') { throw "bad SessionId" }
    if ($Thumbprint -and $Thumbprint -notmatch '^[0-9A-Fa-f]{40}$') { throw "bad Thumbprint" }
    if ($ProxyHost -and $ProxyHost -notmatch '^[A-Za-z0-9.\-:\[\]]{1,253}$') { throw "bad ProxyHost" }
    if ($ProxyPort -lt 0 -or $ProxyPort -gt 65535) { throw "bad ProxyPort" }
    if ($Root -match '["`$;&|<>]') { throw "bad Root" }
    if ($CertStore -notmatch '^(LocalMachine|CurrentUser)\\[A-Za-z0-9_ -]{1,64}$') { throw "bad CertStore" }
    if ($TaskPrefix -notmatch '^[A-Za-z0-9_-]{1,40}$') { throw "bad TaskPrefix" }
}

function Get-S8 { return $SessionId.Substring(0, [Math]::Min(8, $SessionId.Length)) }
function Get-TaskName([string]$Sid) { return $TaskPrefix + $Sid.Substring(0, [Math]::Min(8, $Sid.Length)) }
function Get-FwName([string]$Sid) { return (Get-TaskName $Sid) + '-quic' }

# Serialise begin/end/tick/... (janitor tick vs. orchestrator-driven end).
function Enter-Lock([int]$Seconds) {
    $created = $false
    $name = 'Global\PRY-MITM-LOCK'
    if ($TaskPrefix -ne 'PRY-MITM-') { $name = 'Global\' + $TaskPrefix + 'LOCK' }
    $script:Mutex = New-Object System.Threading.Mutex($false, $name, [ref]$created)
    $got = $false
    try { $got = $script:Mutex.WaitOne($Seconds * 1000) }
    catch [System.Threading.AbandonedMutexException] { $got = $true }
    if (-not $got) { throw "lock_timeout" }
}
function Exit-Lock {
    if ($script:Mutex) { try { $script:Mutex.ReleaseMutex() } catch {}; $script:Mutex.Dispose(); $script:Mutex = $null }
}

# ---------------------------------------------------------------- journal --
# Two slots (session.json, session.json.b). Each file is
#   {"checksum":"<sha256 of body>","body":"<journal JSON text>"}
# written tmp -> rename. The valid slot with the highest seq wins.

function Get-SlotPaths { return @((Join-Path $Root 'session.json'), (Join-Path $Root 'session.json.b')) }

function Read-Slot([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) { return $null }
    try {
        $raw = [IO.File]::ReadAllText($Path, [Text.Encoding]::UTF8)
        $o = $raw | ConvertFrom-Json
        if (-not $o -or -not $o.body -or -not $o.checksum) { return $null }
        if ((Get-Sha256Hex ([string]$o.body)) -ne ([string]$o.checksum)) { return $null }
        $j = ConvertTo-Hash ([string]$o.body | ConvertFrom-Json)
        if (-not $j.session_id) { return $null }
        return $j
    } catch { return $null }
}

function Read-Journal {
    $paths = Get-SlotPaths
    $a = Read-Slot $paths[0]
    $b = Read-Slot $paths[1]
    if ($a -and $b) { if ([int64]$b.seq -gt [int64]$a.seq) { return $b } else { return $a } }
    if ($a) { return $a }
    return $b
}

function Write-Journal($J) {
    if (-not (Test-Path -LiteralPath $Root)) { New-Item -ItemType Directory -Path $Root -Force | Out-Null }
    $paths = Get-SlotPaths
    $a = Read-Slot $paths[0]
    $b = Read-Slot $paths[1]
    $maxSeq = [int64]0
    if ($a) { $maxSeq = [int64]$a.seq }
    if ($b -and [int64]$b.seq -gt $maxSeq) { $maxSeq = [int64]$b.seq }
    # write into the slot that does NOT hold the newest valid copy
    $target = $paths[0]
    if ($a -and (-not $b -or [int64]$a.seq -ge [int64]$b.seq)) { $target = $paths[1] }
    $J['seq'] = $maxSeq + 1
    $J['updated_utc'] = Format-Utc (Get-Now)
    $body = $J | ConvertTo-Json -Depth 12 -Compress
    $file = ([ordered]@{ checksum = (Get-Sha256Hex $body); body = $body }) | ConvertTo-Json -Compress
    $tmp = $target + '.tmp'
    $fs = New-Object IO.FileStream($tmp, [IO.FileMode]::Create, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try {
        $bytes = (New-Object Text.UTF8Encoding($false)).GetBytes($file)
        $fs.Write($bytes, 0, $bytes.Length)
        $fs.Flush($true)
    } finally { $fs.Dispose() }
    if (Test-Path -LiteralPath $target) { [IO.File]::Replace($tmp, $target, [NullString]::Value) }
    else { Move-Item -LiteralPath $tmp -Destination $target -Force }
}

function Remove-JournalFiles {
    foreach ($p in (Get-SlotPaths)) {
        foreach ($f in @($p, ($p + '.tmp'))) {
            if (Test-Path -LiteralPath $f) { Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue }
        }
    }
}

function Set-RootAcl {
    if ($NoAcl) { return }
    $out = & icacls.exe $Root /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)(F)' '*S-1-5-32-544:(OI)(CI)(F)' 2>&1
    if ($LASTEXITCODE -ne 0) { throw "icacls failed: $out" }
}

# --------------------------------------------------------------- registry --

function Get-RegSnap([string]$Path, [string]$Name) {
    $s = [ordered]@{ path = $Path; name = $Name; exists = $false; kind = ''; value = $null }
    try {
        if (-not (Test-Path -LiteralPath $Path)) { return $s }
        $k = Get-Item -LiteralPath $Path
        if (@($k.GetValueNames()) -notcontains $Name) { return $s }
        $s.exists = $true
        $s.kind = $k.GetValueKind($Name).ToString()
        $v = $k.GetValue($Name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        if ($v -is [byte[]]) { $v = [Convert]::ToBase64String($v) }
        $s.value = $v
    } catch {}
    return $s
}

function Write-Reg([string]$Path, [string]$Name, [string]$Kind, $Value) {
    if (-not (Test-Path -LiteralPath $Path)) { New-Item -Path $Path -Force | Out-Null }
    if ($Kind -eq 'Binary') { $Value = [Convert]::FromBase64String([string]$Value) }
    elseif ($Kind -eq 'DWord') { $Value = [int]$Value }
    New-ItemProperty -LiteralPath $Path -Name $Name -Value $Value -PropertyType $Kind -Force | Out-Null
}

function Restore-RegSnap($Snap) {
    if (-not $Snap.exists) {
        if (Test-Path -LiteralPath $Snap.path) {
            Remove-ItemProperty -LiteralPath $Snap.path -Name $Snap.name -ErrorAction SilentlyContinue
        }
        return
    }
    Write-Reg $Snap.path $Snap.name $Snap.kind $Snap.value
}

function Test-SnapEqual($A, $B) {
    if ([bool]$A.exists -ne [bool]$B.exists) { return $false }
    if (-not $A.exists) { return $true }
    return ([string]$A.value -ceq [string]$B.value)
}

# WinINet's authoritative machine-wide setting is the binary
# Connections\DefaultConnectionSettings blob (T0 spike, 2026-11-30: with only the
# ProxyEnable/ProxyServer strings neither SYSTEM nor a logged-on user ever used
# the proxy). Layout: u32 0x46, u32 counter, u32 flags (1 direct, 2 proxy, 4 PAC,
# 8 autodetect), then length-prefixed ASCII proxy / bypass / PAC strings, then 32
# zero bytes. Returned as base64 (the journal and Write-Reg carry Binary as base64).
function New-ConnBlobB64([string]$Server) {
    $prev = Get-RegSnap $WinHttpRegPath 'DefaultConnectionSettings'
    $counter = 1
    if ($prev.exists -and $prev.kind -eq 'Binary') {
        $pb = [Convert]::FromBase64String([string]$prev.value)
        if ($pb.Length -ge 8) { $counter = [BitConverter]::ToInt32($pb, 4) + 1 }
    }
    $ms = New-Object IO.MemoryStream
    $bw = New-Object IO.BinaryWriter($ms)
    $bw.Write([int32]0x46); $bw.Write([int32]$counter); $bw.Write([int32]3)
    $sb = [Text.Encoding]::ASCII.GetBytes($Server); $bw.Write([int32]$sb.Length); $bw.Write($sb)
    # The bypass list carries an ownership marker (a never-resolving *.invalid
    # host) so a journal-less sweep/audit can still recognise OUR proxy blob.
    $s8 = $SessionId.Substring(0, [Math]::Min(8, $SessionId.Length))
    $bb = [Text.Encoding]::ASCII.GetBytes("<local>;pry-mitm-$s8.invalid"); $bw.Write([int32]$bb.Length); $bw.Write($bb)
    $bw.Write([int32]0)
    $bw.Write((New-Object byte[] 32))
    $bw.Flush()
    return [Convert]::ToBase64String($ms.ToArray())
}

# Returns the proxy server string of our connection blob (recognised by the
# ownership marker), or $null when the machine blob is not ours / absent.
function Get-OurConnServer {
    $cb = Get-RegSnap $WinHttpRegPath 'DefaultConnectionSettings'
    if (-not ($cb.exists -and $cb.kind -eq 'Binary')) { return $null }
    $b = [Convert]::FromBase64String([string]$cb.value)
    $txt = [Text.Encoding]::ASCII.GetString($b)
    if ($txt.IndexOf('pry-mitm-') -lt 0 -or $b.Length -lt 16) { return $null }
    $n = [BitConverter]::ToInt32($b, 12)
    if ($n -lt 1 -or (16 + $n) -gt $b.Length) { return $null }
    return [Text.Encoding]::ASCII.GetString($b, 16, $n)
}

# Journal lost: the prior proxy value is unknowable, so fail OPEN. Only acts on
# a blob carrying our marker. Returns $true when something was disabled.
function Disable-OurProxy($Residue) {
    $srv = Get-OurConnServer
    if (-not $srv) { return $false }
    Remove-ItemProperty -LiteralPath $WinHttpRegPath -Name 'DefaultConnectionSettings' -ErrorAction SilentlyContinue
    $cur = Get-RegSnap $ProxyRegRoot 'ProxyServer'
    if ($cur.exists -and ([string]$cur.value -ceq $srv)) {
        Write-Reg $ProxyRegRoot 'ProxyEnable' 'DWord' 0
        Remove-ItemProperty -LiteralPath $ProxyRegRoot -Name 'ProxyServer' -ErrorAction SilentlyContinue
    }
    $pol = Get-RegSnap $PolicyRegRoot 'ProxySettingsPerUser'
    if ($pol.exists -and [string]$pol.value -eq '0') {
        Remove-ItemProperty -LiteralPath $PolicyRegRoot -Name 'ProxySettingsPerUser' -ErrorAction SilentlyContinue
    }
    $w = Get-WinHttpSnap
    if ($w.exists -and $w.kind -eq 'Binary') {
        $wt = [Text.Encoding]::ASCII.GetString([Convert]::FromBase64String([string]$w.value))
        if ($wt.Contains($srv)) {
            if ($SkipWinHttp) { Remove-ItemProperty -LiteralPath $WinHttpRegPath -Name 'WinHttpSettings' -ErrorAction SilentlyContinue }
            else { & netsh.exe winhttp reset proxy | Out-Null }
        }
    }
    Add-Step 'proxy_restore:marker_fallback' $true "journal lost: machine proxy blob carried our marker ($srv), disabled (prior value unknown)"
    [void]$Residue.Add('proxy_prior_unknown_disabled')
    return $true
}

function Get-ManagedEntries {
    $srv = "$ProxyHost`:$ProxyPort"
    return @(
        @{ root = $PolicyRegRoot; name = 'ProxySettingsPerUser'; kind = 'DWord'; value = 0 },
        @{ root = $ProxyRegRoot; name = 'ProxyEnable'; kind = 'DWord'; value = 1 },
        @{ root = $ProxyRegRoot; name = 'ProxyServer'; kind = 'String'; value = $srv },
        @{ root = $ProxyRegRoot; name = 'AutoConfigURL'; kind = 'String'; value = $null },
        @{ root = $WinHttpRegPath; name = 'DefaultConnectionSettings'; kind = 'Binary'; value = (New-ConnBlobB64 $srv) }
    )
}

function Get-WinHttpSnap { return (Get-RegSnap $WinHttpRegPath 'WinHttpSettings') }

# ------------------------------------------------------------------- certs --

function Open-Store([bool]$ReadOnly) {
    $p = $CertStore.Split('\')
    $s = New-Object Security.Cryptography.X509Certificates.X509Store($p[1], $p[0])
    if ($ReadOnly) { $s.Open('ReadOnly') } else { $s.Open('ReadWrite') }
    return $s
}

# .NET renders Subject in reverse RDN order, so never match on the string:
# compare the simple (CN) name.
function Test-CnPrefix($Cert, [string]$Prefix) {
    $cn = $Cert.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)
    return ($cn -and $cn.StartsWith($Prefix))
}

function Find-StoreCerts([string]$Thumb, [string]$SubjectPrefixMatch) {
    $s = Open-Store $true
    try {
        $r = New-Object System.Collections.ArrayList
        foreach ($c in $s.Certificates) {
            $hit = $false
            if ($Thumb -and ($c.Thumbprint -ieq $Thumb)) { $hit = $true }
            if ($SubjectPrefixMatch -and (Test-CnPrefix $c $SubjectPrefixMatch)) { $hit = $true }
            if ($hit) { [void]$r.Add(@{ thumbprint = $c.Thumbprint.ToUpper(); subject = $c.Subject; not_after = (Format-Utc $c.NotAfter) }) }
        }
        return $r.ToArray()
    } finally { $s.Close() }
}

function Remove-StoreCerts([string]$Thumb, [string]$SubjectPrefixMatch) {
    $removed = New-Object System.Collections.ArrayList
    $s = Open-Store $false
    try {
        $victims = @()
        foreach ($c in $s.Certificates) {
            if ($Thumb -and ($c.Thumbprint -ieq $Thumb)) { $victims += $c }
            elseif ($SubjectPrefixMatch -and (Test-CnPrefix $c $SubjectPrefixMatch)) { $victims += $c }
        }
        foreach ($c in $victims) { $s.Remove($c); [void]$removed.Add($c.Thumbprint.ToUpper()) }
    } finally { $s.Close() }
    return $removed.ToArray()
}

# The target-side CA guard: never install a root that is not clearly one of ours.
function Test-CaGuard($Cert) {
    $now = Get-Now
    $cn = $Cert.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)
    if (-not $cn -or -not $cn.StartsWith($script:SubjectPrefix)) { return "ca_guard: subject must start with CN=$($script:SubjectPrefix)" }
    if ($SessionId -and ($cn -ne ($script:SubjectPrefix + (Get-S8)))) { return "ca_guard: subject does not match session id" }
    $bc = $Cert.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.19' } | Select-Object -First 1
    if (-not $bc) { return 'ca_guard: no BasicConstraints' }
    $bc = [Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]$bc
    if (-not $bc.CertificateAuthority) { return 'ca_guard: not a CA' }
    if (-not $bc.HasPathLengthConstraint -or $bc.PathLengthConstraint -ne 0) { return 'ca_guard: pathlen must be 0' }
    $nc = $Cert.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.30' } | Select-Object -First 1
    if (-not $nc) { return 'ca_guard: no NameConstraints' }
    if (-not $nc.Critical) { return 'ca_guard: NameConstraints not critical' }
    if ($nc.RawData.Length -lt 6) { return 'ca_guard: NameConstraints empty' }
    if ($Cert.NotAfter.ToUniversalTime() -le $now) { return 'ca_guard: certificate already expired' }
    if ($Cert.NotAfter.ToUniversalTime() -gt $now.AddSeconds($MaxTtlSeconds + $script:SlackSeconds)) { return 'ca_guard: validity exceeds max ttl' }
    if ($Cert.NotBefore.ToUniversalTime() -gt $now.AddSeconds($script:SlackSeconds)) { return 'ca_guard: not yet valid' }
    if ($Thumbprint -and ($Cert.Thumbprint -ine $Thumbprint)) { return 'ca_guard: thumbprint mismatch' }
    return ''
}

# --------------------------------------------------------- tasks / firewall --

function Get-JanitorArgs([string]$Sid, [string]$Thumb, [string]$PHost, [int]$PPort, [string]$ScriptFile) {
    $a = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$ScriptFile`" -Action tick -SessionId $Sid -Thumbprint $Thumb -ProxyHost $PHost -ProxyPort $PPort -GraceSeconds $GraceSeconds -MaxTtlSeconds $MaxTtlSeconds -Root `"$Root`" -CertStore `"$CertStore`" -ProxyRegRoot `"$ProxyRegRoot`" -PolicyRegRoot `"$PolicyRegRoot`" -WinHttpRegPath `"$WinHttpRegPath`" -TaskPrefix $TaskPrefix"
    if ($SkipWinHttp) { $a += ' -SkipWinHttp' }
    if ($NoFirewall) { $a += ' -NoFirewall' }
    if ($NoAcl) { $a += ' -NoAcl' }
    return $a
}

function Register-Janitor([string]$Sid, [string]$Thumb, [string]$PHost, [int]$PPort, [string]$ScriptFile) {
    $name = Get-TaskName $Sid
    $act = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument (Get-JanitorArgs $Sid $Thumb $PHost $PPort $ScriptFile)
    $t1 = New-ScheduledTaskTrigger -Once -At ((Get-Date).AddMinutes(1)) -RepetitionInterval (New-TimeSpan -Minutes 1) -RepetitionDuration (New-TimeSpan -Days 30)
    $t2 = New-ScheduledTaskTrigger -AtStartup
    $pr = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $st = New-ScheduledTaskSettingsSet -StartWhenAvailable -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 5) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    Register-ScheduledTask -TaskName $name -Action $act -Trigger @($t1, $t2) -Principal $pr -Settings $st -Force | Out-Null
    $t = Get-ScheduledTask -TaskName $name -ErrorAction Stop
    if ($t.State -eq 'Disabled') { throw 'janitor task registered but disabled' }
    return $name
}

function Get-JanitorTasks([string]$Name) {
    if ($NoTask) { return @() }
    $pat = $TaskPrefix + '*'
    if ($Name) { $pat = $Name }
    return @(Get-ScheduledTask -TaskName $pat -ErrorAction SilentlyContinue)
}

function Remove-JanitorTasks([string]$Name) {
    if ($NoTask) { return }
    foreach ($t in (Get-JanitorTasks $Name)) { Unregister-ScheduledTask -TaskName $t.TaskName -Confirm:$false -ErrorAction Stop }
}

function Get-FwRules([string]$Name) {
    if ($NoFirewall) { return @() }
    $pat = $TaskPrefix + '*'
    if ($Name) { $pat = $Name }
    return @(Get-NetFirewallRule -Name $pat -ErrorAction SilentlyContinue)
}

function Remove-FwRules([string]$Name) {
    if ($NoFirewall) { return }
    foreach ($r in (Get-FwRules $Name)) { Remove-NetFirewallRule -Name $r.Name -ErrorAction Stop }
}

function Test-ProxyReachable([string]$PHost, [int]$PPort) {
    if (-not $PHost -or $PPort -le 0) { return $false }
    $c = New-Object System.Net.Sockets.TcpClient
    try {
        $iar = $c.BeginConnect($PHost, $PPort, $null, $null)
        if (-not $iar.AsyncWaitHandle.WaitOne(3000)) { return $false }
        $c.EndConnect($iar)
        return $c.Connected
    } catch { return $false } finally { $c.Close() }
}

# ---------------------------------------------------------------- teardown --

# Returns @{ residue=@(...); blocking=@(...) }. Every sub-step is isolated:
# one failing never prevents the others.
function Invoke-Teardown($J, [string]$FallbackHint) {
    $sid = [string]$J.session_id
    $thumb = [string]$J.thumbprint
    $s8 = $sid.Substring(0, [Math]::Min(8, $sid.Length))
    $residue = New-Object System.Collections.ArrayList
    $blocking = New-Object System.Collections.ArrayList

    if ($J.Contains('state') -and $J.state -ne 'teardown' -and $J.state -ne 'clean') {
        $J.state = 'teardown'; $J.pending = 'teardown'
        try { Write-Journal $J } catch { Add-Step 'journal_teardown' $false $_.Exception.Message }
    }

    # 1. proxy (only if the current value is still the one we applied)
    try {
        $px = $null
        if ($J.Contains('proxy')) { $px = $J.proxy }
        if ($px) {
            $entries = @($px.entries | Where-Object { $_ })
            [array]::Reverse($entries)
            foreach ($e in $entries) {
                if (-not $e.applied) { continue }   # never written
                $cur = Get-RegSnap $e.prior.path $e.prior.name
                if (Test-SnapEqual $cur $e.applied) {
                    Restore-RegSnap $e.prior
                    $chk = Get-RegSnap $e.prior.path $e.prior.name
                    if (-not (Test-SnapEqual $chk $e.prior)) { [void]$residue.Add("proxy_not_restored:$($e.prior.name)"); [void]$blocking.Add("proxy_not_restored:$($e.prior.name)") }
                    else { Add-Step "proxy_restore:$($e.prior.name)" $true 'restored' }
                } elseif (Test-SnapEqual $cur $e.prior) {
                    Add-Step "proxy_restore:$($e.prior.name)" $true 'already at prior value'
                } else {
                    [void]$residue.Add("proxy_drift:$($e.prior.name)")
                    Add-Step "proxy_restore:$($e.prior.name)" $true 'value changed since arming - left untouched (proxy_drift)'
                }
            }
            if ($px.winhttp -and $px.winhttp.applied) {
                $curW = Get-WinHttpSnap
                if (Test-SnapEqual $curW $px.winhttp.applied) {
                    Restore-RegSnap $px.winhttp.prior
                    Add-Step 'proxy_restore:winhttp' $true 'restored'
                } elseif (Test-SnapEqual $curW $px.winhttp.prior) {
                    Add-Step 'proxy_restore:winhttp' $true 'already at prior value'
                } else {
                    [void]$residue.Add('proxy_drift:winhttp')
                    Add-Step 'proxy_restore:winhttp' $true 'value changed since arming - left untouched (proxy_drift)'
                }
            }
            foreach ($k in @($px.keys_created)) {
                if ($k -and (Test-Path -LiteralPath $k)) {
                    $it = Get-Item -LiteralPath $k
                    if ($it.ValueCount -eq 0 -and $it.SubKeyCount -eq 0) { Remove-Item -LiteralPath $k -Force -ErrorAction SilentlyContinue }
                }
            }
        } elseif (Disable-OurProxy $residue) {
            # journal lost, recognised by the ownership marker in the machine blob
        } elseif ($FallbackHint) {
            # Journal lost but the task args told us our proxy endpoint: if the
            # machine proxy still points exactly there, fail open (disable it).
            $cur = Get-RegSnap $ProxyRegRoot 'ProxyServer'
            if ($cur.exists -and ([string]$cur.value -ceq $FallbackHint)) {
                Write-Reg $ProxyRegRoot 'ProxyEnable' 'DWord' 0
                Remove-ItemProperty -LiteralPath $ProxyRegRoot -Name 'ProxyServer' -ErrorAction SilentlyContinue
                Add-Step 'proxy_restore:fallback' $true 'journal lost: proxy pointed at our endpoint, disabled (prior value unknown)'
                [void]$residue.Add('proxy_prior_unknown_disabled')
            } else {
                Add-Step 'proxy_restore:fallback' $true 'journal lost: proxy does not match our endpoint, untouched'
            }
            $cb = Get-RegSnap $WinHttpRegPath 'DefaultConnectionSettings'
            if ($cb.exists -and $cb.kind -eq 'Binary') {
                $ctxt = [Text.Encoding]::ASCII.GetString([Convert]::FromBase64String([string]$cb.value))
                if ($ctxt.Contains($FallbackHint)) {
                    Remove-ItemProperty -LiteralPath $WinHttpRegPath -Name 'DefaultConnectionSettings' -ErrorAction SilentlyContinue
                    Add-Step 'proxy_restore:connblob_fallback' $true 'journal lost: connection blob pointed at our endpoint, removed (prior value unknown)'
                    [void]$residue.Add('proxy_prior_unknown_disabled')
                }
            }
            $w = Get-WinHttpSnap
            if ($w.exists -and $w.kind -eq 'Binary') {
                $txt = [Text.Encoding]::ASCII.GetString([Convert]::FromBase64String([string]$w.value))
                if ($txt.Contains($FallbackHint)) {
                    if ($SkipWinHttp) { Remove-ItemProperty -LiteralPath $WinHttpRegPath -Name 'WinHttpSettings' -ErrorAction SilentlyContinue }
                    else { & netsh.exe winhttp reset proxy | Out-Null }
                    Add-Step 'proxy_restore:winhttp_fallback' $true 'winhttp pointed at our endpoint, reset'
                }
            }
            if ($residue -contains 'proxy_prior_unknown_disabled') {
                $pol = Get-RegSnap $PolicyRegRoot 'ProxySettingsPerUser'
                if ($pol.exists -and [string]$pol.value -eq '0') {
                    Remove-ItemProperty -LiteralPath $PolicyRegRoot -Name 'ProxySettingsPerUser' -ErrorAction SilentlyContinue
                }
            }
        } else {
            Add-Step 'proxy_restore' $true 'no journal and no endpoint hint: proxy settings not guessed, untouched'
        }
    } catch { Add-Step 'proxy_restore' $false $_.Exception.Message; [void]$blocking.Add('proxy_restore_error') ; [void]$residue.Add('proxy_restore_error') }

    # 2. firewall
    try {
        Remove-FwRules (Get-FwName $sid)
        if ($J.fw_rules) { foreach ($n in @($J.fw_rules)) { if ($n) { Remove-FwRules ([string]$n) } } }
        Add-Step 'firewall_remove' $true ''
    } catch { Add-Step 'firewall_remove' $false $_.Exception.Message }

    # 3. certificate
    try {
        if ($thumb) { $gone = Remove-StoreCerts $thumb '' } else { $gone = Remove-StoreCerts '' ($script:SubjectPrefix + $s8) }
        Add-Step 'cert_remove' $true ("removed=" + (@($gone) -join ','))
    } catch { Add-Step 'cert_remove' $false $_.Exception.Message }

    # 4. verify
    try {
        if ($thumb) { $left = Find-StoreCerts $thumb '' } else { $left = Find-StoreCerts '' ($script:SubjectPrefix + $s8) }
        foreach ($c in @($left)) { [void]$residue.Add("cert:$($c.thumbprint)"); [void]$blocking.Add("cert:$($c.thumbprint)") }
        foreach ($r in (Get-FwRules (Get-FwName $sid))) { [void]$residue.Add("firewall:$($r.Name)"); [void]$blocking.Add("firewall:$($r.Name)") }
        Add-Step 'verify' ($blocking.Count -eq 0) ("blocking=" + $blocking.Count)
    } catch { Add-Step 'verify' $false $_.Exception.Message; [void]$blocking.Add('verify_error'); [void]$residue.Add('verify_error') }

    return @{ residue = @($residue.ToArray()); blocking = @($blocking.ToArray()) }
}

# After a clean teardown: journal + cert copy + task. Task goes LAST (the
# janitor may be the one running this, and being killed here is harmless).
function Complete-Cleanup($J, [string]$Sid) {
    try {
        if (Test-Path -LiteralPath $Root) {
            Remove-JournalFiles
            Get-ChildItem -LiteralPath $Root -Filter '*.cer' -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue
        }
        Add-Step 'journal_remove' $true ''
    } catch { Add-Step 'journal_remove' $false $_.Exception.Message }
    try {
        if ($NoTask) { Add-Step 'task_unregister' $true 'skipped (NoTask)' }
        else {
            Remove-JanitorTasks (Get-TaskName $Sid)
            $left = @(Get-JanitorTasks (Get-TaskName $Sid))
            Add-Step 'task_unregister' ($left.Count -eq 0) ("remaining=" + $left.Count)
        }
    } catch { Add-Step 'task_unregister' $false $_.Exception.Message }
}

function Invoke-End([string]$Hint) {
    $j = Read-Journal
    $haveJournal = $true
    if (-not $j) {
        $haveJournal = $false
        $sid = $SessionId
        if (-not $sid) { Add-Step 'journal_read' $false 'no valid journal slot and no -SessionId'; return @{ residue = @('no_session'); blocking = @() ; sid = '' } }
        $j = [ordered]@{ session_id = $sid; thumbprint = $Thumbprint; state = 'teardown' }
        Add-Step 'journal_read' $true 'no valid journal slot: using task arguments (second source of truth)'
        if (-not $Hint -and $ProxyHost -and $ProxyPort) { $Hint = "$ProxyHost`:$ProxyPort" }
    } else {
        Add-Step 'journal_read' $true "seq=$($j.seq) state=$($j.state)"
        if ($j.proxy -and $j.proxy.server) { $Hint = '' }
    }
    $sid = [string]$j.session_id
    $r = Invoke-Teardown $j $Hint
    if ($r.blocking.Count -eq 0) {
        Complete-Cleanup $j $sid
    } else {
        $j['state'] = 'teardown'; $j['last_residue'] = $r.residue
        if ($haveJournal) { try { Write-Journal $j } catch {} }
        Add-Step 'task_unregister' $true 'kept: teardown not verified, janitor retries every minute'
    }
    $r['sid'] = $sid
    return $r
}

# ------------------------------------------------------------------- begin --

function Invoke-Begin {
    if (-not $SessionId) { throw 'begin: -SessionId required' }
    if (-not $CertPath -or -not (Test-Path -LiteralPath $CertPath)) { throw 'begin: -CertPath missing' }
    if (-not $ProxyHost -or $ProxyPort -le 0) { throw 'begin: -ProxyHost/-ProxyPort required' }
    if ($TtlSeconds -lt 1 -or $TtlSeconds -gt $MaxTtlSeconds) { throw "begin: ttl must be 1..$MaxTtlSeconds" }

    $existing = Read-Journal
    if ($existing -and $existing.state -ne 'clean') {
        Add-Step 'single_session' $false "session $($existing.session_id) already present (state=$($existing.state))"
        return @{ ok = $false; state = [string]$existing.state; residue = @('already_active'); sid = $SessionId }
    }
    $otherTasks = @(Get-JanitorTasks '')
    if ($otherTasks.Count -gt 0) {
        Add-Step 'single_session' $false ("janitor task present: " + (($otherTasks | ForEach-Object { $_.TaskName }) -join ','))
        return @{ ok = $false; state = 'idle'; residue = @('already_active'); sid = $SessionId }
    }

    # 1. validate CA, preflight
    $cert = New-Object Security.Cryptography.X509Certificates.X509Certificate2($CertPath)
    $g = Test-CaGuard $cert
    if ($g) { Add-Step 'ca_guard' $false $g; return @{ ok = $false; state = 'idle'; residue = @(); sid = $SessionId } }
    Add-Step 'ca_guard' $true $cert.Thumbprint
    $thumb = $cert.Thumbprint.ToUpper()
    if (-not (Test-ProxyReachable $ProxyHost $ProxyPort)) {
        Add-Step 'preflight' $false "target cannot connect to ${ProxyHost}:${ProxyPort}"
        return @{ ok = $false; state = 'idle'; residue = @(); sid = $SessionId }
    }
    Add-Step 'preflight' $true "${ProxyHost}:${ProxyPort} reachable"

    $now = Get-Now
    $exp = $now.AddSeconds($TtlSeconds)
    $capExp = $cert.NotAfter.ToUniversalTime().AddSeconds(-300)
    if ($capExp -lt $exp) { $exp = $capExp }
    if ($exp -le $now) { Add-Step 'ttl' $false 'CA validity too short'; return @{ ok = $false; state = 'idle'; residue = @(); sid = $SessionId } }

    $j = [ordered]@{
        schema = 1; seq = 0; session_id = $SessionId; state = 'arming'; pending = 'init'
        created_utc = (Format-Utc $now); expires_utc = (Format-Utc $exp); grace_s = $GraceSeconds
        ca_not_after = (Format-Utc $cert.NotAfter); thumbprint = $thumb; subject = $cert.Subject
        proxy_host = $ProxyHost; proxy_port = $ProxyPort; task_name = (Get-TaskName $SessionId)
        fw_rules = @(); last_ok_utc = (Format-Utc $now); unreachable_since_utc = ''
        proxy = [ordered]@{ server = "$ProxyHost`:$ProxyPort"; entries = @(); keys_created = @(); winhttp = $null }
        cert_store = $CertStore
    }

    try {
        # 2. dir + ACL + journal(arming)
        if (-not (Test-Path -LiteralPath $Root)) { New-Item -ItemType Directory -Path $Root -Force | Out-Null }
        Set-RootAcl
        $scriptDst = Join-Path $Root 'mitm_target.ps1'
        if ($script:ScriptSelf -and ($script:ScriptSelf -ne $scriptDst)) { Copy-Item -LiteralPath $script:ScriptSelf -Destination $scriptDst -Force }
        Copy-Item -LiteralPath $CertPath -Destination (Join-Path $Root ((Get-S8) + '.cer')) -Force
        Test-Fail 'journal_arming'
        Write-Journal $j
        Add-Step 'journal_arming' $true ''

        # 3. janitor task (refuse to continue without it)
        if ($NoTask) { Add-Step 'janitor_task' $true 'skipped (NoTask)' }
        else {
            $j.pending = 'janitor_task'; Write-Journal $j
            Test-Fail 'janitor_task'
            [void](Register-Janitor $SessionId $thumb $ProxyHost $ProxyPort $scriptDst)
            Add-Step 'janitor_task' $true $j.task_name
        }

        # 4. prior proxy state -> journal
        $j.pending = 'capture_proxy'
        Test-Fail 'capture_proxy'
        $entries = New-Object System.Collections.ArrayList
        foreach ($e in (Get-ManagedEntries)) {
            [void]$entries.Add([ordered]@{ prior = (Get-RegSnap $e.root $e.name); applied = $null; desired = $e.value; kind = $e.kind })
        }
        $j.proxy.entries = $entries.ToArray()
        $kc = New-Object System.Collections.ArrayList
        foreach ($rk in @($PolicyRegRoot, $ProxyRegRoot)) { if (-not (Test-Path -LiteralPath $rk)) { [void]$kc.Add($rk) } }
        $j.proxy.keys_created = $kc.ToArray()
        if (-not $SkipWinHttp) { $j.proxy.winhttp = [ordered]@{ prior = (Get-WinHttpSnap); applied = $null } }
        Write-Journal $j
        Add-Step 'capture_proxy' $true ("entries=" + $entries.Count)

        # 5. import CA, verify by thumbprint
        $j.pending = 'import_ca'; Write-Journal $j
        Test-Fail 'import_ca'
        $st = Open-Store $false
        try { $st.Add($cert) } finally { $st.Close() }
        $chk = @(Find-StoreCerts $thumb '')
        if ($chk.Count -ne 1) { throw "CA not present in $CertStore after import" }
        Add-Step 'import_ca' $true "$thumb in $CertStore"

        # 6. apply proxy (+ QUIC block)
        $j.pending = 'apply_proxy'; Write-Journal $j
        Test-Fail 'apply_proxy'
        foreach ($i in 0..($j.proxy.entries.Count - 1)) {
            $ent = $j.proxy.entries[$i]
            if ($null -eq $ent.desired) {
                if (Test-Path -LiteralPath $ent.prior.path) { Remove-ItemProperty -LiteralPath $ent.prior.path -Name $ent.prior.name -ErrorAction SilentlyContinue }
            } else {
                Write-Reg $ent.prior.path $ent.prior.name $ent.kind $ent.desired
            }
            $ent.applied = Get-RegSnap $ent.prior.path $ent.prior.name
        }
        if (-not $SkipWinHttp) {
            & netsh.exe winhttp set proxy "proxy-server=$ProxyHost`:$ProxyPort" | Out-Null
            if ($LASTEXITCODE -ne 0) { throw 'netsh winhttp set proxy failed' }
            $j.proxy.winhttp.applied = Get-WinHttpSnap
        }
        Write-Journal $j
        Add-Step 'apply_proxy' $true "$ProxyHost`:$ProxyPort"
        if ($BlockQuic -ne 0 -and -not $NoFirewall) {
            $fw = Get-FwName $SessionId
            $j.fw_rules = @($fw); $j.pending = 'firewall'; Write-Journal $j
            Test-Fail 'block_quic'
            New-NetFirewallRule -Name $fw -DisplayName $fw -Direction Outbound -Action Block -Protocol UDP -RemotePort 443 -Profile Any | Out-Null
            if (-not (Get-FwRules $fw)) { throw 'QUIC block rule not present after creation' }
            Add-Step 'block_quic' $true $fw
        } else { Add-Step 'block_quic' $true 'not requested' }

        # 7. active
        Test-Fail 'journal_active'
        $j.state = 'active'; $j.pending = ''; Write-Journal $j
        Add-Step 'journal_active' $true ''
        return @{ ok = $true; state = 'active'; residue = @(); sid = $SessionId; expires_utc = $j.expires_utc; thumbprint = $thumb; subject = $cert.Subject; ca_not_after = $j.ca_not_after }
    } catch {
        Add-Step 'begin_failed' $false $_.Exception.Message
        try {
            $fresh = Read-Journal
            if (-not $fresh) { $fresh = $j }
            $r = Invoke-Teardown $fresh ''
            if ($r.blocking.Count -eq 0) { Complete-Cleanup $fresh $SessionId }
            else { Add-Step 'rollback_incomplete' $false 'janitor task kept; it will keep retrying' }
            return @{ ok = $false; state = 'rolled_back'; residue = $r.residue; sid = $SessionId }
        } catch {
            Add-Step 'rollback_failed' $false $_.Exception.Message
            return @{ ok = $false; state = 'rollback_failed'; residue = @('rollback_failed'); sid = $SessionId }
        }
    }
}

# -------------------------------------------------------------------- tick --

function Invoke-Tick {
    $j = Read-Journal
    if (-not $j) {
        # journal lost/never written: task args are the second source of truth
        $r = Invoke-End ''
        return @{ ok = $true; state = 'clean_or_retry'; residue = $r.residue; sid = [string]$r.sid }
    }
    $sid = [string]$j.session_id
    $now = Get-Now
    if ($j.state -eq 'clean') {
        $r = Invoke-End ''
        return @{ ok = $true; state = 'clean'; residue = $r.residue; sid = $sid }
    }
    $why = ''
    if ($j.state -eq 'teardown') { $why = 'retry_teardown' }
    elseif ($j.state -eq 'arming') {
        $created = ConvertFrom-Utc ([string]$j.created_utc)
        if ($created -and (($now - $created).TotalSeconds -gt 300)) { $why = 'stuck_arming' }
    } else {
        $exp = ConvertFrom-Utc ([string]$j.expires_utc)
        $caExp = ConvertFrom-Utc ([string]$j.ca_not_after)
        if ($exp -and $now -ge $exp) { $why = 'expired' }
        elseif ($caExp -and $now -ge $caExp) { $why = 'ca_expired' }
        else {
            $grace = [int]$j.grace_s
            if ($grace -le 0) { $grace = $GraceSeconds }
            if (Test-ProxyReachable ([string]$j.proxy_host) ([int]$j.proxy_port)) {
                $j.last_ok_utc = (Format-Utc $now); $j.unreachable_since_utc = ''
                Write-Journal $j
                Add-Step 'tick' $true 'proxy reachable, lease refreshed'
                return @{ ok = $true; state = 'active'; residue = @(); sid = $sid; expires_utc = [string]$j.expires_utc }
            }
            if (-not $j.unreachable_since_utc) {
                $j.unreachable_since_utc = (Format-Utc $now); Write-Journal $j
                Add-Step 'tick' $true 'proxy unreachable, grace timer started'
                return @{ ok = $true; state = 'active'; residue = @(); sid = $sid; expires_utc = [string]$j.expires_utc }
            }
            $since = ConvertFrom-Utc ([string]$j.unreachable_since_utc)
            if ($since -and (($now - $since).TotalSeconds -ge $grace)) { $why = 'proxy_unreachable' }
            else {
                Add-Step 'tick' $true 'proxy unreachable, within grace'
                return @{ ok = $true; state = 'active'; residue = @(); sid = $sid; expires_utc = [string]$j.expires_utc }
            }
        }
    }
    Add-Step 'tick_teardown' $true $why
    $r = Invoke-End ''
    $st = 'teardown'
    if ($r.blocking.Count -eq 0) { $st = 'clean' }
    return @{ ok = ($r.blocking.Count -eq 0); state = $st; residue = $r.residue; sid = $sid; reason = $why }
}

# ------------------------------------------------------------------- sweep --

function Invoke-Sweep {
    $residue = New-Object System.Collections.ArrayList
    $found = $false
    $j = Read-Journal
    if ($j -and $j.state -ne 'clean') {
        $found = $true
        $r = Invoke-End ''
        foreach ($x in $r.residue) { [void]$residue.Add($x) }
    }
    try {
        $c = @(Find-StoreCerts '' $script:SubjectPrefix)
        if ($c.Count -gt 0) { $found = $true; [void](Remove-StoreCerts '' $script:SubjectPrefix) }
        Add-Step 'sweep_certs' $true ("found=" + $c.Count)
    } catch { Add-Step 'sweep_certs' $false $_.Exception.Message }
    try {
        $t = @(Get-JanitorTasks '')
        $f = @(Get-FwRules '')
        if ($t.Count -gt 0 -or $f.Count -gt 0) { $found = $true }
        Remove-FwRules ''
        Remove-JanitorTasks ''
        Add-Step 'sweep_task_fw' $true ("tasks=" + $t.Count + " fw=" + $f.Count)
    } catch { Add-Step 'sweep_task_fw' $false $_.Exception.Message }
    try {
        if (Test-Path -LiteralPath $Root) {
            $jf = @(Get-SlotPaths | Where-Object { Test-Path -LiteralPath $_ })
            $cf = @(Get-ChildItem -LiteralPath $Root -Filter '*.cer' -ErrorAction SilentlyContinue)
            if ($jf.Count -gt 0 -or $cf.Count -gt 0) { $found = $true }
            Remove-JournalFiles
            $cf | Remove-Item -Force -ErrorAction SilentlyContinue
        }
        Add-Step 'sweep_files' $true ''
    } catch { Add-Step 'sweep_files' $false $_.Exception.Message }
    try {
        if (Disable-OurProxy $residue) { $found = $true }
    } catch { Add-Step 'sweep_proxy' $false $_.Exception.Message }
    # leftover check
    $left = @()
    $left += @(Find-StoreCerts '' $script:SubjectPrefix | ForEach-Object { "cert:$($_.thumbprint)" })
    $left += @(Get-JanitorTasks '' | ForEach-Object { "task:$($_.TaskName)" })
    $left += @(Get-FwRules '' | ForEach-Object { "firewall:$($_.Name)" })
    foreach ($x in $left) { [void]$residue.Add($x) }
    if ($found -and -not ($residue | Where-Object { $_ -like 'proxy_*' })) {
        $pe = Get-RegSnap $ProxyRegRoot 'ProxyEnable'
        if ($pe.exists -and [string]$pe.value -eq '1') { [void]$residue.Add('proxy_unknown_owner') }
    }
    return @{ ok = ($left.Count -eq 0); state = 'swept'; residue = @($residue.ToArray()); sid = '' }
}

# ------------------------------------------------------------------- audit --

function Invoke-Audit {
    $residue = New-Object System.Collections.ArrayList
    $j = Read-Journal
    $info = [ordered]@{ journal = $null; certs = @(); tasks = @(); firewall = @(); files = @(); proxy = [ordered]@{}; user_hives = @(); ipv4 = @() }
    # every address this machine can source traffic from (multi-homed rigs
    # reach the proxy from a different adapter than the agent's address)
    try {
        $info.ipv4 = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction Stop |
            Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' } |
            ForEach-Object { [string]$_.IPAddress } | Select-Object -Unique)
    } catch {}
    if ($j) {
        $info.journal = [ordered]@{ session_id = $j.session_id; state = $j.state; seq = $j.seq; expires_utc = $j.expires_utc; thumbprint = $j.thumbprint; last_ok_utc = $j.last_ok_utc; unreachable_since_utc = $j.unreachable_since_utc }
        if ($j.state -ne 'clean') { [void]$residue.Add("journal:$($j.state)") }
    }
    foreach ($c in @(Find-StoreCerts '' $script:SubjectPrefix)) { $info.certs += $c; [void]$residue.Add("cert:$($c.thumbprint)") }
    foreach ($t in @(Get-JanitorTasks '')) { $info.tasks += $t.TaskName; [void]$residue.Add("task:$($t.TaskName)") }
    foreach ($f in @(Get-FwRules '')) { $info.firewall += $f.Name; [void]$residue.Add("firewall:$($f.Name)") }
    if (Test-Path -LiteralPath $Root) {
        foreach ($f in @(Get-ChildItem -LiteralPath $Root -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne 'mitm_target.ps1' })) {
            $info.files += $f.Name; [void]$residue.Add("file:$($f.Name)")
        }
    }
    # proxy vs journal
    foreach ($e in (Get-ManagedEntries)) {
        $info.proxy[$e.name] = Get-RegSnap $e.root $e.name
    }
    if ($j -and $j.proxy -and $j.proxy.entries) {
        foreach ($e in @($j.proxy.entries)) {
            $cur = Get-RegSnap $e.prior.path $e.prior.name
            if (-not (Test-SnapEqual $cur $e.applied) -and -not (Test-SnapEqual $cur $e.prior)) { [void]$residue.Add("proxy_drift:$($e.prior.name)") }
            elseif ((Test-SnapEqual $cur $e.applied) -and -not (Test-SnapEqual $cur $e.prior)) { [void]$residue.Add("proxy_applied:$($e.prior.name)") }
        }
    }
    if (-not $j -and (Get-OurConnServer)) { [void]$residue.Add('proxy_ours_present') }
    # loaded user hive Root stores: report only
    try {
        if ($j -and $j.thumbprint -and (Test-Path -LiteralPath $UserHiveRoot)) {
            foreach ($h in @(Get-ChildItem -LiteralPath $UserHiveRoot -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -notlike '*_Classes' })) {
                $k = Join-Path $h.PSPath ('Software\Microsoft\SystemCertificates\Root\Certificates\' + $j.thumbprint)
                if (Test-Path -LiteralPath $k) { $info.user_hives += $h.PSChildName; [void]$residue.Add("user_root_cert:$($h.PSChildName)") }
            }
        }
    } catch {}
    return @{ ok = $true; state = $(if ($j) { [string]$j.state } else { 'none' }); residue = @($residue.ToArray()); sid = $(if ($j) { [string]$j.session_id } else { '' }); info = $info; clean = ($residue.Count -eq 0) }
}

# ------------------------------------------------------------------- renew --

function Invoke-Renew {
    $j = Read-Journal
    if (-not $j -or $j.state -ne 'active') { Add-Step 'renew' $false 'no active session'; return @{ ok = $false; state = $(if ($j) { [string]$j.state } else { 'none' }); residue = @(); sid = '' } }
    if ($SessionId -and $j.session_id -ne $SessionId) { Add-Step 'renew' $false 'session id mismatch'; return @{ ok = $false; state = [string]$j.state; residue = @(); sid = [string]$j.session_id } }
    if ($TtlSeconds -lt 1 -or $TtlSeconds -gt $MaxTtlSeconds) { Add-Step 'renew' $false "ttl must be 1..$MaxTtlSeconds"; return @{ ok = $false; state = 'active'; residue = @(); sid = [string]$j.session_id } }
    $now = Get-Now
    $want = $now.AddSeconds($TtlSeconds)
    $cap = (ConvertFrom-Utc ([string]$j.ca_not_after)).AddSeconds(-300)
    if ($want -gt $cap) {
        Add-Step 'renew' $false 'refused: would outlive the CA certificate (start a new session)'
        return @{ ok = $false; state = 'active'; residue = @(); sid = [string]$j.session_id; expires_utc = [string]$j.expires_utc; ca_not_after = [string]$j.ca_not_after }
    }
    $j.expires_utc = Format-Utc $want
    Write-Journal $j
    Add-Step 'renew' $true $j.expires_utc
    return @{ ok = $true; state = 'active'; residue = @(); sid = [string]$j.session_id; expires_utc = [string]$j.expires_utc; ca_not_after = [string]$j.ca_not_after }
}

# -------------------------------------------------------------------- main --

function Emit($R) {
    $out = [ordered]@{
        ok = [bool]$R.ok; action = $Action; session_id = [string]$R.sid
        steps = @($script:Steps.ToArray()); residue = @($R.residue); state = [string]$R.state
        version = $script:Version
    }
    foreach ($k in $R.Keys) { if (-not $out.Contains($k) -and $k -ne 'sid') { $out[$k] = $R[$k] } }
    Write-Output ($out | ConvertTo-Json -Depth 10 -Compress)
}

try {
    Test-ValidArgs
    $lockSecs = 60
    if ($Action -eq 'audit') { $lockSecs = 10 }
    Enter-Lock $lockSecs
    switch ($Action) {
        'begin' { $r = Invoke-Begin }
        'end' {
            $r = Invoke-End ''
            $r['ok'] = ($r.blocking.Count -eq 0)
            if ($r.residue -contains 'no_session') { $r['state'] = 'none' }
            elseif ($r.blocking.Count -eq 0) { $r['state'] = 'clean' }
            else { $r['state'] = 'teardown' }
        }
        'tick' { $r = Invoke-Tick }
        'sweep' { $r = Invoke-Sweep }
        'audit' { $r = Invoke-Audit }
        'renew' { $r = Invoke-Renew }
    }
    Emit $r
    exit 0
} catch {
    $msg = $_.Exception.Message
    $o = [ordered]@{ ok = $false; action = $Action; session_id = $SessionId; steps = @($script:Steps.ToArray()); residue = @(); state = 'error'; error = $msg; version = $script:Version }
    Write-Output ($o | ConvertTo-Json -Depth 6 -Compress)
    if ($msg -eq 'lock_timeout') { exit 0 }
    exit 3
} finally {
    Exit-Lock
}
