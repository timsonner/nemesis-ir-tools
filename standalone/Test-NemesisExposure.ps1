<#
.SYNOPSIS
  NemesIIS (CVE-2026-142748) external exposure check: does ASP.NET Framework on IIS answer at these URLs? Port of offseq/nemesiis-check nemesiis_exposure.py.
.DESCRIPTION
  Run from any machine against your own servers. Non-intrusive: six benign GETs per target (plus up to three same-host redirects); exploit-shaped
  paths are refused, also in redirects. TLS is not verified. A positive result means "affected platform present"; only the host check
  (Invoke-NemesisCompiledTriage.ps1 / Install-NemesisPatches.ps1) can see patch level. This is the only tool here that uses the network.
  Verdicts: LIKELY_EXPOSED, POSSIBLE_ASPNET, ASPNET_CORE, IIS_ONLY, NOT_DETECTED, UNREACHABLE, TLS_LEGACY_UNSUPPORTED, ERROR.
  Exit: 1 any LIKELY_EXPOSED/POSSIBLE_ASPNET, else 3 any ERROR/TLS_LEGACY_UNSUPPORTED, else 0. Targets run one at a time (no worker pool).
  Original: https://github.com/offseq/nemesiis-check/blob/main/nemesiis_exposure.py (MIT, Copyright (c) 2026 OffSeq).
.EXAMPLE
  .\Test-NemesisExposure.ps1 https://www.example.com http://198.51.100.7:8080/app/
.EXAMPLE
  .\Test-NemesisExposure.ps1 -File targets.txt -OutDir results -Resolve intranet.example.com:443:192.0.2.10
#>
param(
    [Parameter(Position = 0, ValueFromRemainingArguments = $true)][string[]]$Target,
    [string]$File,
    [string]$OutDir = 'evidence/scan',
    [double]$Timeout = 10,
    [switch]$Jsonl,
    [string[]]$Resolve
)

# ---- included from src/common/Core.ps1 ----
# ---- Core helpers (shared by every tool; inlined by tools/Build-Standalone.ps1) ----
function NIR-IsTrue {
    param($Value)
    if ($null -eq $Value) { return $false }
    if ($Value -is [bool]) { return $Value }
    if ($Value -is [System.Management.Automation.SwitchParameter]) { return $Value.IsPresent }
    $s = ([string]$Value).Trim().ToLowerInvariant()
    return ($s -eq 'true' -or $s -eq '1' -or $s -eq 'yes' -or $s -eq 'y' -or $s -eq 'on')
}

$script:NirEnvReserved = @('Path', 'WinDir', 'Temp', 'Tmp', 'SystemRoot', 'SystemDrive', 'ProgramData', 'ComputerName', 'UserName', 'OS', 'PSModulePath', 'PathExt')

$script:NirEnvAlias = @{ Path = 'LogPath'; WinDir = 'TargetWinDir' }

function NIR-Opt {
    # Script parameter wins; otherwise fall back to an environment variable of the same name (Datto RMM input variables).
    param([string]$Name, $Current, $Bound, [string]$Kind = 'string')
    # Names that collide with Windows' own variables (Path, WinDir, ...) are never read directly: use the alias
    # (LogPath, TargetWinDir) or the NIR_<Name> form instead, so a stray system variable is never taken as input.
    if ($Bound -and $Bound.ContainsKey($Name)) { return $Current }
    $names = ([System.Collections.Generic.List[string]]::new())
    $names.Add('NIR_' + $Name)
    if ($script:NirEnvAlias.ContainsKey($Name)) { $names.Add($script:NirEnvAlias[$Name]) }
    if ($script:NirEnvReserved -notcontains $Name) { $names.Add($Name) }
    $ev = $null
    foreach ($n in $names) { $ev = [Environment]::GetEnvironmentVariable($n); if (-not [string]::IsNullOrEmpty($ev)) { break } }
    if ([string]::IsNullOrEmpty($ev)) { return $Current }
    switch ($Kind) {
        'bool' { return (NIR-IsTrue $ev) }
        'int' { $n = 0; if ([int]::TryParse($ev, [ref]$n)) { return $n } else { return $Current } }
        'array' { return @($ev -split '[;|]' | ForEach-Object { $_.Trim() } | Where-Object { $_ }) }
        default { return $ev }
    }
}

function NIR-IsWindows {
    if ($PSVersionTable.PSVersion.Major -lt 6) { return $true }
    return [bool]$IsWindows
}

function NIR-IsWow64 {
    return ((NIR-IsWindows) -and [Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess)
}

function NIR-NativePath {
    # 32-bit hosts (some RMM agents) see SysWOW64 when they ask for System32. Sysnative reaches the real one.
    param([string]$Path)
    if (-not $Path) { return $Path }
    if (NIR-IsWow64) {
        $sys32 = Join-Path $env:windir 'System32'
        if ($Path.StartsWith($sys32, [StringComparison]::OrdinalIgnoreCase)) {
            return (Join-Path (Join-Path $env:windir 'Sysnative') $Path.Substring($sys32.Length).TrimStart('\'))
        }
    }
    return $Path
}

function NIR-Relaunch64 {
    # Re-run this script in 64-bit Windows PowerShell when started from a 32-bit host. Returns $null when not relaunched.
    param($Bound)
    if (-not (NIR-IsWow64)) { return $null }
    if (-not $PSCommandPath) { return $null }
    if ($env:NIR_RELAUNCHED -eq '1') { return $null }
    $ps = Join-Path $env:windir 'Sysnative\WindowsPowerShell\v1.0\powershell.exe'
    if (-not (Test-Path -LiteralPath $ps)) { return $null }
    $argList = ([System.Collections.Generic.List[string]]::new())
    foreach ($a in @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $PSCommandPath)) { $argList.Add($a) }
    if ($Bound) {
        foreach ($k in $Bound.Keys) {
            $v = $Bound[$k]
            if ($v -is [System.Management.Automation.SwitchParameter]) { if ($v.IsPresent) { $argList.Add('-' + $k) } ; continue }
            if ($v -is [array]) { $argList.Add('-' + $k); $argList.Add(($v -join ',')); continue }
            $argList.Add('-' + $k); $argList.Add([string]$v)
        }
    }
    $env:NIR_RELAUNCHED = '1'
    Write-Host ('[i] 32-bit PowerShell on 64-bit Windows: relaunching in 64-bit (' + $ps + ')')
    & $ps @argList
    return $LASTEXITCODE
}

function NIR-Exit {
    # Exit with a code when run as a file (Datto, -File). When pasted into a console, do not close the window.
    param([int]$Code)
    if ($PSCommandPath) { exit $Code }
    $global:LASTEXITCODE = $Code
    Write-Host ('[i] Exit code ' + $Code + ' (pasted session: window left open; see $LASTEXITCODE)')
}

function NIR-IsAdmin {
    if (-not (NIR-IsWindows)) { return $false }
    try {
        $id = [Security.Principal.WindowsIdentity]::GetCurrent()
        return (New-Object Security.Principal.WindowsPrincipal $id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch { return $false }
}

function NIR-FullPath {
    # .NET calls ([IO.File], FileStream, DirectoryInfo...) resolve relative paths against the process directory
    # ([Environment]::CurrentDirectory), which does not follow Set-Location/cd. Resolve against PowerShell's current
    # filesystem location instead. Absolute paths come back unchanged; Windows-style rooted paths are left alone on Linux.
    param([string]$Path)
    if ([string]::IsNullOrEmpty($Path)) { return $Path }
    if ($Path -match '^(?:[A-Za-z]:[\\/]|\\\\|//)') { return $Path }
    try {
        $sp = $ExecutionContext.SessionState.Path
        if ($sp.CurrentLocation.Provider.Name -eq 'FileSystem' -or $Path -match '^[A-Za-z][A-Za-z0-9]*:') { return $sp.GetUnresolvedProviderPathFromPSPath($Path) }
        return [IO.Path]::GetFullPath([IO.Path]::Combine($sp.CurrentFileSystemLocation.ProviderPath, $Path))
    } catch { return $Path }
}

function NIR-OpenRead {
    param([string]$Path)
    $Path = NIR-FullPath $Path
    return New-Object System.IO.FileStream($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, ([System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete))
}

function NIR-ReadBytes {
    param([string]$Path, [long]$Max = 52428800)
    $fs = $null
    try {
        $fs = NIR-OpenRead $Path
        $len = [long][Math]::Min($fs.Length, $Max)
        $buf = New-Object byte[] $len
        $off = 0
        while ($off -lt $len) { $n = $fs.Read($buf, $off, [int]($len - $off)); if ($n -le 0) { break }; $off += $n }
        return ,$buf
    } finally { if ($fs) { $fs.Dispose() } }
}

function NIR-Sha256 {
    param([string]$Path)
    $fs = $null
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $fs = NIR-OpenRead $Path
        return ([BitConverter]::ToString($sha.ComputeHash($fs))).Replace('-', '').ToLowerInvariant()
    } catch { return $null } finally { if ($fs) { $fs.Dispose() }; $sha.Dispose() }
}

function NIR-Sha256Bytes {
    param([byte[]]$Bytes)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($sha.ComputeHash($Bytes))).Replace('-', '').ToLowerInvariant() } finally { $sha.Dispose() }
}

function NIR-Fingerprint {
    # Short one-way fingerprint for secrets (machine keys). Never print the secret itself.
    param([string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return $null }
    return (NIR-Sha256Bytes ([Text.Encoding]::UTF8.GetBytes($Text))).Substring(0, 16)
}

function NIR-Esc {
    # ASCII-only, control-free text for consoles and RMM logs.
    param($Text, [int]$Max = 0)
    if ($null -eq $Text) { return '' }
    $sb = New-Object System.Text.StringBuilder
    foreach ($ch in ([string]$Text).ToCharArray()) {
        $c = [int]$ch
        if ($c -ge 32 -and $c -lt 127) { [void]$sb.Append($ch) } elseif ($c -lt 256) { [void]$sb.Append('\x' + $c.ToString('x2')) } else { [void]$sb.Append('\u' + $c.ToString('x4')) }
    }
    $s = $sb.ToString()
    if ($Max -gt 0 -and $s.Length -gt $Max) { $s = $s.Substring(0, $Max) + '...' }
    return $s
}

function NIR-Utf8NoBom { return New-Object System.Text.UTF8Encoding($false) }

function NIR-WriteText {
    param([string]$Path, [string]$Text)
    $Path = NIR-FullPath $Path
    $dir = Split-Path -Parent $Path
    if ($dir -and -not (Test-Path -LiteralPath $dir)) { [void](New-Item -ItemType Directory -Path $dir -Force) }
    [IO.File]::WriteAllText($Path, $Text, (NIR-Utf8NoBom))
}

function NIR-ToJson {
    param($Object, [int]$Depth = 10, [switch]$Compress)
    if ($Compress) { return ($Object | ConvertTo-Json -Depth $Depth -Compress) }
    return ($Object | ConvertTo-Json -Depth $Depth)
}

function NIR-Time {
    param($Date)
    if ($null -eq $Date) { return $null }
    return ([datetime]$Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
}

function NIR-ScriptDir {
    if ($PSScriptRoot) { return $PSScriptRoot }
    return (NIR-FullPath '.')
}

function NIR-LoadIocs {
    # Order: -IocPath / $env:IocPath, iocs\nemesiis-iocs.json beside the script, nemesiis-iocs.json beside the script or in the
    # working directory (a Datto component attachment lands there), then the copy embedded by the standalone build.
    param([string]$IocPath)
    $cands = ([System.Collections.Generic.List[string]]::new())
    if ($IocPath) { $IocPath = NIR-FullPath $IocPath; $cands.Add($IocPath) }
    $sd = NIR-ScriptDir
    $cands.Add((Join-Path $sd 'iocs\nemesiis-iocs.json'))
    $cands.Add((Join-Path (Split-Path -Parent $sd) 'iocs\nemesiis-iocs.json'))
    $cands.Add((Join-Path $sd 'nemesiis-iocs.json'))
    $cands.Add((Join-Path (NIR-FullPath '.') 'nemesiis-iocs.json'))
    foreach ($c in $cands) {
        $p = $c.Replace('\', [IO.Path]::DirectorySeparatorChar)
        if ($p -and (Test-Path -LiteralPath $p)) {
            try {
                $obj = [IO.File]::ReadAllText($p) | ConvertFrom-Json
                return New-Object psobject -Property @{ Data = $obj; Source = $p }
            } catch { Write-Host ('[!] Could not parse IOC file ' + $p + ': ' + $_.Exception.Message) }
        } elseif ($IocPath -and $c -eq $IocPath) { Write-Host ('[!] IOC file not found: ' + $IocPath) }
    }
    $emb = Get-Variable -Name NemesisEmbeddedIoc -Scope Script -ValueOnly -ErrorAction SilentlyContinue
    if ($emb) {
        $gz = New-Object System.IO.Compression.GZipStream((New-Object System.IO.MemoryStream(,[Convert]::FromBase64String(($emb -join '')))), [System.IO.Compression.CompressionMode]::Decompress)
        $rd = New-Object System.IO.StreamReader($gz, [Text.Encoding]::UTF8)
        $json = $rd.ReadToEnd(); $rd.Dispose()
        return New-Object psobject -Property @{ Data = ($json | ConvertFrom-Json); Source = 'embedded' }
    }
    return $null
}

function NIR-Refang {
    param([string]$Value)
    return $Value.Replace('[.]', '.').Replace('hxxps', 'https').Replace('hxxp', 'http')
}

function NIR-NewRegex {
    param([string]$Pattern, [bool]$CaseSensitive = $false)
    $o = [System.Text.RegularExpressions.RegexOptions]::CultureInvariant
    if (-not $CaseSensitive) { $o = $o -bor [System.Text.RegularExpressions.RegexOptions]::IgnoreCase }
    return New-Object System.Text.RegularExpressions.Regex($Pattern, $o)
}

function NIR-ExpandEnv {
    param([string]$Path)
    return [Environment]::ExpandEnvironmentVariables($Path)
}

function NIR-RegOpen {
    # Open HKLM / HKU in the 64-bit view even from a 32-bit host.
    param([string]$Hive, [string]$SubKey)
    try {
        $h = [Microsoft.Win32.RegistryHive]::LocalMachine
        if ($Hive -eq 'HKU') { $h = [Microsoft.Win32.RegistryHive]::Users }
        $view = [Microsoft.Win32.RegistryView]::Default
        if ([Environment]::Is64BitOperatingSystem) { $view = [Microsoft.Win32.RegistryView]::Registry64 }
        $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey($h, $view)
        if (-not $SubKey) { return $base }
        return $base.OpenSubKey($SubKey, $false)
    } catch { return $null }
}

function NIR-OsInfo {
    $o = [ordered]@{ ProductName = $null; Build = 0; UBR = 0; DisplayVersion = $null; Is64 = [Environment]::Is64BitOperatingSystem }
    $k = NIR-RegOpen 'HKLM' 'SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    if ($k) {
        $o.ProductName = $k.GetValue('ProductName'); $o.DisplayVersion = $k.GetValue('DisplayVersion')
        $b = 0; if ([int]::TryParse([string]$k.GetValue('CurrentBuildNumber'), [ref]$b)) { $o.Build = $b }
        $u = $k.GetValue('UBR'); if ($null -ne $u) { $o.UBR = [int]$u }
        $k.Close()
    }
    return New-Object psobject -Property $o
}

# ---- included from src/common/Report.ps1 ----
$script:NirCrLf = [string][char]13 + [string][char]10

$script:NirRun = $null

$script:NirCurrentCheck = $null

# ---- Run state, graceful check runner, verdict, reports, Datto UDF (inlined by tools/Build-Standalone.ps1) ----
function NIR-J {
    # Join path segments one at a time (Join-Path takes only two arguments on Windows PowerShell 5.1).
    $p = [string]$args[0]
    for ($i = 1; $i -lt $args.Count; $i++) { $p = [IO.Path]::Combine($p, [string]$args[$i]) }
    return $p
}

function NIR-Prop {
    # StrictMode-safe property read for PSObjects, hashtables and XML nodes.
    param($Obj, [string]$Name, $Default = $null)
    if ($null -eq $Obj) { return $Default }
    if ($Obj -is [System.Collections.IDictionary]) { if ($Obj.Contains($Name)) { return $Obj[$Name] } return $Default }
    if ($Obj -is [System.Xml.XmlElement]) { if ($Obj.HasAttribute($Name)) { return $Obj.GetAttribute($Name) } return $Default }
    $p = $Obj.PSObject.Properties[$Name]
    if ($p) { return $p.Value }
    return $Default
}

function NIR-NewRun {
    param([string]$Tool, [string]$Version)
    $hostName = [Environment]::MachineName
    $script:NirRun = [ordered]@{
        Tool = $Tool; Version = $Version; Host = $hostName; StartedUtc = (NIR-Time (Get-Date)); FinishedUtc = $null
        User = [Environment]::UserName; IsAdmin = (NIR-IsAdmin); IsWindows = (NIR-IsWindows); Is64BitProcess = [Environment]::Is64BitProcess
        IsWow64 = (NIR-IsWow64); PSVersion = $PSVersionTable.PSVersion.ToString(); PSEdition = [string](NIR-Prop $PSVersionTable 'PSEdition' 'Desktop')
        IocSource = $null; Checks = (([System.Collections.Generic.List[object]]::new())); Findings = (([System.Collections.Generic.List[object]]::new()))
        Manifest = (([System.Collections.Generic.List[object]]::new())); Notes = (([System.Collections.Generic.List[string]]::new()))
        Patch = $null; MachineKeys = (([System.Collections.Generic.List[object]]::new())); Related = (([System.Collections.Generic.List[object]]::new()))
        Verdict = $null; ExitCode = $null; NextSteps = @(); Incomplete = @(); Outputs = [ordered]@{}
    }
    $script:NirCurrentCheck = $null
    return $script:NirRun
}

function NIR-Note { param([string]$Text) if ($script:NirRun) { $script:NirRun.Notes.Add($Text) } }

function NIR-Skip {
    # Call inside a check body to stop it and record "check could not run: <reason>".
    param([string]$Reason)
    throw ('NIR-SKIP:' + $Reason)
}

function NIR-Partial {
    # Call inside a check body when part of it could not run; the check keeps going and the run is marked incomplete.
    param([string]$Reason)
    $c = $script:NirCurrentCheck
    if ($c) { $c.Partial.Add($Reason) } else { NIR-Note ('partial: ' + $Reason) }
}

function NIR-AddFinding {
    # Level: Compromise (confirmed indicator), Suspicious, Info.
    param([string]$Level, [string]$Title, [string]$Detail, [string]$Path, [string]$Indicator, [string[]]$Source, $Data)
    $chk = 'run'
    if ($script:NirCurrentCheck) { $chk = $script:NirCurrentCheck.Name }
    $f = [ordered]@{ Check = $chk; Level = $Level; Title = $Title; Detail = $Detail; Path = $Path; Indicator = $Indicator; Source = @($Source | Where-Object { $_ }); Data = $Data }
    $script:NirRun.Findings.Add($f)
    return $f
}

function NIR-AddManifest {
    param($Row)
    $script:NirRun.Manifest.Add($Row)
}

function NIR-RunCheck {
    # Runs one check. Any error is caught and recorded; the run always continues.
    param([string]$Name, [string]$Description, [scriptblock]$Body)
    $c = [ordered]@{ Name = $Name; Description = $Description; Status = 'ok'; Reason = $null; Partial = (([System.Collections.Generic.List[string]]::new())); Seconds = 0 }
    $script:NirCurrentCheck = $c
    $t0 = Get-Date
    try {
        $null = & $Body
    } catch {
        $msg = [string]$_.Exception.Message
        if ($msg.StartsWith('NIR-SKIP:')) { $c.Status = 'skipped'; $c.Reason = $msg.Substring(9) } else {
            $c.Status = 'failed'
            $line = 0
            try { $line = $_.InvocationInfo.ScriptLineNumber } catch { $line = 0 }
            $c.Reason = $msg + ' (line ' + $line + ')'
        }
    }
    if ($c.Status -eq 'ok' -and $c.Partial.Count -gt 0) { $c.Status = 'partial'; $c.Reason = ($c.Partial -join '; ') }
    $c.Seconds = [Math]::Round(((Get-Date) - $t0).TotalSeconds, 1)
    $script:NirCurrentCheck = $null
    $script:NirRun.Checks.Add($c)
    return $c
}

function NIR-WantCheck {
    param([string]$Name, [string[]]$Only, [string[]]$Skip)
    $o = @($Only | Where-Object { $_ })
    $s = @($Skip | Where-Object { $_ })
    if ($o.Count -gt 0 -and -not ($o -contains $Name)) { return $false }
    if ($s -contains $Name) { return $false }
    return $true
}

function NIR-ComputeVerdict {
    # Precedence: confirmed compromise (2) > suspicious (1) > unpatched (4) > incomplete coverage (3) > clean (0).
    param($Run)
    $levels = @($Run.Findings | ForEach-Object { $_.Level })
    $incomplete = @($Run.Checks | Where-Object { $_.Status -ne 'ok' } | ForEach-Object { $_.Name + ': check could not run: ' + $_.Reason })
    $Run.Incomplete = $incomplete
    $patchState = $null
    if ($Run.Patch) { $patchState = NIR-Prop $Run.Patch 'Status' }
    $unpatched = ($patchState -eq 'Unpatched' -or $patchState -eq 'NoFixAvailable' -or $patchState -eq 'PendingRestart')
    $v = 'No evidence'; $code = 0
    if ($levels -contains 'Compromise') { $v = 'Confirmed compromise'; $code = 2 } elseif ($levels -contains 'Suspicious') { $v = 'Suspicious'; $code = 1 } elseif ($incomplete.Count -gt 0) { $v = 'Incomplete coverage'; $code = 3 }
    if ($code -eq 0 -and $unpatched) { $code = 4 }
    if ($code -eq 3 -and $unpatched) { $code = 4 }
    $Run.Verdict = $v
    $Run.ExitCode = $code
    return $v
}

function NIR-NextSteps {
    param($Run)
    $s = ([System.Collections.Generic.List[string]]::new())
    $patchState = $null
    if ($Run.Patch) { $patchState = NIR-Prop $Run.Patch 'Status' }
    $explicit = @($Run.MachineKeys | Where-Object { $_.Explicit }).Count -gt 0
    switch ($Run.Verdict) {
        'Confirmed compromise' {
            $s.Add('Treat this host as compromised. Do NOT reboot or shut it down yet: volatile evidence (w3wp memory, loaded App_Web assemblies, network connections) is lost on restart.')
            $s.Add('Isolate it at the network layer (EDR isolation, switch port or firewall) while keeping it powered on. Block the IPs and domains listed in the findings at the perimeter.')
            $s.Add('Capture memory first (e.g. Magnet RAM Capture, WinPmem or your EDR), then w3wp process dumps if possible, then disk artifacts. Rerun this script with -CollectEvidence (or Datto variable CollectEvidence=true) to zip the flagged files and reports.')
            $s.Add('Preserve IIS W3C logs (inetpub\logs\LogFiles), HTTPERR logs (System32\LogFiles\HTTPERR), the Application, System and Security event logs, and the Temporary ASP.NET Files folders before anyone cleans them.')
            $s.Add('Rotate every ASP.NET machine key on this host and any farm sharing it, then invalidate sessions and auth cookies (users must sign in again). Rotate app secrets: connection strings, service account passwords and API keys in web.config. A patch does not invalidate a stolen key.')
            $s.Add('Hunt for persistence and lateral movement (scheduled tasks, Run keys, new local users, services), then rebuild the host from a trusted image once evidence is preserved. Patch before returning it to service.')
            $s.Add('Engage your incident response process and escalate. Keep the JSON and HTML reports with the case.')
        }
        'Suspicious' {
            $s.Add('Review each Suspicious finding below on the host before acting. Exploit attempts in logs are not proof of success; matching files, compiled pages or processes are stronger.')
            $s.Add('Keep the host powered on until reviewed; if anything is confirmed, follow the confirmed-compromise steps (memory capture first, isolate, preserve logs).')
            $s.Add('Rerun with -CollectEvidence (Datto: CollectEvidence=true) to preserve the flagged files and send the zip for analysis.')
            $s.Add('Check the source IPs from log findings in your firewall and EDR telemetry for other hosts they touched.')
            $s.Add('If a request with an exploit shape got a 200, or any App_Web assembly was flagged, rotate machine keys and invalidate sessions as a precaution.')
        }
        'Incomplete coverage' {
            $s.Add('Some checks could not run (listed under Coverage). Fix the cause and rerun: most often run elevated / as SYSTEM, from 64-bit PowerShell, with the IIS log folders present.')
            $s.Add('Until a complete run, do not treat this host as clean.')
        }
        default {
            $s.Add('No indicators were found by the checks that ran. Keep the JSON report as the baseline for this host.')
        }
    }
    if ($patchState -eq 'Unpatched') { $s.Add('Install the missing NemesIIS (.NET Framework) updates listed in the patch table, then restart: Install-NemesisPatches.ps1 -Install (it defaults to a dry run and never reboots without -AllowReboot).') } elseif ($patchState -eq 'PendingRestart') { $s.Add('Updates are installed but not active: restart the server (or at least recycle all IIS application pools) during the next window.') } elseif ($patchState -eq 'NoFixAvailable') { $s.Add('Microsoft ships no fix for this OS build. Remove the host from the internet, put it behind a WAF that blocks the exploit shapes, and plan the migration.') } elseif ($null -eq $patchState -or $patchState -eq 'Unknown') { $s.Add('Patch state is unknown: confirm the .NET Framework December 2026 update (CVE-2026-142748) with your patch tool or rerun elevated.') }
    foreach ($r in @($Run.Related)) {
        if ((NIR-Prop $r 'Status') -eq 'Missing') { $s.Add('Also install ' + $r.Kb + ' for ' + $r.Cve + ' (' + $r.Name + '); it is a separate Windows update and needs a restart.') }
    }
    if ($explicit -and $Run.Verdict -ne 'Confirmed compromise') {
        $s.Add('Explicit machine keys are configured. If this host was unpatched for CVE-2026-142748 or CVE-2026-145705 (IIS2Bleed) while reachable, assume the keys may be exposed: rotate them and invalidate sessions.')
    }
    $Run.NextSteps = @($s)
    return $Run.NextSteps
}

function NIR-HtmlEnc { param([string]$T) if ($null -eq $T) { return '' } return [System.Net.WebUtility]::HtmlEncode($T) }

function NIR-MdCell { param($T) if ($null -eq $T) { return '' } return ((NIR-Esc ([string]$T) 300) -replace '\|', '\|') }

function NIR-RenderMarkdown {
    param($Run)
    $L = ([System.Collections.Generic.List[string]]::new())
    $L.Add('# NemesIIS triage: ' + $Run.Host)
    $L.Add('')
    $L.Add('**Verdict: ' + $Run.Verdict + '** (exit code ' + $Run.ExitCode + ')  ')
    $L.Add('Tool ' + $Run.Tool + ' ' + $Run.Version + ', started ' + $Run.StartedUtc + ', finished ' + $Run.FinishedUtc + ', user ' + $Run.User + ', admin ' + $Run.IsAdmin + ', PowerShell ' + $Run.PSVersion + ', IOCs: ' + $Run.IocSource)
    $L.Add('')
    if (@($Run.Incomplete).Count -gt 0) {
        $L.Add('> **Incomplete:** ' + @($Run.Incomplete).Count + ' check(s) could not run fully. The verdict covers only what ran.')
        $L.Add('')
    }
    $L.Add('## Next steps')
    $i = 1
    foreach ($n in $Run.NextSteps) { $L.Add([string]$i + '. ' + $n); $i++ }
    $L.Add('')
    if ($Run.Patch) {
        $L.Add('## Patch status (CVE-2026-142748)')
        $L.Add('Status: **' + $Run.Patch.Status + '**. ' + (NIR-Esc $Run.Patch.Summary))
        $L.Add('')
        if (@($Run.Patch.Rows).Count -gt 0) {
            $L.Add('| File | Version | Fixed in | Status |'); $L.Add('|---|---|---|---|')
            foreach ($r in $Run.Patch.Rows) { $L.Add('| ' + (NIR-MdCell $r.Path) + ' | ' + $r.Version + ' | ' + $r.FixedIn + ' | ' + $r.Status + ' |') }
            $L.Add('')
        }
        if (@($Run.Patch.Kbs).Count -gt 0) {
            $L.Add('| KB | .NET line | Released | Out of band | Installed | Link |'); $L.Add('|---|---|---|---|---|---|')
            foreach ($k in $Run.Patch.Kbs) { $L.Add('| ' + $k.Kb + ' | ' + $k.Branch + ' | ' + $k.Released + ' | ' + $k.OutOfBand + ' | ' + $k.Installed + ' | ' + $k.Url + ' |') }
            $L.Add('')
        }
    }
    if (@($Run.Related).Count -gt 0) {
        $L.Add('## Related CVEs (separate issues, separate updates)')
        $L.Add('| CVE | Name | KB for this OS | Status | Summary |'); $L.Add('|---|---|---|---|---|')
        foreach ($r in $Run.Related) { $L.Add('| ' + $r.Cve + ' | ' + (NIR-MdCell $r.Name) + ' | ' + $r.Kb + ' | ' + $r.Status + ' | ' + (NIR-MdCell $r.Summary) + ' |') }
        $L.Add('')
    }
    $L.Add('## Findings')
    if ($Run.Findings.Count -eq 0) { $L.Add('None.') } else {
        $L.Add('| Level | Check | Finding | Path | Indicator |'); $L.Add('|---|---|---|---|---|')
        foreach ($lv in @('Compromise', 'Suspicious', 'Info')) {
            foreach ($f in @($Run.Findings | Where-Object { $_.Level -eq $lv })) { $L.Add('| ' + $f.Level + ' | ' + $f.Check + ' | ' + (NIR-MdCell ($f.Title + ': ' + $f.Detail)) + ' | ' + (NIR-MdCell $f.Path) + ' | ' + (NIR-MdCell $f.Indicator) + ' |') }
        }
    }
    $L.Add('')
    if ($Run.MachineKeys.Count -gt 0) {
        $L.Add('## Machine keys (values never shown)')
        $L.Add('| Location | Scope | Explicit | Validation | Decryption | Validation key | Decryption key |'); $L.Add('|---|---|---|---|---|---|---|')
        foreach ($k in $Run.MachineKeys) { $L.Add('| ' + (NIR-MdCell $k.Location) + ' | ' + $k.Scope + ' | ' + $k.Explicit + ' | ' + $k.Validation + ' | ' + $k.Decryption + ' | ' + (NIR-MdCell $k.ValidationKey) + ' | ' + (NIR-MdCell $k.DecryptionKey) + ' |') }
        $L.Add('')
    }
    $L.Add('## Coverage')
    $L.Add('| Check | Status | Seconds | Note |'); $L.Add('|---|---|---|---|')
    foreach ($c in $Run.Checks) {
        $note = ''
        if ($c.Status -ne 'ok') { $note = 'check could not run: ' + $c.Reason }
        if ($c.Status -eq 'partial') { $note = 'check could not run fully: ' + $c.Reason }
        $L.Add('| ' + $c.Name + ' | ' + $c.Status + ' | ' + $c.Seconds + ' | ' + (NIR-MdCell $note) + ' |')
    }
    $L.Add('')
    if ($Run.Notes.Count -gt 0) { $L.Add('## Notes'); foreach ($n in $Run.Notes) { $L.Add('- ' + (NIR-Esc $n)) }; $L.Add('') }
    $L.Add('## Evidence preservation')
    $L.Add('Order of volatility: keep the host on; capture memory; then process dumps of w3wp; then logs and files. Do not delete Temporary ASP.NET Files, logs or webshells before collection: they are the evidence. Hash everything you collect (the manifest has SHA256 for each file).')
    return ($L -join $script:NirCrLf)
}

function NIR-RenderHtml {
    param($Run, [string]$Markdown)
    $color = '#2e7d32'
    if ($Run.Verdict -eq 'Confirmed compromise') { $color = '#b71c1c' } elseif ($Run.Verdict -eq 'Suspicious') { $color = '#e65100' } elseif ($Run.Verdict -eq 'Incomplete coverage') { $color = '#5d4037' }
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append('<!DOCTYPE html><html><head><meta charset="utf-8"><title>NemesIIS triage ' + (NIR-HtmlEnc $Run.Host) + '</title>')
    [void]$sb.Append('<style>body{font-family:Segoe UI,Arial,sans-serif;margin:24px;max-width:1200px}pre{white-space:pre-wrap;background:#f5f5f5;padding:12px;font-size:13px}.v{color:#fff;padding:12px 16px;font-size:20px;background:' + $color + '}</style></head><body>')
    [void]$sb.Append('<div class="v">' + (NIR-HtmlEnc ($Run.Host + ': ' + $Run.Verdict + ' (exit ' + $Run.ExitCode + ')')) + '</div>')
    [void]$sb.Append('<pre>' + (NIR-HtmlEnc $Markdown) + '</pre></body></html>')
    return $sb.ToString()
}

function NIR-ToCsv {
    # Union of all keys across rows, so mixed manifest rows keep every column.
    param($Rows)
    $cols = [System.Collections.Generic.List[string]]::new()
    foreach ($r in $Rows) { foreach ($k in $r.Keys) { if (-not $cols.Contains([string]$k)) { $cols.Add([string]$k) } } }
    if ($cols.Count -eq 0) { return '' }
    $list = foreach ($r in $Rows) {
        $o = [ordered]@{}
        foreach ($c in $cols) { $v = $null; if ($r.Contains($c)) { $v = $r[$c] }; if ($v -is [array]) { $v = ($v -join ';') }; $o[$c] = $v }
        New-Object psobject -Property $o
    }
    if ($PSVersionTable.PSVersion.Major -ge 6) { return ((@($list) | ConvertTo-Csv) -join $script:NirCrLf) }
    return ((@($list) | ConvertTo-Csv -NoTypeInformation) -join $script:NirCrLf)
}

function NIR-SafeName { param([string]$S) return ($S -replace '[^A-Za-z0-9._-]+', '_') }

function NIR-DefaultOutDir {
    param([string]$Tool)
    $stamp = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ')
    $base = $null
    if (NIR-IsWindows) { $base = $env:ProgramData }
    if (-not $base) { $base = [IO.Path]::GetTempPath() }
    return (NIR-J $base 'NemesisIR' ((NIR-SafeName ([Environment]::MachineName)) + '_' + $Tool + '_' + $stamp))
}

function NIR-WriteReports {
    # Writes JSON, Markdown, HTML and manifest CSV/JSON. Never throws; failures become notes.
    param($Run, [string]$OutDir)
    try {
        if (-not (Test-Path -LiteralPath $OutDir)) { [void](New-Item -ItemType Directory -Path $OutDir -Force -ErrorAction Stop) }
        $md = NIR-RenderMarkdown $Run
        $base = NIR-J $OutDir ('nemesis-triage_' + (NIR-SafeName $Run.Host))
        $Run.Outputs['json'] = $base + '.json'; $Run.Outputs['markdown'] = $base + '.md'; $Run.Outputs['html'] = $base + '.html'
        $Run.Outputs['manifestCsv'] = $base + '_manifest.csv'; $Run.Outputs['manifestJson'] = $base + '_manifest.json'
        NIR-WriteText $Run.Outputs['markdown'] $md
        NIR-WriteText $Run.Outputs['html'] (NIR-RenderHtml $Run $md)
        NIR-WriteText $Run.Outputs['manifestCsv'] (NIR-ToCsv $Run.Manifest)
        NIR-WriteText $Run.Outputs['manifestJson'] (NIR-ToJson @($Run.Manifest) 6)
        NIR-WriteText $Run.Outputs['json'] (NIR-ToJson $Run 8)
    } catch {
        Write-Host ('[!] Could not write reports to ' + $OutDir + ': ' + $_.Exception.Message)
        $Run.Outputs['error'] = $_.Exception.Message
    }
}

function NIR-WriteUdf {
    # Datto RMM user-defined field: HKLM\SOFTWARE\CentraStage\Custom<N>, 255 chars max. Only when a slot (1-30) is given.
    param([int]$Slot, [string]$Text)
    if ($Slot -lt 1 -or $Slot -gt 30) { return $false }
    if (-not (NIR-IsWindows)) { return $false }
    try {
        $k = NIR-RegOpen 'HKLM' ''
        $sub = $k.CreateSubKey('SOFTWARE\CentraStage')
        $v = NIR-Esc $Text
        if ($v.Length -gt 255) { $v = $v.Substring(0, 255) }
        $sub.SetValue('Custom' + $Slot, $v, [Microsoft.Win32.RegistryValueKind]::String)
        $sub.Close()
        return $true
    } catch { Write-Host ('[!] Could not write Datto UDF ' + $Slot + ': ' + $_.Exception.Message); return $false }
}

function NIR-PrintSummary {
    # Compact console summary; Datto keeps only the first part of large outputs, so the verdict comes first and last.
    param($Run, [int]$MaxLines = 60)
    Write-Host ('==== NemesIIS triage ' + $Run.Host + ' : ' + $Run.Verdict + ' (exit ' + $Run.ExitCode + ') ====')
    if ($Run.Patch) { Write-Host ('Patch CVE-2026-142748: ' + $Run.Patch.Status + ' - ' + (NIR-Esc $Run.Patch.Summary 300)) }
    foreach ($r in @($Run.Related)) { Write-Host ('Related ' + $r.Cve + ' (' + $r.Name + '): ' + $r.Status + ' ' + $r.Kb) }
    $n = 0
    foreach ($lv in @('Compromise', 'Suspicious')) {
        foreach ($f in @($Run.Findings | Where-Object { $_.Level -eq $lv })) {
            if ($n -ge $MaxLines) { break }
            Write-Host ('[' + $f.Level.ToUpperInvariant() + '] ' + $f.Check + ': ' + (NIR-Esc ($f.Title + ' - ' + $f.Detail) 240) + ' ' + (NIR-Esc $f.Path 200))
            $n++
        }
    }
    $total = @($Run.Findings | Where-Object { $_.Level -ne 'Info' }).Count
    if ($total -gt $n) { Write-Host ('... ' + ($total - $n) + ' more finding(s) in the report') }
    foreach ($c in $Run.Checks) {
        if ($c.Status -ne 'ok') { Write-Host ('[COVERAGE] ' + $c.Name + ': check could not run' + $(if ($c.Status -eq 'partial') { ' fully' } else { '' }) + ': ' + (NIR-Esc $c.Reason 300)) }
    }
    if (@($Run.Incomplete).Count -gt 0) { Write-Host ('[!] Incomplete: ' + @($Run.Incomplete).Count + ' check(s) skipped or partial; the verdict covers only what ran.') }
    Write-Host 'Next steps:'
    $i = 1
    foreach ($s in $Run.NextSteps) { Write-Host ('  ' + $i + '. ' + $s); $i++ }
    foreach ($k in $Run.Outputs.Keys) { Write-Host ('Report ' + $k + ': ' + $Run.Outputs[$k]) }
    Write-Host ('VERDICT: ' + $Run.Verdict + ' | exit ' + $Run.ExitCode)
}

$script:XUA = 'Mozilla/5.0 (compatible; exposure-check)'

$script:XIISOS = @{ '7.5' = '2008 R2'; '8.0' = '2012'; '8.5' = '2012 R2'; '10.0' = '2016/2019/2022/2025' }

$script:XYSOD = [regex]::new("Server Error in '[^']*' Application|System\.Web\.HttpException|ASP\.NET is configured|Version Information:\s*Microsoft \.NET Framework|potentially dangerous Request\.Path", 'IgnoreCase')

$script:XWEBFORMS = [regex]::new('name="__VIEWSTATE|name="__EVENTVALIDATION|/(?:Web|Script)Resource\.axd\?d=', 'IgnoreCase')

$script:XFWCOOKIE = [regex]::new('(?:^|[\s,])(ASP\.NET_SessionId|\.ASPXAUTH|\.ASPXANONYMOUS|__AntiXsrfToken)=', 'IgnoreCase')

$script:XEXPLOITY = [regex]::new("['" + [char]34 + "\u2018-\u201f\uff02\uff07\x00-\x1f\x7f-\x9f\u2028\u2029\\]|%u|winsxs|(?:^|/)\.+(?:/|$)|/\([a-z]\(", 'IgnoreCase')

$script:XBODYMAX = 262144

function X-Now { return (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss+00:00') }

function X-Clean { param([string]$S) return [regex]::Replace([string]$S, '[\x00-\x1f\x7f-\x9f]', { param($m) '\x' + ([int][char]$m.Value).ToString('x2') }) }

function X-IsIp { param([string]$H) $ip = $null; return [Net.IPAddress]::TryParse($H, [ref]$ip) }

function X-Hostname {
    param([string]$H)
    $idn = New-Object Globalization.IdnMapping
    $h = $H
    try { $h = $idn.GetAscii($H.TrimEnd('.')) } catch { }
    $h = $h.ToLowerInvariant()
    if (-not ((X-IsIp $h) -or $h -match '^[a-z0-9_-]+(?:\.[a-z0-9_-]+)*\.?$')) { throw ('invalid host: ' + $H) }
    return $h
}

function X-Quote {
    # urllib.parse.quote(s, safe=printable ASCII 33..126): percent-encode spaces, controls and non-ASCII as UTF-8.
    param([string]$S)
    $sb = New-Object Text.StringBuilder
    foreach ($b in [Text.Encoding]::UTF8.GetBytes($S)) { if ($b -ge 33 -and $b -le 126) { [void]$sb.Append([char]$b) } else { [void]$sb.Append('%' + $b.ToString('X2')) } }
    return $sb.ToString()
}

function X-Endpoint {
    param([string]$Url, $ResolveMap)
    if ($Url -match '[\x00-\x20\x7f-\x9f\\]') { throw ('control character, space or backslash in URL: ' + (X-Clean $Url)) }
    if ($Url -notmatch '://') { if ($Url -match '^[^/]*:443(?:/|$)') { $Url = 'https://' + $Url } else { $Url = 'http://' + $Url } }
    $u = $null
    if (-not [Uri]::TryCreate($Url, [UriKind]::Absolute, [ref]$u)) { throw ('unsupported URL: ' + $Url) }
    if (@('http', 'https') -notcontains $u.Scheme -or -not $u.Host) { throw ('unsupported URL: ' + $Url) }
    $m = [regex]::Match($Url, '^[a-zA-Z]+://[^/?#]*([^?#]*)(?:\?([^#]*))?')
    $rawPath = $m.Groups[1].Value; $rawQuery = $m.Groups[2].Value
    foreach ($x in @($rawPath, $rawQuery, [Uri]::UnescapeDataString($rawPath), [Uri]::UnescapeDataString($rawQuery))) { if ($script:XEXPLOITY.IsMatch($x)) { throw ('refused path shape: ' + (X-Clean $Url)) } }
    $h = (X-Hostname ($u.Host.Trim('[', ']'))).TrimEnd('.')
    $defPort = 80; if ($u.Scheme -eq 'https') { $defPort = 443 }
    $port = $u.Port; if ($port -le 0) { $port = $defPort }
    $hh = $h; if ($h.Contains(':')) { $hh = '[' + $h + ']' }
    if ($port -ne $defPort) { $hh = $hh + ':' + $port }
    if (-not $rawPath) { $rawPath = '/' }
    $path = X-Quote $rawPath
    $last = $path.Substring($path.LastIndexOf('/') + 1)
    $prefix = $path
    if ($last) { if ($last.Contains('.')) { $prefix = $path.Substring(0, $path.Length - $last.Length) } else { $prefix = $path + '/' } }
    $connect = $h
    if ($ResolveMap.ContainsKey($h + '|' + $port)) { $connect = $ResolveMap[$h + '|' + $port] } elseif ($ResolveMap.ContainsKey($h + '|')) { $connect = $ResolveMap[$h + '|'] }
    $sni = $h; if (X-IsIp $h) { $sni = $null }
    $full = $path; if ($rawQuery) { $full = $path + '?' + (X-Quote $rawQuery) }
    return @{ scheme = $u.Scheme; host = $h; port = $port; hosthdr = $hh; prefix = $prefix; sni = $sni; connect = $connect; path = $full }
}

function X-ReadResponse {
    # Minimal HTTP/1.1 response reader: status line, headers, body (Content-Length, chunked or until close), capped at BODY_MAX.
    param([IO.Stream]$S, [int]$TimeoutMs)
    $buf = New-Object IO.MemoryStream
    $one = New-Object byte[] 65536
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $hdrEnd = -1
    $truncated = $false
    while ($true) {
        if ($sw.ElapsedMilliseconds -gt (2 * $TimeoutMs)) { $truncated = $true; break }
        $n = 0
        try { $n = $S.Read($one, 0, $one.Length) } catch { $truncated = $true; break }
        if ($n -le 0) { break }
        $buf.Write($one, 0, $n)
        if ($hdrEnd -lt 0) {
            $txt = [Text.Encoding]::GetEncoding(28591).GetString($buf.ToArray())
            $hdrEnd = $txt.IndexOf(([string][char]13 + [char]10 + [char]13 + [char]10))
        }
        if ($buf.Length -ge ($script:XBODYMAX + 65536)) { $truncated = $true; break }
    }
    $all = $buf.ToArray()
    $l1 = [Text.Encoding]::GetEncoding(28591).GetString($all)
    $he = $l1.IndexOf(([string][char]13 + [char]10 + [char]13 + [char]10))
    if ($he -lt 0) { throw 'no complete HTTP response header received' }
    $lines = $l1.Substring(0, $he).Split([string[]]@(([string][char]13 + [char]10)), [StringSplitOptions]::None)
    $sm = [regex]::Match($lines[0], '^HTTP/(\d)\.(\d)\s+(\d{3})\s*(.*)$')
    if (-not $sm.Success) { throw ('bad status line: ' + (X-Clean $lines[0])) }
    $headers = [Collections.Generic.List[object]]::new()
    for ($i = 1; $i -lt $lines.Count; $i++) { $ix = $lines[$i].IndexOf(':'); if ($ix -gt 0) { $headers.Add(@($lines[$i].Substring(0, $ix).Trim(), $lines[$i].Substring($ix + 1).Trim())) } }
    $body = New-Object byte[] 0
    $start = $he + 4
    if ($start -lt $all.Length) { $body = New-Object byte[] ($all.Length - $start); [Array]::Copy($all, $start, $body, 0, $body.Length) }
    $te = (@($headers | Where-Object { $_[0] -ieq 'transfer-encoding' } | ForEach-Object { $_[1] }) -join ',')
    if ($te -match 'chunked') {
        $out = New-Object IO.MemoryStream; $p = 0
        while ($p -lt $body.Length) {
            $e = -1; for ($j = $p; $j + 1 -lt $body.Length; $j++) { if ($body[$j] -eq 13 -and $body[$j + 1] -eq 10) { $e = $j; break } }
            if ($e -lt 0) { $truncated = $true; break }
            $szs = ([Text.Encoding]::ASCII.GetString($body, $p, $e - $p) -split ';')[0].Trim()
            $sz = 0; try { $sz = [Convert]::ToInt32($szs, 16) } catch { $truncated = $true; break }
            if ($sz -eq 0) { break }
            $p = $e + 2
            $take = [Math]::Min($sz, $body.Length - $p); $out.Write($body, $p, $take)
            if ($take -lt $sz) { $truncated = $true; break }
            $p = $p + $sz + 2
        }
        $body = $out.ToArray()
    } else {
        $cl = @($headers | Where-Object { $_[0] -ieq 'content-length' } | ForEach-Object { $_[1] } | Select-Object -First 1)
        if ($cl.Count -gt 0) { $n = 0; if ([int]::TryParse([string]$cl[0], [ref]$n) -and $n -lt $body.Length) { $b2 = New-Object byte[] $n; [Array]::Copy($body, 0, $b2, 0, $n); $body = $b2 } }
    }
    if ($body.Length -gt $script:XBODYMAX) { $b2 = New-Object byte[] $script:XBODYMAX; [Array]::Copy($body, 0, $b2, 0, $script:XBODYMAX); $body = $b2; $truncated = $true }
    return @{ VMajor = [int]$sm.Groups[1].Value; VMinor = [int]$sm.Groups[2].Value; Status = [int]$sm.Groups[3].Value; Reason = $sm.Groups[4].Value; Headers = $headers; Body = $body; Truncated = $truncated }
}

function X-HGet { param($P, [string]$Name) if (-not $P.Contains('headers')) { return '' } return ((@($P.headers | Where-Object { $_[0] -ieq $Name } | ForEach-Object { $_[1] })) -join ', ') }

function X-Fetch {
    param($Ep, [string]$Path, [double]$TimeoutS)
    $tms = [int]($TimeoutS * 1000)
    $hdrs = @(@('Host', $Ep.hosthdr), @('User-Agent', $script:XUA), @('Accept', '*/*'), @('Connection', 'close'))
    $ip = $Ep.connect; if ($ip.Contains(':')) { $ip = '[' + $ip + ']' }
    $p = [ordered]@{ ts = (X-Now); url = ($Ep.scheme + '://' + $Ep.hosthdr + $Path); connect = ($ip + ':' + $Ep.port); raw_request = ('GET ' + $Path + ' HTTP/1.1' + $script:NirCrLf + (($hdrs | ForEach-Object { $_[0] + ': ' + $_[1] + $script:NirCrLf }) -join '')) }
    $tcp = New-Object Net.Sockets.TcpClient
    try {
        try {
            $ar = $tcp.BeginConnect($Ep.connect, $Ep.port, $null, $null)
            if (-not $ar.AsyncWaitHandle.WaitOne($tms)) { throw (New-Object TimeoutException('timed out')) }
            $tcp.EndConnect($ar)
        } catch { $p.Remove('raw_request'); $p['error'] = [string]$_.Exception.GetBaseException().Message; $p['connect_failed'] = $true; return $p }
        $tcp.ReceiveTimeout = $tms; $tcp.SendTimeout = $tms
        $s = $tcp.GetStream()
        if ($Ep.scheme -eq 'https') {
            try {
                $cb = [Net.Security.RemoteCertificateValidationCallback] { param($a, $b, $c, $d) return $true }
                $ssl = New-Object Net.Security.SslStream($s, $false, $cb)
                $prot = [Security.Authentication.SslProtocols]::Tls12
                foreach ($n in @('Tls', 'Tls11', 'Tls13')) { try { $prot = $prot -bor [Security.Authentication.SslProtocols]$n } catch { } }
                $sniName = $Ep.sni; if (-not $sniName) { $sniName = $Ep.host }
                $ssl.AuthenticateAsClient($sniName, $null, $prot, $false)
                $certSha = ''
                try { $certSha = (NIR-Sha256Bytes $ssl.RemoteCertificate.GetRawCertData()) } catch { }
                $p['tls'] = [ordered]@{ version = [string]$ssl.SslProtocol; cipher = [string]$ssl.CipherAlgorithm; cert_sha256 = $certSha }
                $s = $ssl
            } catch {
                $p.Remove('raw_request'); $msg = [string]$_.Exception.GetBaseException().Message
                $p['error'] = $msg; $p['connect_failed'] = $true; $p['tls_legacy'] = [bool]($msg -match 'protocol|cipher|algorithm|handshake')
                return $p
            }
        }
        $req = [Text.Encoding]::ASCII.GetBytes($p.raw_request + $script:NirCrLf)
        $s.Write($req, 0, $req.Length); $s.Flush()
        $r = X-ReadResponse $s $tms
    } catch { $p['error'] = [string]$_.Exception.GetBaseException().Message; return $p } finally { $tcp.Close() }
    $raw = $r.Body
    $data = $raw
    $ce = (X-HGet @{ headers = $r.Headers } 'content-encoding').ToLowerInvariant()
    if (@('gzip', 'x-gzip', 'deflate') -contains $ce) {
        try {
            $ms = New-Object IO.MemoryStream(, $raw)
            if ($raw.Length -gt 1 -and $raw[0] -eq 0x1f -and $raw[1] -eq 0x8b) { $z = New-Object IO.Compression.GZipStream($ms, [IO.Compression.CompressionMode]::Decompress) } else { if ($raw.Length -gt 2 -and ($raw[0] -band 0x0f) -eq 8) { [void]$ms.Seek(2, 'Begin') }; $z = New-Object IO.Compression.DeflateStream($ms, [IO.Compression.CompressionMode]::Decompress) }
            $o2 = New-Object IO.MemoryStream; $z.CopyTo($o2); $data = $o2.ToArray()
        } catch { $data = $raw }
    }
    $ct = X-HGet @{ headers = $r.Headers } 'content-type'
    $cs = [regex]::Match($ct, 'charset=([\w-]+)')
    $body = $null
    try { $enc = [Text.Encoding]::UTF8; if ($cs.Success) { $enc = [Text.Encoding]::GetEncoding($cs.Groups[1].Value) }; $body = (New-Object Text.UTF8Encoding($false, $true)).GetString($data); if ($cs.Success -and $cs.Groups[1].Value -notmatch '^utf-?8$') { $body = $enc.GetString($data) } } catch { $body = [Text.Encoding]::GetEncoding(28591).GetString($data) }
    $p['truncated'] = $r.Truncated
    $p['status'] = $r.Status; $p['reason'] = $r.Reason; $p['headers'] = @($r.Headers | ForEach-Object { , @($_[0], $_[1]) })
    $p['body'] = $body.Substring(0, [Math]::Min(65536, $body.Length)); $p['body_bytes'] = $raw.Length; $p['body_sha256'] = (NIR-Sha256Bytes $raw); $p['ts_response'] = (X-Now)
    $p['raw_response'] = 'HTTP/' + $r.VMajor + '.' + $r.VMinor + ' ' + $r.Status + ' ' + $r.Reason + $script:NirCrLf + (($r.Headers | ForEach-Object { $_[0] + ': ' + $_[1] + $script:NirCrLf }) -join '') + $script:NirCrLf + $body.Substring(0, [Math]::Min(4000, $body.Length))
    return $p
}

function X-Check {
    param([string]$TargetUrl, [double]$TimeoutS, $ResolveMap)
    $ep = X-Endpoint $TargetUrl $ResolveMap
    $rnd = [Guid]::NewGuid().ToString('N').Substring(0, 12)
    $probes = [ordered]@{}; $strong = [Collections.Generic.HashSet[string]]::new(); $weak = [Collections.Generic.HashSet[string]]::new()
    $url = $ep.scheme + '://' + $ep.hosthdr + $ep.path
    $p = X-Fetch $ep $ep.path $TimeoutS
    $probes['root'] = $p
    for ($hop = 1; $hop -le 3; $hop++) {
        $loc = X-HGet $p 'location'
        $stt = 0; if ($p.Contains('status')) { $stt = $p.status }
        if (@(301, 302, 303, 307, 308) -notcontains $stt -or -not $loc) { break }
        try { $url = (New-Object Uri((New-Object Uri($url)), $loc)).AbsoluteUri; $nxt = X-Endpoint $url $ResolveMap } catch { [void]$weak.Add('redirect-invalid:' + (X-Clean $loc)); break }
        if ($nxt.host -ne $ep.host) { [void]$weak.Add('redirect-offhost:' + $nxt.hosthdr); break }
        [void]$weak.Add('redirect:' + $url)
        $p = X-Fetch $nxt $nxt.path $TimeoutS
        $probes['root' + $hop] = $p
        if ($p.Contains('connect_failed')) { break }
        $ep = $nxt
    }
    $base = $ep.prefix
    foreach ($pair in @(@('aspx', ($rnd + '.aspx')), @('webresource', 'WebResource.axd'), @('trace', 'trace.axd'), @('badchar', ($rnd + ':')), @('control', $rnd))) {
        if ($probes['root'].Contains('connect_failed')) { $probes[$pair[0]] = [ordered]@{} } else { $probes[$pair[0]] = X-Fetch $ep ($base + $pair[1]) $TimeoutS }
    }
    foreach ($key in @($probes.Keys)) {
        $p = $probes[$key]
        if (-not $p.Contains('status')) { continue }
        $server = X-HGet $p 'server'; $loc = X-HGet $p 'location'
        $m = [regex]::Match($server, 'Microsoft-IIS/([\d.]+)'); if ($m.Success) { [void]$weak.Add('iis:' + $m.Groups[1].Value) }
        if ($server.StartsWith('Microsoft-HTTPAPI')) { if ($p.body.Contains('Invalid Hostname')) { [void]$weak.Add('httpapi:invalid-hostname') } else { [void]$weak.Add('httpapi') } }
        if ((X-HGet $p 'x-powered-by').ToLowerInvariant().Contains('asp.net')) { [void]$weak.Add('x-powered-by:asp.net') }
        if ($server.ToLowerInvariant().Contains('kestrel') -or (X-HGet $p 'set-cookie').Contains('.AspNetCore.')) { [void]$weak.Add('aspnetcore') }
        foreach ($h in @('x-aspnet-version', 'x-aspnetmvc-version')) { $v = X-HGet $p $h; if ($v) { [void]$strong.Add($h + ':' + (X-Clean $v)) } }
        if ($script:XYSOD.IsMatch($p.body)) { [void]$strong.Add('aspnet-error-page:' + $key) }
        if ($loc.Contains('aspxerrorpath=')) { [void]$strong.Add('aspxerrorpath-redirect:' + $key) }
        foreach ($cm in $script:XFWCOOKIE.Matches((X-HGet $p 'set-cookie'))) { [void]$strong.Add('cookie:' + $cm.Groups[1].Value) }
        if ($key.StartsWith('root') -and $script:XWEBFORMS.IsMatch($p.body)) { [void]$strong.Add('webforms-markup') }
    }
    $t = $probes['trace']; $b = $probes['badchar']; $c = $probes['control']
    if ($t.Contains('status') -and $t.status -eq 403 -and $t.body.ToLowerInvariant().Contains('trace error')) { [void]$strong.Add('trace.axd-handler') }
    if ($b.Contains('status') -and $b.status -eq 400 -and $c.Contains('status') -and $c.status -ne 400 -and -not (X-HGet $b 'server').StartsWith('Microsoft-HTTPAPI')) { [void]$strong.Add('request-validation:400/' + $c.status) }
    $iis = $null; foreach ($s in $weak) { if ($s.StartsWith('iis:')) { $iis = $s.Split(':')[1]; break } }
    $iisHint = [bool]$iis; foreach ($s in $weak) { if ($s.StartsWith('httpapi') -or $s.StartsWith('x-powered-by')) { $iisHint = $true } }
    $onlyRv = ($strong.Count -gt 0 -and @($strong | Where-Object { -not $_.StartsWith('request-validation') }).Count -eq 0)
    $tls = @($probes.Keys | Where-Object { $probes[$_].Contains('tls_legacy') -and $probes[$_].tls_legacy })
    foreach ($k in $tls) { [void]$weak.Add('tls-legacy:' + $k) }
    $any = @($probes.Keys | Where-Object { $probes[$_].Contains('status') }).Count -gt 0
    $verdict = 'NOT_DETECTED'
    if ($onlyRv -and -not $iisHint) { $verdict = 'POSSIBLE_ASPNET' } elseif ($strong.Count -gt 0) { $verdict = 'LIKELY_EXPOSED' } elseif ($tls.Count -gt 0) { $verdict = 'TLS_LEGACY_UNSUPPORTED' } elseif (-not $any) { $verdict = 'UNREACHABLE' } elseif ($weak.Contains('aspnetcore')) { $verdict = 'ASPNET_CORE' } elseif ($iisHint) { $verdict = 'IIS_ONLY' }
    $sig = [string[]]@($strong); [Array]::Sort($sig, [StringComparer]::Ordinal)
    $hin = [string[]]@($weak); [Array]::Sort($hin, [StringComparer]::Ordinal)
    $ws = $null; if ($iis -and $script:XIISOS.ContainsKey($iis)) { $ws = $script:XIISOS[$iis] }
    $kept = [ordered]@{}; foreach ($k in $probes.Keys) { if ($probes[$k].Count -gt 0) { $kept[$k] = $probes[$k] } }
    $res = [ordered]@{ target = $TargetUrl; effective_base = ($ep.scheme + '://' + $ep.hosthdr + $base); ts = (X-Now); verdict = $verdict; iis_version = $iis; windows_server = $ws; signals = @($sig); hints = @($hin); probes = $kept }
    if ($verdict -eq 'TLS_LEGACY_UNSUPPORTED') { $tp = $probes[$tls[0]]; $res['error'] = $tp.url + ': ' + $tp.error + ' (local .NET ' + [Environment]::Version + ')' } elseif ($verdict -eq 'UNREACHABLE') { $res['error'] = $probes['root'].error }
    return $res
}

function X-Main {
    param($Bound)
    Set-StrictMode -Version 2
    try {
        if ($null -eq $Bound) { $Bound = @{} }
        $spec = [ordered]@{ Target = 'array'; File = 'string'; OutDir = 'string'; Timeout = 'string'; Jsonl = 'bool'; Resolve = 'array' }
        $O = @{}
        foreach ($k in $spec.Keys) { $cur = $null; if ($Bound.ContainsKey($k)) { $cur = $Bound[$k] } elseif ($k -eq 'OutDir') { $cur = 'evidence/scan' } elseif ($k -eq 'Timeout') { $cur = 10 }; $O[$k] = NIR-Opt $k $cur $Bound $spec[$k] }
        $O.OutDir = NIR-FullPath ([string]$O.OutDir)
        if ($O.File) { $O.File = NIR-FullPath ([string]$O.File) }
        $targets = [Collections.Generic.List[string]]::new()
        foreach ($t in @($O.Target | Where-Object { $_ })) { $targets.Add([string]$t) }
        if ($O.File) { foreach ($l in [IO.File]::ReadAllLines($O.File)) { $s = $l.Trim().TrimStart([char]0xFEFF); if ($s -and -not $s.StartsWith('#')) { $targets.Add($s) } } }
        if ($targets.Count -eq 0) { [Console]::Error.WriteLine('error: no targets'); return 2 }
        $to = [double]$O.Timeout
        if ($to -le 0) { [Console]::Error.WriteLine('error: timeout must be > 0'); return 2 }
        $rmap = @{}
        foreach ($r in @($O.Resolve | Where-Object { $_ })) {
            $m = [regex]::Match($r, '^([^:\[\]]+):(?:(\d{1,5}):)?(\[[^\]]+\]|[^:]+)$')
            $ok = $m.Success -and (X-IsIp ($m.Groups[3].Value.Trim('[', ']'))) -and ($m.Groups[3].Value.Contains(':') -eq $m.Groups[3].Value.StartsWith('['))
            if (-not $ok) { [Console]::Error.WriteLine('error: -Resolve ' + $r + ': expected HOST:ADDR or HOST:PORT:ADDR, IPv6 as [ADDR]'); return 2 }
            $rmap[((X-Hostname $m.Groups[1].Value).TrimEnd('.') + '|' + $m.Groups[2].Value)] = $m.Groups[3].Value.Trim('[', ']')
        }
        if (-not (Test-Path -LiteralPath $O.OutDir)) { [void](New-Item -ItemType Directory -Path $O.OutDir -Force) }
        $stamp = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmss') + 'Z_' + [Guid]::NewGuid().ToString('N').Substring(0, 6)
        $rows = [Collections.Generic.List[object]]::new()
        $verdicts = [Collections.Generic.List[string]]::new()
        foreach ($t in $targets) {
            try { $res = X-Check $t $to $rmap } catch { $res = [ordered]@{ target = $t; ts = (X-Now); verdict = 'ERROR'; error = [string]$_.Exception.Message; iis_version = $null; windows_server = $null; signals = @(); hints = @(); probes = [ordered]@{} } }
            $name = (($res.ts -replace '[-:]', '').Substring(0, 15)) + 'Z_' + (([regex]::Replace($t, '[^A-Za-z0-9.-]+', '_')).Trim('_') | ForEach-Object { $_.Substring(0, [Math]::Min(80, $_.Length)) }) + '_' + [Guid]::NewGuid().ToString('N').Substring(0, 6)
            $basep = NIR-J $O.OutDir $name
            $http = New-Object Text.StringBuilder
            foreach ($k in $res.probes.Keys) { $p = $res.probes[$k]; [void]$http.Append('### ' + $p.ts + ' [' + $k + '] ' + $p.url + $(if ($p.Contains('connect')) { ' (connect ' + $p.connect + ')' } else { '' }) + [char]10 + $(if ($p.Contains('raw_request')) { $p.raw_request } else { '' }) + [char]10 + $(if ($p.Contains('raw_response')) { $p.raw_response } elseif ($p.Contains('error')) { $p.error } else { '' }) + [char]10 + [char]10) }
            NIR-WriteText ($basep + '.http.txt') $http.ToString()
            NIR-WriteText ($basep + '.json') (NIR-ToJson $res 8)
            $err = ''; if ($res.Contains('error')) { $err = [string]$res.error }
            $row = [ordered]@{ ts = $res.ts; target = (X-Clean $t); verdict = $res.verdict; iis_version = [string]$res.iis_version; windows_server = [string]$res.windows_server; signals = (@($res.signals) -join ','); hints = (@($res.hints) -join ','); error = $err; evidence = ($name + '.json') }
            $rows.Add($row); $verdicts.Add($res.verdict)
            if ($O.Jsonl) { Write-Output (NIR-ToJson $row 3 -Compress) } else { $iv = 'None'; if ($row.iis_version) { $iv = $row.iis_version }; $wsv = 'None'; if ($row.windows_server) { $wsv = $row.windows_server }; $sg = '-'; if ($row.signals) { $sg = $row.signals }; $hn = '-'; if ($row.hints) { $hn = $row.hints }; Write-Host ($row.ts + '  ' + $row.verdict.PadRight(22) + ' ' + $row.target + '  IIS=' + $iv + ' (' + $wsv + ')  signals=' + $sg + '  hints=' + $hn + $(if ($err) { '  ' + (X-Clean $err) } else { '' })) }
        }
        NIR-WriteText (NIR-J $O.OutDir ('index_' + $stamp + '.csv')) (NIR-ToCsv $rows)
        $code = 0
        if ($verdicts.Contains('LIKELY_EXPOSED') -or $verdicts.Contains('POSSIBLE_ASPNET')) { $code = 1 } elseif ($verdicts.Contains('ERROR') -or $verdicts.Contains('TLS_LEGACY_UNSUPPORTED')) { $code = 3 }
        $v = 'No exposure detected'; if ($code -eq 1) { $v = 'ASP.NET Framework exposed' } elseif ($code -eq 3) { $v = 'Incomplete coverage' }
        [Console]::Error.WriteLine('VERDICT: ' + $v + ' | exit ' + $code)
        if ($code -eq 1) { [Console]::Error.WriteLine('  1. Run Invoke-NemesisCompiledTriage.ps1 and Install-NemesisPatches.ps1 on each LIKELY_EXPOSED host: this scan cannot see patch level.') }
        if ($code -eq 3) { [Console]::Error.WriteLine('  1. Some targets errored or need legacy TLS; rescan them from another machine.') }
        return $code
    } catch { [Console]::Error.WriteLine('error: ' + $_.Exception.Message); [Console]::Error.WriteLine('VERDICT: Incomplete coverage | exit 3'); return 3 }
}

if ($env:NIR_NO_MAIN -ne '1') {
    $nirBound = @{}
    if ((Test-Path variable:PSBoundParameters) -and $PSBoundParameters) { foreach ($k in $PSBoundParameters.Keys) { $nirBound[$k] = $PSBoundParameters[$k] } }
    $nirCode = @(X-Main $nirBound)[-1]
    NIR-Exit $nirCode
}

