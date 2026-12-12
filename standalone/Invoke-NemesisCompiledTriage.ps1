<#
.SYNOPSIS
  NemesIIS (CVE-2026-142748) host triage: compiled-page payloads, dropped files, machine keys, event logs, IIS logs, persistence, patch state.
.DESCRIPTION
  Read-only on the evidence (it writes only its own reports, an optional evidence zip and, when asked, one Datto UDF). No network calls.
  Works three ways: as a .ps1, as a Datto RMM component or Quick Job (options as input variables of the same name), or pasted into a console
  (set options first as environment variables, e.g. $env:CollectEvidence='true').
  Verdict and exit code: 0 No evidence, 1 Suspicious, 2 Confirmed compromise, 3 Incomplete coverage, 4 No evidence but unpatched/pending restart.
  Every check runs inside its own try/catch; a check that cannot run is listed as "check could not run: <reason>" and the run is marked incomplete.
  Ports and credits: IIS log hunt is a port of offseq/nemesiis-check hunt_iis_logs.py (MIT); patch logic follows offseq Check-NemesIIS.ps1;
  indicators come from VulnCheck, Huntress, Elastic Security Labs, dinosn PoC and nemesiis.org (see iocs/nemesiis-iocs.json for the source of each).
.EXAMPLE
  powershell -NoProfile -ExecutionPolicy Bypass -File .\Invoke-NemesisCompiledTriage.ps1 -CollectEvidence
.EXAMPLE
  .\Invoke-NemesisCompiledTriage.ps1 -OfflineRoot D:\collected\WEB01 -EvtxPath D:\collected\WEB01\evtx\*.evtx
#>
param(
    [string]$OutputDir,
    [string]$IocPath,
    [string[]]$ScanRoot,
    [string[]]$LogPath,
    [string[]]$EvtxPath,
    [string]$OfflineRoot,
    [int]$Days = 45,
    [int]$MaxFileMB = 25,
    [int]$MaxFiles = 50000,
    [switch]$CollectEvidence,
    [switch]$UseVSS,
    [switch]$KeepWorkingCopies,
    [string[]]$Checks,
    [string[]]$SkipChecks,
    [int]$UdfSlot = 0,
    [switch]$NoReport,
    [int]$MaxConsoleLines = 60,
    [string]$WinDir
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

# ---- included from src/common/Access.ps1 ----
# ---- Locked / protected artifacts, event logs, privilege detection (inlined by tools/Build-Standalone.ps1) ----
# Order for files: live shared read -> temp copy (plain, then robocopy /B backup mode when admin) -> VSS shadow (opt-in -UseVSS, admin).
# Never stops services or kills processes to release a lock.
$script:NirWorkDir = $null

$script:NirUseVss = $false

$script:NirKeepWork = $false

$script:NirShadows = ([System.Collections.Generic.List[object]]::new())

$script:NirArtifacts = ([System.Collections.Generic.List[object]]::new())

function NIR-IsSystem {
    if (-not (NIR-IsWindows)) { return $false }
    try { return [bool][Security.Principal.WindowsIdentity]::GetCurrent().IsSystem } catch { return $false }
}

function NIR-ErrKind {
    # Classify an exception: locked, access-denied, not-found, other.
    param($Err)
    $e = $Err
    if ($e -is [System.Management.Automation.ErrorRecord]) { $e = $e.Exception }
    while ($e -is [System.Management.Automation.MethodInvocationException] -and $e.InnerException) { $e = $e.InnerException }
    if ($e -is [System.UnauthorizedAccessException] -or $e -is [System.Security.SecurityException]) { return 'access-denied' }
    if ($e -is [System.IO.FileNotFoundException] -or $e -is [System.IO.DirectoryNotFoundException]) { return 'not-found' }
    if ($e -is [System.IO.IOException]) {
        $hr = $e.HResult -band 0xFFFF
        if ($hr -eq 32 -or $hr -eq 33) { return 'locked' }
        $m = [string]$e.Message
        if ($m -match 'being used by another process|locked a portion|sharing violation|resource temporarily unavailable') { return 'locked' }
        if ($m -match 'denied') { return 'access-denied' }
        return 'locked'
    }
    $msg = [string]$e.Message
    if ($msg -match 'denied|unauthorized') { return 'access-denied' }
    if ($msg -match 'not found|does not exist|could not find') { return 'not-found' }
    return 'other'
}

function NIR-WorkDir {
    if ($script:NirWorkDir -and (Test-Path -LiteralPath $script:NirWorkDir)) { return $script:NirWorkDir }
    $script:NirWorkDir = NIR-J ([IO.Path]::GetTempPath()) ('NemesisIR-work-' + [Guid]::NewGuid().ToString('N').Substring(0, 8))
    [void](New-Item -ItemType Directory -Path $script:NirWorkDir -Force)
    return $script:NirWorkDir
}

function NIR-TryOpenLive {
    # FileShare ReadWrite|Delete lets us read IIS logs that HTTP.sys/W3SVC is still writing, and assemblies w3wp has mapped.
    param([string]$Path)
    $Path = NIR-FullPath $Path
    return [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
}

function NIR-CopyToWork {
    # Returns the path of a working copy or throws. Plain copy first; robocopy /B (backup privilege) when admin on Windows.
    param([string]$Path)
    $dir = NIR-J (NIR-WorkDir) ([Guid]::NewGuid().ToString('N').Substring(0, 8))
    [void](New-Item -ItemType Directory -Path $dir -Force)
    $Path = NIR-FullPath $Path
    $dest = NIR-J $dir ([IO.Path]::GetFileName($Path))
    $first = $null
    try { [IO.File]::Copy($Path, $dest, $true); return New-Object psobject -Property @{ Path = $dest; Method = 'copy' } } catch { $first = $_ }
    if ((NIR-IsWindows) -and (NIR-IsAdmin)) {
        $rc = NIR-NativePath (NIR-J $env:windir 'System32' 'robocopy.exe')
        if (Test-Path -LiteralPath $rc) {
            $null = & $rc ([IO.Path]::GetDirectoryName($Path)) $dir ([IO.Path]::GetFileName($Path)) '/B' '/R:0' '/W:0' '/NP' '/NJH' '/NJS' '/NFL' '/NDL' 2>&1
            if (Test-Path -LiteralPath $dest) { return New-Object psobject -Property @{ Path = $dest; Method = 'backup-copy' } }
        }
    }
    throw $first.Exception
}

function NIR-VssShadowFor {
    # Create (once per volume) a client-accessible shadow copy and link it under the work folder. Returns the shadow root path.
    param([string]$Volume)
    foreach ($s in $script:NirShadows) { if ($s.Volume -eq $Volume) { return $s.Link } }
    $cls = Get-CimClass -ClassName Win32_ShadowCopy -ErrorAction Stop
    $res = Invoke-CimMethod -CimClass $cls -MethodName Create -Arguments @{ Volume = $Volume; Context = 'ClientAccessible' } -ErrorAction Stop
    if ([int]$res.ReturnValue -ne 0) { throw ('Win32_ShadowCopy.Create returned ' + $res.ReturnValue) }
    $id = $res.ShadowID
    $sc = Get-CimInstance -ClassName Win32_ShadowCopy -Filter ("ID='" + $id + "'") -ErrorAction Stop
    $link = NIR-J (NIR-WorkDir) ('vss_' + $Volume.Substring(0, 1))
    $null = & cmd.exe /c mklink /d $link ($sc.DeviceObject + '\') 2>&1
    $script:NirShadows.Add((New-Object psobject -Property @{ Volume = $Volume; Id = $id; Link = $link }))
    NIR-Note ('VSS shadow ' + $id + ' created for ' + $Volume + ' (removed at the end of the run)')
    return $link
}

function NIR-VssPath {
    param([string]$Path)
    if (-not $script:NirUseVss) { throw 'VSS fallback not enabled (-UseVSS)' }
    if (-not ((NIR-IsWindows) -and (NIR-IsAdmin))) { throw 'VSS fallback needs an elevated session' }
    $full = [IO.Path]::GetFullPath((NIR-FullPath $Path))
    $vol = $full.Substring(0, 3)
    $root = NIR-VssShadowFor $vol
    return (NIR-J $root $full.Substring(3))
}

function NIR-RemoveShadows {
    foreach ($s in @($script:NirShadows)) {
        try { if (Test-Path -LiteralPath $s.Link) { [IO.Directory]::Delete($s.Link) } } catch { }
        try { Get-CimInstance -ClassName Win32_ShadowCopy -Filter ("ID='" + $s.Id + "'") -ErrorAction Stop | Remove-CimInstance -ErrorAction Stop } catch { Write-Host ('[!] Could not remove VSS shadow ' + $s.Id + ': ' + $_.Exception.Message + ' (remove it with: vssadmin delete shadows /shadow=' + $s.Id + ')') }
    }
    $script:NirShadows.Clear()
}

function NIR-CleanupWork {
    NIR-RemoveShadows
    if ($script:NirWorkDir -and (Test-Path -LiteralPath $script:NirWorkDir)) {
        if ($script:NirKeepWork) { NIR-Note ('Working copies kept in ' + $script:NirWorkDir); return }
        try { Remove-Item -LiteralPath $script:NirWorkDir -Recurse -Force -ErrorAction Stop } catch { Write-Host ('[!] Could not remove working folder ' + $script:NirWorkDir) }
    }
    $script:NirWorkDir = $null
}

function NIR-RecordArtifact {
    param([string]$Path, [string]$Mode, [string]$ReadPath, [string]$Sha256, [string]$Err, [string]$Kind)
    $row = [ordered]@{ Path = $Path; Access = $Mode; ReadFrom = $ReadPath; Sha256 = $Sha256; Error = $Err; ErrorKind = $Kind }
    $script:NirArtifacts.Add($row)
    if ($script:NirRun) {
        if (-not $script:NirRun.Contains('Artifacts')) { $script:NirRun['Artifacts'] = $script:NirArtifacts }
    }
    return $row
}

function NIR-OpenArtifact {
    # Returns @{ Stream; Mode = live|copy|backup-copy|vss; ReadPath } or throws 'locked: ...' / 'access-denied: ...' / 'not-found: ...'.
    param([string]$Path)
    $errs = ([System.Collections.Generic.List[string]]::new())
    $kind = 'other'
    try {
        $s = NIR-TryOpenLive $Path
        return @{ Stream = $s; Mode = 'live'; ReadPath = $Path }
    } catch { $kind = NIR-ErrKind $_; $errs.Add('live: ' + $_.Exception.Message) }
    if ($kind -eq 'not-found') { throw ('not-found: ' + $Path) }
    try {
        $c = NIR-CopyToWork $Path
        $s = NIR-TryOpenLive $c.Path
        return @{ Stream = $s; Mode = $c.Method; ReadPath = $c.Path }
    } catch { $errs.Add('copy: ' + $_.Exception.Message) }
    if ($script:NirUseVss) {
        try {
            $vp = NIR-VssPath $Path
            $s = NIR-TryOpenLive $vp
            return @{ Stream = $s; Mode = 'vss'; ReadPath = $vp }
        } catch { $errs.Add('vss: ' + $_.Exception.Message) }
    }
    $hint = ''
    if ($kind -eq 'access-denied' -and -not (NIR-IsAdmin)) { $hint = ' (needs elevation: rerun as administrator or SYSTEM)' }
    if ($kind -eq 'locked' -and -not $script:NirUseVss) { $hint = ' (locked by another process; an admin can retry with -UseVSS)' }
    throw ($kind + ': ' + $Path + $hint + ' [' + ($errs -join ' | ') + ']')
}

function NIR-ReadArtifactBytes {
    # Reads up to MaxBytes with the fallback chain, hashes the whole readable file, records the artifact. Returns @{ Bytes; Sha256; Mode; Length; Truncated }.
    param([string]$Path, [long]$MaxBytes = 26214400)
    $o = $null
    try { $o = NIR-OpenArtifact $Path } catch {
        $m = [string]$_.Exception.Message
        $k = 'other'; if ($m -match '^(locked|access-denied|not-found|other):') { $k = $Matches[1] }
        [void](NIR-RecordArtifact $Path 'unreadable' $null $null $m $k)
        throw
    }
    $fs = $o.Stream
    try {
        $total = $fs.Length
        $len = [long][Math]::Min($total, $MaxBytes)
        $buf = New-Object byte[] $len
        $off = 0
        while ($off -lt $len) { $n = $fs.Read($buf, $off, [int]($len - $off)); if ($n -le 0) { break }; $off += $n }
        $sha = $null
        $h = [System.Security.Cryptography.SHA256]::Create()
        try { [void]$fs.Seek(0, [IO.SeekOrigin]::Begin); $sha = ([BitConverter]::ToString($h.ComputeHash($fs))).Replace('-', '').ToLowerInvariant() } catch { $sha = $null } finally { $h.Dispose() }
        [void](NIR-RecordArtifact $Path $o.Mode $o.ReadPath $sha $null $null)
        return @{ Bytes = $buf; Sha256 = $sha; Mode = $o.Mode; Length = $total; Truncated = ($total -gt $MaxBytes) }
    } finally { $fs.Dispose() }
}

# ---- Event logs ----
function NIR-GetWinEventSafe {
    # Thin wrapper so tests can mock it.
    param([hashtable]$Filter, [int]$Max = 5000)
    return @(Get-WinEvent -FilterHashtable $Filter -MaxEvents $Max -ErrorAction Stop)
}

function NIR-WevtutilExport {
    # Export a copy of a live channel to temp (works when the live read is refused but export is allowed, e.g. Backup Operators).
    param([string]$LogName, [int]$Days)
    $dest = NIR-J (NIR-WorkDir) ((NIR-SafeName $LogName) + '.evtx')
    $ms = [long]$Days * 86400000
    $q = '*[System[TimeCreated[timediff(@SystemTime) <= ' + $ms + ']]]'
    $exe = NIR-NativePath (NIR-J $env:windir 'System32' 'wevtutil.exe')
    $out = & $exe epl $LogName $dest ('/q:' + $q) '/ow:true' 2>&1
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $dest)) { throw ('wevtutil epl failed (' + $LASTEXITCODE + '): ' + (($out | Out-String).Trim())) }
    return $dest
}

function NIR-EvtErrKind {
    param($Err)
    $m = [string]$Err.Exception.Message
    $id = ''
    try { $id = [string]$Err.FullyQualifiedErrorId } catch { $id = '' }
    if ($id -match 'NoMatchingEventsFound' -or $m -match 'No events were found') { return 'no-events' }
    if ($m -match 'There is not an event log|could not be found|channel .* not found|does not exist|not an event log' -or $Err.Exception -is [System.Diagnostics.Eventing.Reader.EventLogNotFoundException]) { return 'not-found' }
    if ($m -match 'unauthorized|denied' -or $Err.Exception -is [System.UnauthorizedAccessException]) { return 'access-denied' }
    return 'other'
}

function NIR-ReadEvents {
    # Returns @{ Events; Status = ok|no-events|not-found|access-denied|failed; Mode = live|export|offline; Error }.
    # Offline .evtx files (EvtxPath) win: they come from collected hosts. Filter keys: ProviderName, Id, StartTime.
    param([string]$LogName, [hashtable]$Filter, [int]$Days = 45, [string[]]$EvtxPath, [int]$Max = 5000)
    $res = @{ Events = @(); Status = 'ok'; Mode = 'live'; Error = $null; Log = $LogName }
    $f = @{}
    foreach ($k in $Filter.Keys) { $f[$k] = $Filter[$k] }
    if (-not $f.ContainsKey('StartTime')) { $f['StartTime'] = (Get-Date).AddDays(-1 * $Days) }
    $off = @($EvtxPath | Where-Object { $_ })
    if ($off.Count -gt 0) {
        $res.Mode = 'offline'
        $all = ([System.Collections.Generic.List[object]]::new())
        $errs = ([System.Collections.Generic.List[string]]::new())
        foreach ($p in $off) {
            $g = $f.Clone(); $g['Path'] = $p
            try { foreach ($e in (NIR-GetWinEventSafe $g $Max)) { $all.Add($e) } } catch { $k = NIR-EvtErrKind $_; if ($k -ne 'no-events') { $errs.Add($p + ': ' + $k + ': ' + $_.Exception.Message) } }
        }
        $res.Events = $all.ToArray()
        if ($errs.Count -gt 0) { $res.Status = 'failed'; $res.Error = ($errs -join '; ') } elseif ($all.Count -eq 0) { $res.Status = 'no-events' }
        return $res
    }
    $g = $f.Clone(); $g['LogName'] = $LogName
    try {
        $res.Events = @(NIR-GetWinEventSafe $g $Max)
        if ($res.Events.Count -eq 0) { $res.Status = 'no-events' }
        return $res
    } catch {
        $kind = NIR-EvtErrKind $_
        $res.Error = $_.Exception.Message
        if ($kind -eq 'no-events') { $res.Status = 'no-events'; $res.Error = $null; return $res }
        if ($kind -eq 'not-found') { $res.Status = 'not-found'; return $res }
        $res.Status = $kind
    }
    try {
        $copy = NIR-WevtutilExport $LogName $Days
        $h = $f.Clone(); $h['Path'] = $copy
        $res.Mode = 'export'
        try { $res.Events = @(NIR-GetWinEventSafe $h $Max) } catch { if ((NIR-EvtErrKind $_) -ne 'no-events') { throw } ; $res.Events = @() }
        [void](NIR-RecordArtifact ('eventlog:' + $LogName) 'export' $copy (NIR-Sha256 $copy) $null $null)
        if ($res.Events.Count -eq 0) { $res.Status = 'no-events' } else { $res.Status = 'ok' }
        $res.Error = $null
    } catch {
        if ($res.Status -eq 'access-denied' -and -not (NIR-IsAdmin)) { $res.Error = [string]$res.Error + ' (needs elevation: rerun as administrator or SYSTEM)' }
        $res.Error = [string]$res.Error + ' | export fallback: ' + $_.Exception.Message
    }
    return $res
}

function NIR-PrivilegeReport {
    # Startup facts plus which checks need elevation, recorded in the run.
    param([string[]]$NeedsElevation)
    $isAdmin = NIR-IsAdmin
    $isSys = NIR-IsSystem
    $p = [ordered]@{ IsAdmin = $isAdmin; IsSystem = $isSys; Is64BitProcess = [Environment]::Is64BitProcess; IsWow64 = (NIR-IsWow64); NeedsElevation = @($NeedsElevation) }
    if ($script:NirRun) { $script:NirRun['Privilege'] = $p }
    if ((NIR-IsWindows) -and -not $isAdmin) {
        NIR-Note ('Not elevated: these checks will be partial or skipped: ' + (@($NeedsElevation) -join ', ') + '. Rerun from an elevated PowerShell or as SYSTEM (Datto runs components as SYSTEM).')
    }
    if (NIR-IsWow64) { NIR-Note '32-bit PowerShell on 64-bit Windows: file paths use Sysnative and the registry uses the 64-bit view; prefer 64-bit PowerShell.' }
    return $p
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

# ---- included from src/common/LogHunt.ps1 ----
# ---- IIS / HTTPERR log hunt: PowerShell port of offseq/nemesiis-check hunt_iis_logs.py (MIT, Copyright (c) 2026 OffSeq) ----
# https://github.com/offseq/nemesiis-check/blob/main/hunt_iis_logs.py  (ported from commit bffb494)
# Bytes are carried as Latin-1 strings (one char per byte) so the byte regexes keep their Python semantics.
$script:NirHunt = $null

$script:NirHuntFindings = $null

$script:NirHuntUnread = $null

$script:NirL1 = [Text.Encoding]::GetEncoding(28591)

$script:NirUtf8Strict = New-Object System.Text.UTF8Encoding($false, $true)

$script:NirUtf8 = New-Object System.Text.UTF8Encoding($false, $false)

function NIR-PyRx {
    # Translate a Python bytes/ASCII regex to .NET: ASCII-only \s, \d, \b, \0 and \Z.
    param([string]$P, [switch]$IgnoreCase)
    $sb = New-Object System.Text.StringBuilder
    $inClass = $false
    $i = 0
    while ($i -lt $P.Length) {
        $c = $P[$i]
        if ($c -eq '\' -and $i + 1 -lt $P.Length) {
            $n = $P[$i + 1]
            $tok = $null
            switch -CaseSensitive ([string]$n) {
                's' { if ($inClass) { $tok = ' \t\n\r\f\x0B' } else { $tok = '[ \t\n\r\f\x0B]' } }
                'd' { if ($inClass) { $tok = '0-9' } else { $tok = '[0-9]' } }
                'b' { if (-not $inClass) { $tok = '(?:(?<=[A-Za-z0-9_])(?![A-Za-z0-9_])|(?<![A-Za-z0-9_])(?=[A-Za-z0-9_]))' } }
                '0' { $tok = '\x00' }
                'Z' { $tok = '\z' }
            }
            if ($null -ne $tok) { [void]$sb.Append($tok) } else { [void]$sb.Append($c).Append($n) }
            $i += 2
            continue
        }
        if ($c -eq '[' -and -not $inClass) { $inClass = $true; [void]$sb.Append($c); $i++; if ($i -lt $P.Length -and $P[$i] -eq '^') { [void]$sb.Append('^'); $i++ }; if ($i -lt $P.Length -and $P[$i] -eq ']') { [void]$sb.Append('\]'); $i++ }; continue }
        if ($c -eq ']' -and $inClass) { $inClass = $false }
        [void]$sb.Append($c)
        $i++
    }
    $o = [System.Text.RegularExpressions.RegexOptions]::CultureInvariant
    if ($IgnoreCase) { $o = $o -bor [System.Text.RegularExpressions.RegexOptions]::IgnoreCase }
    return New-Object System.Text.RegularExpressions.Regex($sb.ToString(), $o)
}

function NIR-HuntInit {
    if ($script:NirHunt) { return }
    $q = [char]34
    # Verbatim from the Microsoft Azure WAF custom rules (2026-12-08), as carried by hunt_iis_logs.py.
    $afd = @('(["\x93\x94]|\u201c|\u201d|\uff02|%u(0022|201[cd]|ff02))\s*(,|\uff0c|%u(002|ff0)c)\s*(\d|\uff10|\uff11|\uff12|\uff13|\uff14|\uff15|\uff16|\uff17|\uff18|\uff19|%u(003|ff1)\d)+((u|%u00[57]5)?([sil]|%u00([46][9c]|[57]3))|[%&]|%u002[56])?\s*(\)|\uff09|%u(002|ff0)9)\s*([\0\r\n\x85]|\u0085|\u2028|\u2029|%u(000[0ad]|0085|202[89]))')
    $v3 = @(
        '(?i)%u(0022|201[cd]|ff02)[\s\v]*(,|(?-i:\xef)\xbc\x8c|%u(002|ff0)c)[\s\v]*(\d|(?-i:\xef)\xbc[\x90-\x99]|%u(003|ff1)\d)+([%&]|(u|%u00[57]5)?([ils]|%u00([46][9c]|[57]3))|%u002[56])?[\s\v]*(\)|(?-i:\xef)\xbc\x89|%u(002|ff0)9)[\s\v]*%u(000[0ad]|0085|202[89])',
        '(["\x93\x94]|\xef\xbc\x82|\xe2\x80[\x9c\x9d])[\s\v]*(,|\xef\xbc\x8c|%(?i:u(002|ff0)c))[\s\v]*(\d|\xef\xbc[\x90-\x99]|%(?i:u(003|ff1))\d)+(?i:(u|%u00[57]5)?%u00([46][9c]|[57]3)[\s\v]*(\)|(?-i:\xef)\xbc\x89|%u(002|ff0)9)[\s\v]*%u(000[0ad]|0085|202[89]))',
        '(["\x93\x94]|\xef\xbc\x82|\xe2\x80[\x9c\x9d])[\s\v]*(,|\xef\xbc\x8c|%(?i:u(002|ff0)c))[\s\v]*(\d|\xef\xbc[\x90-\x99]|%(?i:u(003|ff1))\d)+(?i:([%&]|%u002[56]|(u|%u00[57]5)?[ils])?[\s\v]*(\)|(?-i:\xef)\xbc\x89|%u(002|ff0)9)[\s\v]*%u(000[0ad]|0085|202[89]))',
        '["\x93\x94][\s\v]*(,|\xef\xbc\x8c|%(?i:u(002|ff0)c))[\s\v]*(\d|\xef\xbc[\x90-\x99]|%(?i:u(003|ff1))\d)+(?i:([%&]|(u|%u00[57]5)?([ils]|%u00([46][9c]|[57]3))|%u002[56]))?[\s\v]*(\)|\xef\xbc\x89|%(?i:u(002|ff0))9)[\s\v]*([\0\n\r]|\xc2?\x85|\xe2\x80[\xa8\xa9])',
        '%(?i:u(0022|201[cd]|ff02)[\s\v]*(,|(?-i:\xef)\xbc\x8c|%u(002|ff0)c)[\s\v]*(\d|(?-i:\xef)\xbc[\x90-\x99]|%u(003|ff1)\d)+(u|%u00[57]5)?%u00([46][9c]|[57]3))[\s\v]*(\)|\xef\xbc\x89|%(?i:u(002|ff0))9)[\s\v]*([\0\n\r]|\xc2?\x85|\xe2\x80[\xa8\xa9])',
        '%(?i:u(0022|201[cd]|ff02)[\s\v]*(,|(?-i:\xef)\xbc\x8c|%u(002|ff0)c)[\s\v]*(\d|(?-i:\xef)\xbc[\x90-\x99]|%u(003|ff1)\d)+([%&]|%u002[56]|(u|%u00[57]5)?[ils])?)[\s\v]*(\)|\xef\xbc\x89|%(?i:u(002|ff0))9)[\s\v]*([\0\n\r]|\xc2?\x85|\xe2\x80[\xa8\xa9])',
        '(\xef\xbc\x82|\xe2\x80[\x9c\x9d])[\s\v]*(,|\xef\xbc\x8c|%(?i:u(002|ff0)c))[\s\v]*(\d|\xef\xbc[\x90-\x99]|%(?i:u(003|ff1))\d)+(?i:(u|%u00[57]5)?%u00([46][9c]|[57]3))[\s\v]*(\)|\xef\xbc\x89|%(?i:u(002|ff0))9)[\s\v]*([\0\n\r]|\xc2?\x85|\xe2\x80[\xa8\xa9])',
        '(\xef\xbc\x82|\xe2\x80[\x9c\x9d])[\s\v]*(,|\xef\xbc\x8c|%(?i:u(002|ff0)c))[\s\v]*(\d|\xef\xbc[\x90-\x99]|%(?i:u(003|ff1))\d)+(?i:([%&]|%u002[56]|(u|%u00[57]5)?[ils]))?[\s\v]*(\)|\xef\xbc\x89|%(?i:u(002|ff0))9)[\s\v]*([\0\n\r]|\xc2?\x85|\xe2\x80[\xa8\xa9])'
    )
    $ms = @(
        '(?i:([\x22\x93]|%u(0022|ff02|201[cd]))[\s\x0b]*(,|(?-i:\xef)\xbc\x8c|%u(002|ff0)c)[\s\x0b]*(\d|(?-i:\xef)\xbc[\x90-\x99]|%u(003|ff1)\d)+(u|%u00[57]5)?%u00([46][9c]|[57]3)[\s\x0b]*(\)|(?-i:\xef)\xbc\x89|%u(002|ff0)9)[\s\x0b]*%u(000[0ad]|0085|202[89]))',
        '(\x94|\xef\xbc\x82|\xe2\x80[\x9c\x9d])[\s\x0b]*(,|\xef\xbc\x8c|%(?i:u(002|ff0)c))[\s\x0b]*(\d|\xef\xbc[\x90-\x99]|%(?i:u(003|ff1))\d)+(?i:(u|%u00[57]5)?%u00([46][9c]|[57]3)[\s\x0b]*(\)|(?-i:\xef)\xbc\x89|%u(002|ff0)9)[\s\x0b]*%u(000[0ad]|0085|202[89]))',
        '%(?i:u(0022|201[cd]|ff02)[\s\x0b]*(,|(?-i:\xef)\xbc\x8c|%u(002|ff0)c)[\s\x0b]*(\d|(?-i:\xef)\xbc[\x90-\x99]|%u(003|ff1)\d)+(u|%u00[57]5)?%u00([46][9c]|[57]3))[\s\x0b]*(\)|\xef\xbc\x89|%(?i:u(002|ff0))9)[\s\x0b]*([\0\n\r]|\xc2?\x85|\xe2\x80[\xa8\xa9])',
        '(\x93|\xe2\x80[\x9c\x9d])[\s\x0b]*(,|\xef\xbc\x8c|%(?i:u(002|ff0)c))[\s\x0b]*(\d|\xef\xbc[\x90-\x99]|%(?i:u(003|ff1))\d)+(?i:(u|%u00[57]5)?%u00([46][9c]|[57]3))[\s\x0b]*(\)|\xef\xbc\x89|%(?i:u(002|ff0))9)[\s\x0b]*([\0\n\r]|\xc2?\x85|\xe2\x80[\xa8\xa9])',
        '([\x22\x94]|\xef\xbc\x82)[\s\x0b]*(,|\xef\xbc\x8c|%(?i:u(002|ff0)c))[\s\x0b]*(\d|\xef\xbc[\x90-\x99]|%(?i:u(003|ff1))\d)+(?i:(u|%u00[57]5)?%u00([46][9c]|[57]3))[\s\x0b]*(\)|\xef\xbc\x89|%(?i:u(002|ff0))9)[\s\x0b]*([\0\n\r]|\xc2?\x85|\xe2\x80[\xa8\xa9])',
        '(?i:([\x22\x93]|%u(0022|ff02|201[cd]))[\s\x0b]*(,|(?-i:\xef)\xbc\x8c|%u(002|ff0)c)[\s\x0b]*(\d|(?-i:\xef)\xbc[\x90-\x99]|%u(003|ff1)\d)+([%&]|%u002[56]|(u|%u00[57]5)?[ils])?[\s\x0b]*(\)|(?-i:\xef)\xbc\x89|%u(002|ff0)9)[\s\x0b]*%u(000[0ad]|0085|202[89]))',
        '(\x94|\xef\xbc\x82|\xe2\x80[\x9c\x9d])[\s\x0b]*(,|\xef\xbc\x8c|%(?i:u(002|ff0)c))[\s\x0b]*(\d|\xef\xbc[\x90-\x99]|%(?i:u(003|ff1))\d)+(?i:([%&]|%u002[56]|(u|%u00[57]5)?[ils])?[\s\x0b]*(\)|(?-i:\xef)\xbc\x89|%u(002|ff0)9)[\s\x0b]*%u(000[0ad]|0085|202[89]))',
        '%(?i:u(0022|201[cd]|ff02)[\s\x0b]*(,|(?-i:\xef)\xbc\x8c|%u(002|ff0)c)[\s\x0b]*(\d|(?-i:\xef)\xbc[\x90-\x99]|%u(003|ff1)\d)+([%&]|%u002[56]|(u|%u00[57]5)?[ils])?)[\s\x0b]*(\)|\xef\xbc\x89|%(?i:u(002|ff0))9)[\s\x0b]*([\0\n\r]|\xc2?\x85|\xe2\x80[\xa8\xa9])',
        '(\x93|\xe2\x80[\x9c\x9d])[\s\x0b]*(,|\xef\xbc\x8c|%(?i:u(002|ff0)c))[\s\x0b]*(\d|\xef\xbc[\x90-\x99]|%(?i:u(003|ff1))\d)+(?i:([%&]|%u002[56]|(u|%u00[57]5)?[ils]))?[\s\x0b]*(\)|\xef\xbc\x89|%(?i:u(002|ff0))9)[\s\x0b]*([\0\n\r]|\xc2?\x85|\xe2\x80[\xa8\xa9])',
        '([\x22\x94]|\xef\xbc\x82)[\s\x0b]*(,|\xef\xbc\x8c|%(?i:u(002|ff0)c))[\s\x0b]*(\d|\xef\xbc[\x90-\x99]|%(?i:u(003|ff1))\d)+(?i:([%&]|%u002[56]|(u|%u00[57]5)?[ils]))?[\s\x0b]*(\)|\xef\xbc\x89|%(?i:u(002|ff0))9)[\s\x0b]*([\0\n\r]|\xc2?\x85|\xe2\x80[\xa8\xa9])'
    )
    $h = @{}
    $h.AFD = @($afd | ForEach-Object { NIR-PyRx $_ })
    $list = ([System.Collections.Generic.List[object]]::new())
    for ($i = 0; $i -lt $v3.Count; $i++) { $list.Add(@(('AppGwV3[' + $i + ']'), (NIR-PyRx $v3[$i]))) }
    for ($i = 0; $i -lt $ms.Count; $i++) { $list.Add(@(('AppGwModSec[' + $i + ']'), (NIR-PyRx $ms[$i]))) }
    $h.APPGW = $list
    $h.QUOTEISH = NIR-PyRx ('["\x93\x94]|\xef\xbc\x82|\xe2\x80[\x9c\x9d]|%[uU]')
    $h.PCT = NIR-PyRx '%([uU][0-9a-fA-F]{4}|[0-9a-fA-F]{2})'
    $h.PCT2 = NIR-PyRx '%([0-9a-fA-F]{2})'
    $h.NONCANON = NIR-PyRx '[/\\](?:\.\.\x20+|\.{3,}\x20*)[/\\]'
    $h.UQUOTE = NIR-PyRx '\xe2\x80[\x9c\x9d]|\xef\xbc\x82'
    $h.GENPUNCT = NIR-PyRx '\xe2\x80[\x80-\xbf]'
    $h.VB = NIR-PyRx 'shared[ \t]+sub[ \t]+new|#end[ \t]+externalsource' -IgnoreCase
    $h.VB_SHARED = NIR-PyRx 'shared\s+sub\b' -IgnoreCase
    $h.VB_END = NIR-PyRx '\bend\s+sub' -IgnoreCase
    $h.WINSXS = NIR-PyRx '[/\\]winsxs(?:[/\\]|$)' -IgnoreCase
    $h.BSLASH = NIR-PyRx '\.\.\?\\\.\.|^\\\.\.'
    $h.AUTHORITY = NIR-PyRx '^[a-zA-Z][a-zA-Z0-9+.-]*://[^/?]*'
    $h.PREFILTER = NIR-PyRx ('[%' + $q + '\\\x80-\xff]|\.\.|(?i:shared|#end|winsxs)')
    $h.DATE = New-Object System.Text.RegularExpressions.Regex('^[0-9]{4}-[0-9]{2}-[0-9]{2}\z')
    $h.LOGNAME = New-Object System.Text.RegularExpressions.Regex('\.(log|txt|json|jsonl|ndjson)(\.\d+)?(\.(gz|bz2))?$|\.(gz|bz2|zip)$', 'IgnoreCase, CultureInvariant')
    $h.ALIASES = @{ 'uri-stem' = 'cs-uri-stem'; 'uri-querystring' = 'cs-uri-query'; 'clientip' = 'c-ip'; 'date-utc' = 'date'; 'time-utc' = 'time'; 'status' = 'sc-status'; 'method' = 'cs-method'; 'serverport' = 's-port'; 'x-forwarded-for' = 'cs(x-forwarded-for)' }
    $h.RANK = @{ 'LOW' = 1; 'MEDIUM' = 2; 'HIGH' = 3 }
    $cp = @{}
    $map = @(0x20AC, 0, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, 0x02C6, 0x2030, 0x0160, 0x2039, 0x0152, 0, 0x017D, 0, 0, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014, 0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0, 0x017E, 0x0178)
    $h.CP1252DEC = $map
    for ($i = 0; $i -lt 32; $i++) { if ($map[$i] -ne 0) { $cp[[int]$map[$i]] = 0x80 + $i } }
    $h.CP1252ENC = $cp
    $script:NirHunt = $h
}

function NIR-B2S { param([byte[]]$B) return $script:NirL1.GetString($B) }

function NIR-S2B { param([string]$S) return $script:NirL1.GetBytes($S) }

function NIR-Cp {
    # UTF-8 bytes (as Latin-1 string) for a code point, surrogates allowed (Python surrogatepass).
    param([int]$C)
    if ($C -lt 0x80) { return [string][char]$C }
    if ($C -lt 0x800) { return ([string][char](0xC0 -bor ($C -shr 6))) + [char](0x80 -bor ($C -band 0x3F)) }
    return ([string][char](0xE0 -bor ($C -shr 12))) + [char](0x80 -bor (($C -shr 6) -band 0x3F)) + [char](0x80 -bor ($C -band 0x3F))
}

function NIR-PctDecode {
    param([string]$B, [int]$Passes = 1, [switch]$PctU)
    $H = $script:NirHunt
    for ($p = 0; $p -lt $Passes; $p++) {
        if ($PctU) {
            $n = $H.PCT.Replace($B, [System.Text.RegularExpressions.MatchEvaluator]{ param($m) $g = $m.Groups[1].Value; if ($g.Length -eq 5) { NIR-Cp ([Convert]::ToInt32($g.Substring(1), 16)) } else { [string][char][Convert]::ToInt32($g, 16) } })
        } else {
            $n = $H.PCT2.Replace($B, [System.Text.RegularExpressions.MatchEvaluator]{ param($m) [string][char][Convert]::ToInt32($m.Groups[1].Value, 16) })
        }
        if ($n -ceq $B) { break }
        $B = $n
    }
    return $B
}

function NIR-Cp1252Decode {
    param([string]$B)
    $sb = New-Object System.Text.StringBuilder
    foreach ($ch in $B.ToCharArray()) { $c = [int]$ch; if ($c -ge 0x80 -and $c -lt 0xA0) { $m = $script:NirHunt.CP1252DEC[$c - 0x80]; if ($m -eq 0) { [void]$sb.Append([char]0xFFFD) } else { [void]$sb.Append([char]$m) } } else { [void]$sb.Append($ch) } }
    return $sb.ToString()
}

function NIR-Cp1252EncodeStrict {
    param([string]$T)
    $sb = New-Object System.Text.StringBuilder
    foreach ($ch in $T.ToCharArray()) {
        $c = [int]$ch
        if ($c -lt 0x80 -or ($c -ge 0xA0 -and $c -le 0xFF)) { [void]$sb.Append($ch); continue }
        if ($script:NirHunt.CP1252ENC.ContainsKey($c)) { [void]$sb.Append([char]$script:NirHunt.CP1252ENC[$c]); continue }
        return $null
    }
    return $sb.ToString()
}

function NIR-Utf8Strict {
    param([string]$B)
    try { return $script:NirUtf8Strict.GetString((NIR-S2B $B)) } catch { return $null }
}

function NIR-Variants {
    param([string]$Field)
    $text = NIR-Utf8Strict $Field
    if ($null -eq $text) { return @((NIR-B2S ($script:NirUtf8.GetBytes((NIR-Cp1252Decode $Field)))), $Field) }
    $r = NIR-Cp1252EncodeStrict $text
    if ($null -eq $r) { return @($Field) }
    if ($null -eq (NIR-Utf8Strict $r)) { return @($Field) }
    if ($r -cne $Field) { return @($Field, $r) }
    return @($Field)
}

function NIR-Views {
    param($Rec)
    $H = $script:NirHunt
    $paths = ([System.Collections.Generic.List[string]]::new())
    if ($Rec.kind -eq 'w3c') {
        foreach ($v in (NIR-Variants $Rec.stem)) { $paths.Add((NIR-PctDecode $v.Replace('+', ' '))) }
        if ($Rec.query -ceq '-') { $q = '' } else { $q = NIR-PctDecode $Rec.query.Replace('+', ' ') 2 }
    } else {
        $u = $H.AUTHORITY.Replace($Rec.uri, '', 1)
        $ix = $u.IndexOf('?')
        if ($ix -ge 0) { $path = $u.Substring(0, $ix); $query = $u.Substring($ix + 1); $q = NIR-PctDecode $query.Replace('+', ' ') 2 } else { $path = $u; $q = '' }
        $paths.Add((NIR-PctDecode $path 2))
    }
    $uris = ([System.Collections.Generic.List[string]]::new())
    foreach ($p in $paths) { if ($q) { $uris.Add($p + '?' + $q) } else { $uris.Add($p) } }
    return $paths, $uris, $q
}

function NIR-Detect {
    param($Rec)
    $H = $script:NirHunt
    $hits = [ordered]@{}
    if ($Rec.kind -eq 'w3c') { $pf = $Rec.stem + $Rec.query } else { $pf = $Rec.uri }
    if (-not $H.PREFILTER.IsMatch($pf)) { return $hits, @() }
    $v = NIR-Views $Rec
    $paths = $v[0]; $uris = $v[1]; $query = $v[2]
    foreach ($u in $uris) {
        if ($H.QUOTEISH.IsMatch($u)) {
            foreach ($pair in $H.APPGW) { if ($pair[1].IsMatch($u)) { $hits['HIGH|Azure:' + $pair[0]] = 1 } }
            $t1 = $script:NirUtf8.GetString((NIR-S2B $u)).ToLowerInvariant()
            $t2 = $u.ToLowerInvariant()
            foreach ($rx in $H.AFD) { if ($rx.IsMatch($t1) -or $rx.IsMatch($t2)) { $hits['HIGH|Azure:FrontDoor'] = 1 } }
        }
        $m = $H.VB_SHARED.Match($u)
        if ($m.Success -and $H.VB_END.Match($u, $m.Index + $m.Length).Success) { $hits['HIGH|Corelight:sid7709907-vb-shared-sub'] = 1 } elseif ($H.VB.IsMatch($u)) { $hits['LOW|vb-keyword'] = 1 }
    }
    $anyHigh = $false
    foreach ($k in $hits.Keys) { if ($k.StartsWith('HIGH|')) { $anyHigh = $true } }
    if ($Rec.kind -ne 'w3c' -and -not $anyHigh -and $Rec.uri.Contains('+')) {
        $u = NIR-PctDecode $Rec.uri.Replace('+', ' ') 2
        foreach ($pair in $H.APPGW) { if ($pair[1].IsMatch($u)) { $hits['MEDIUM|Azure:plus-as-space'] = 1; break } }
    }
    foreach ($p in $paths) {
        $zp = NIR-PctDecode $p 4 -PctU
        $nc = $H.NONCANON.IsMatch($zp); $uq = $H.UQUOTE.IsMatch($zp)
        if ($nc -and $uq) {
            $hits['MEDIUM|Corelight:Suspicious_Path'] = 1
            if ($zp.Contains(([string][char]0xe2) + [char]0x80 + [char]0xa8) -and $H.VB.IsMatch($zp)) { $hits['HIGH|Corelight:Code_Injection_Path'] = 1 }
        } elseif ($nc) { $hits['LOW|noncanonical-dot-dir'] = 1 } elseif ($uq) { $hits['LOW|unicode-quote-in-path'] = 1 }
        if ($nc -and $H.GENPUNCT.IsMatch($zp)) { $hits['MEDIUM|Corelight:sid7709904-genpunct+dotdir'] = 1 }
        if ($zp.Contains(([string][char]0xef) + [char]0xbc + [char]0x82) -and $zp.Contains('/..')) { $hits['MEDIUM|Corelight:sid7709906-fullwidth-quote+dotdot'] = 1 }
        if ($H.WINSXS.IsMatch($zp)) {
            $hits['LOW|winsxs-segment'] = 1
            if ($zp.Contains('/(') -and $H.GENPUNCT.IsMatch($zp) -and $zp.Contains('/...') -and $zp.Contains('\..')) { $hits['HIGH|Corelight:sid7709908-full-chain'] = 1 }
        }
    }
    $ru = ''; if ($Rec.kind -ne 'w3c') { $ru = $Rec.uri }
    if ($H.BSLASH.IsMatch($ru) -or $H.BSLASH.IsMatch($query)) {
        $cookieless = ($paths.Count -gt 0 -and $paths[0].Contains('/('))
        if ($cookieless) { $hits['MEDIUM|Corelight:sid7709905-cookieless-bslash'] = 1 } else { $hits['LOW|bslash-dotdot'] = 1 }
    }
    return $hits, $uris
}

function NIR-PyS {
    # bytes.decode('utf-8', 'backslashreplace')
    param([string]$B)
    if ($null -eq $B) { return $null }
    $ok = NIR-Utf8Strict $B
    if ($null -ne $ok) { return $ok }
    $sb = New-Object System.Text.StringBuilder
    $i = 0; $n = $B.Length
    while ($i -lt $n) {
        $c = [int]$B[$i]
        if ($c -lt 0x80) { [void]$sb.Append([char]$c); $i++; continue }
        $need = 0; $lo = 0x80; $hi = 0xBF
        if ($c -ge 0xC2 -and $c -le 0xDF) { $need = 1 } elseif ($c -eq 0xE0) { $need = 2; $lo = 0xA0 } elseif ($c -eq 0xED) { $need = 2; $hi = 0x9F } elseif ($c -ge 0xE1 -and $c -le 0xEF) { $need = 2 } elseif ($c -eq 0xF0) { $need = 3; $lo = 0x90 } elseif ($c -eq 0xF4) { $need = 3; $hi = 0x8F } elseif ($c -ge 0xF1 -and $c -le 0xF3) { $need = 3 }
        if ($need -eq 0) { [void]$sb.Append('\x' + $c.ToString('x2')); $i++; continue }
        $j = $i + 1; $got = 0
        while ($got -lt $need -and $j -lt $n) {
            $d = [int]$B[$j]
            if ($got -eq 0) { $okb = ($d -ge $lo -and $d -le $hi) } else { $okb = ($d -ge 0x80 -and $d -le 0xBF) }
            if (-not $okb) { break }
            $got++; $j++
        }
        if ($got -eq $need) { [void]$sb.Append($script:NirUtf8.GetString((NIR-S2B $B.Substring($i, $need + 1)))); $i = $j } else { for ($k = $i; $k -lt $j; $k++) { [void]$sb.Append('\x' + ([int]$B[$k]).ToString('x2')) }; $i = $j }
    }
    return $sb.ToString()
}

function NIR-PyJsonStr {
    param([string]$S)
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append('"')
    foreach ($ch in $S.ToCharArray()) {
        $c = [int]$ch
        switch ($c) {
            34 { [void]$sb.Append('\"') } 92 { [void]$sb.Append('\\') } 10 { [void]$sb.Append('\n') } 13 { [void]$sb.Append('\r') } 9 { [void]$sb.Append('\t') } 8 { [void]$sb.Append('\b') } 12 { [void]$sb.Append('\f') }
            default { if ($c -lt 0x20 -or $c -gt 0x7E -and $c -ne 0x7F) { [void]$sb.Append('\u' + $c.ToString('x4')) } else { [void]$sb.Append($ch) } }
        }
    }
    [void]$sb.Append('"')
    return $sb.ToString()
}

function NIR-PyJson {
    # json.dumps(..., ensure_ascii=True) for ordered dicts, lists and scalars; Indent > 0 mimics indent=N.
    param($V, [int]$Indent = 0, [int]$Level = 0)
    if ($null -eq $V) { return 'null' }
    if ($V -is [bool]) { if ($V) { return 'true' } else { return 'false' } }
    if ($V -is [int] -or $V -is [long]) { return [string]$V }
    if ($V -is [string]) { return (NIR-PyJsonStr $V) }
    $nl = ''; $pad = ''; $pad2 = ''
    if ($Indent -gt 0) { $nl = [string][char]10; $pad = ' ' * ($Indent * $Level); $pad2 = ' ' * ($Indent * ($Level + 1)) }
    if ($V -is [System.Collections.IDictionary]) {
        if ($V.Count -eq 0) { return '{}' }
        $parts = ([System.Collections.Generic.List[string]]::new())
        foreach ($k in $V.Keys) { $parts.Add($pad2 + (NIR-PyJsonStr ([string]$k)) + ': ' + (NIR-PyJson $V[$k] $Indent ($Level + 1))) }
        if ($Indent -gt 0) { return '{' + $nl + ($parts -join (',' + $nl)) + $nl + $pad + '}' }
        return '{' + ($parts -join ', ') + '}'
    }
    if ($V -is [System.Collections.IEnumerable]) {
        $arr = @($V)
        if ($arr.Count -eq 0) { return '[]' }
        $parts = ([System.Collections.Generic.List[string]]::new())
        foreach ($x in $arr) { $parts.Add($pad2 + (NIR-PyJson $x $Indent ($Level + 1))) }
        if ($Indent -gt 0) { return '[' + $nl + ($parts -join (',' + $nl)) + $nl + $pad + ']' }
        return '[' + ($parts -join ', ') + ']'
    }
    return (NIR-PyJsonStr ([string]$V))
}

function NIR-PyRepr {
    param($V)
    $sq = [string][char]39
    if ($V -is [System.Collections.IDictionary]) { return '{' + ((@($V.Keys) | ForEach-Object { $sq + $_ + $sq + ': ' + $V[$_] }) -join ', ') + '}' }
    return '[' + ((@($V) | ForEach-Object { $sq + $_ + $sq }) -join ', ') + ']'
}

function NIR-Inc {
    param($Dict, [string]$Key, [int]$By = 1)
    if ($Dict.Contains($Key)) { $Dict[$Key] = $Dict[$Key] + $By } else { $Dict[$Key] = $By }
}

function NIR-Get0 { param($Dict, [string]$Key) if ($Dict.Contains($Key)) { return $Dict[$Key] } return 0 }

function NIR-NewLineReader {
    param([System.IO.Stream]$Stream)
    return @{ S = $Stream; Buf = (New-Object byte[] 1048576); Pos = 0; Len = 0; Eof = $false }
}

function NIR-ReadLineBytes {
    # Like Python readline(limit): up to limit bytes, stopping after a newline. Returns $null at EOF.
    param($R, [int]$Limit)
    $ms = New-Object System.IO.MemoryStream
    while ($ms.Length -lt $Limit) {
        if ($R.Pos -ge $R.Len) {
            if ($R.Eof) { break }
            $R.Len = $R.S.Read($R.Buf, 0, $R.Buf.Length); $R.Pos = 0
            if ($R.Len -le 0) { $R.Eof = $true; $R.Len = 0; break }
        }
        $want = [int][Math]::Min($R.Len - $R.Pos, $Limit - $ms.Length)
        $ix = [Array]::IndexOf($R.Buf, [byte]10, $R.Pos, $want)
        if ($ix -ge 0) { $ms.Write($R.Buf, $R.Pos, $ix - $R.Pos + 1); $R.Pos = $ix + 1; break }
        $ms.Write($R.Buf, $R.Pos, $want); $R.Pos += $want
    }
    if ($ms.Length -eq 0) { return $null }
    return ,$ms.ToArray()
}

function NIR-HuntDig {
    param($Obj, [string]$Path)
    foreach ($k in $Path.Split('.')) {
        if ($Obj -is [System.Management.Automation.PSCustomObject]) { $p = $Obj.PSObject.Properties[$k]; if ($p) { $Obj = $p.Value } else { $Obj = $null } } else { $Obj = $null }
    }
    return $Obj
}

function NIR-HuntStream {
    # records() + detect() + finding() for one decompressed stream; calls $OnFinding for each finding.
    param([string]$Name, [System.IO.Stream]$Stream, $Stats, [int]$Cap, [string]$Since, [string]$JField, [string]$JClient, [scriptblock]$OnFinding, $Extra)
    $H = $script:NirHunt
    $R = NIR-NewLineReader $Stream
    $fields = $null
    $n = 0
    while ($true) {
        $raw = NIR-ReadLineBytes $R ($Cap + 2)
        if ($null -eq $raw) { break }
        $n++
        $cut = ($raw.Length -eq $Cap + 2 -and $raw[$raw.Length - 1] -ne 10)
        if ($cut) {
            NIR-Inc $Stats 'truncated'
            while ($true) { $rest = NIR-ReadLineBytes $R 1048576; if ($null -eq $rest -or $rest[$rest.Length - 1] -eq 10) { break } }
            $line = NIR-B2S $raw
            $line = $line.Substring(0, $Cap)
        } else { $line = NIR-B2S $raw }
        $line = $line.TrimEnd([char]13, [char]10)
        if ($n -eq 1 -and $line.StartsWith(([string][char]0xef) + [char]0xbb + [char]0xbf)) { $line = $line.Substring(3) }
        if (-not $line) { continue }
        if ($line.StartsWith('#')) {
            if ($line.StartsWith('#Fields:')) {
                $t = (-join ($line.Substring(8).ToCharArray() | ForEach-Object { if ([int]$_ -lt 128) { $_ } else { [char]0xFFFD } })).ToLowerInvariant()
                $fields = @([regex]::Split($t.Trim([char]32, [char]9, [char]10, [char]13, [char]11, [char]12, [char]28, [char]29, [char]30, [char]31), '[ \t\n\r\x0b\x0c\x1c-\x1f]+') | Where-Object { $_ -ne '' } | ForEach-Object { if ($H.ALIASES.ContainsKey($_)) { $H.ALIASES[$_] } else { $_ } })
            }
            continue
        }
        NIR-Inc $Stats 'lines'
        $rec = @{ file = $Name; line = $n; raw = $line; row = [ordered]@{}; truncated = $cut; kind = $null; uri = ''; stem = ''; query = '-' }
        if ($JField -and $line.StartsWith('{')) {
            $obj = $null
            try { $obj = $script:NirUtf8.GetString((NIR-S2B $line)) | ConvertFrom-Json -ErrorAction Stop } catch { $obj = $null }
            $uri = $null; if ($null -ne $obj) { $uri = NIR-HuntDig $obj $JField }
            if ($uri -is [string]) {
                if ($JClient) { $c = NIR-HuntDig $obj $JClient; if ($null -ne $c) { $rec.row['c-ip'] = NIR-B2S ($script:NirUtf8.GetBytes([string]$c)) } }
                $rec.kind = 'json'; $rec.uri = NIR-B2S ($script:NirUtf8.GetBytes($uri))
            } else { NIR-Inc $Stats 'unparsed'; $rec.kind = 'raw'; $rec.uri = $line }
        } else {
            $vals = $line.Split([char]32)
            $row = [ordered]@{}
            if ($fields -and ($vals.Count -eq $fields.Count -or ($cut -and $vals.Count -lt $fields.Count))) {
                $hasQ = $line.Contains([string][char]34)
                $m = [Math]::Min($vals.Count, $fields.Count)
                for ($i = 0; $i -lt $m; $i++) { $v = $vals[$i]; if ($hasQ -and $v.Length -gt 1 -and $v[0] -eq [char]34 -and $v[$v.Length - 1] -eq [char]34) { $v = $v.Substring(1, $v.Length - 2) }; $row[$fields[$i]] = $v }
            } else { NIR-Inc $Stats 'unparsed' }
            if ($Since -and $row.Contains('date') -and $H.DATE.IsMatch($row['date']) -and [string]::CompareOrdinal($row['date'], $Since) -lt 0) { NIR-Inc $Stats 'skipped_since'; continue }
            $rec.row = $row
            if ($row.Contains('cs-uri-stem')) {
                $rec.kind = 'w3c'; $rec.stem = $row['cs-uri-stem']; if ($row.Contains('cs-uri-query')) { $rec.query = $row['cs-uri-query'] }
            } elseif ($row.Contains('cs-uri')) {
                if ($row['cs-uri'] -ceq '-') { continue }
                $rec.kind = 'httperr'; $rec.uri = $row['cs-uri']
            } else { $rec.kind = 'raw'; $rec.uri = $line }
        }
        $d = NIR-Detect $rec
        $hits = $d[0]; $uris = $d[1]
        if ($Extra) {
            if ($rec.kind -eq 'w3c') { $xt = $rec.stem + '?' + $rec.query } else { $xt = $rec.uri }
            $xt = $script:NirUtf8.GetString((NIR-S2B (NIR-PctDecode $xt 2)))
            foreach ($x in $Extra) { if ($x.Rx.IsMatch($xt) -or $x.Rx.IsMatch($line)) { $hits[$x.Sev + '|ioc:' + $x.Id] = 1 } }
        }
        if ($hits.Count -eq 0) { continue }
        & $OnFinding $rec $hits $uris
    }
}

function NIR-HuntFinding {
    param($Rec, $Hits, $Uris)
    $H = $script:NirHunt
    $r = $Rec.row
    $g = { param($k) if ($r.Contains($k) -and $r[$k] -cne '-') { NIR-PyS $r[$k] } else { $null } }
    $sev = 'LOW'; $rules = ([System.Collections.Generic.List[string]]::new())
    foreach ($k in $Hits.Keys) { $p = $k.Split([char]'|', 2); $rules.Add($p[1]); if ($H.RANK[$p[0]] -gt $H.RANK[$sev]) { $sev = $p[0] } }
    $ra = $rules.ToArray(); [Array]::Sort($ra, [StringComparer]::Ordinal)
    if ($Rec.kind -eq 'w3c') { $logged = $Rec.stem; if ($Rec.query -cne '-') { $logged = $logged + '?' + $Rec.query } } else { $logged = $Rec.uri }
    $date = & $g 'date'; $time = & $g 'time'
    $ts = $null; if ($date) { if ($null -eq $time) { $time = 'None' }; $ts = $date + 'T' + $time + 'Z' }
    $reached = $null; if ($Rec.kind -eq 'w3c') { $reached = $true } elseif ($Rec.kind -eq 'httperr') { $reached = $false }
    $ud = $null; if (@($Uris).Count -gt 0) { $ud = NIR-PyS (@($Uris)[0]) }
    return [ordered]@{ severity = $sev; rules = $ra; source = $Rec.kind; reached_iis = $reached; ts = $ts; client = (& $g 'c-ip');
        x_forwarded_for = (& $g 'cs(x-forwarded-for)'); site = (& $g 's-sitename'); host = (& $g 'cs-host'); s_port = (& $g 's-port'); method = (& $g 'cs-method');
        status = (& $g 'sc-status'); substatus = (& $g 'sc-substatus'); reason = (& $g 's-reason'); uri_logged = (NIR-PyS $logged); uri_decoded = $ud;
        file = $Rec.file; line = [int]$Rec.line; truncated = [bool]$Rec.truncated; raw_line = (NIR-PyS $Rec.raw) }
}

function NIR-HuntExpand {
    param([string[]]$Args2, $Stats, [scriptblock]$Warn)
    $H = $script:NirHunt
    $out = ([System.Collections.Generic.List[string]]::new())
    $walk = $null
    $walk = { param($dir)
        $files = @(Get-ChildItem -LiteralPath $dir -File -Force -ErrorAction SilentlyContinue | ForEach-Object { $_.Name })
        $fa = [string[]]$files; [Array]::Sort($fa, [StringComparer]::Ordinal)
        foreach ($f in $fa) { if ($H.LOGNAME.IsMatch($f)) { $out.Add((Join-Path $dir $f)) } }
        $dirs = @(Get-ChildItem -LiteralPath $dir -Directory -Force -ErrorAction SilentlyContinue | ForEach-Object { $_.Name })
        $da = [string[]]$dirs; [Array]::Sort($da, [StringComparer]::Ordinal)
        foreach ($d in $da) { & $walk (Join-Path $dir $d) }
    }
    foreach ($a in $Args2) {
        $found = @()
        if (Test-Path -LiteralPath $a) { $found = @($a) } else { $found = @(Get-ChildItem -Path $a -Force -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName }); $fa = [string[]]$found; if ($fa) { [Array]::Sort($fa, [StringComparer]::Ordinal) }; $found = $fa }
        if (-not $found -or $found.Count -eq 0) { & $Warn ('no such path: ' + $a); NIR-Inc $Stats 'errors' }
        foreach ($m in $found) { if (Test-Path -LiteralPath $m -PathType Container) { & $walk $m } else { $out.Add($m) } }
    }
    return ,$out
}

function NIR-HuntRecord {
    # Bookkeeping for one log file: how it was read and the SHA256 of the original (or of the copy when the original is locked), up to 512 MB.
    param([string]$Path, $Oa)
    $sha = $null
    try { if ($Oa.Stream.Length -le 536870912) { $sha = NIR-Sha256 $Oa.ReadPath } } catch { $sha = $null }
    [void](NIR-RecordArtifact $Path $Oa.Mode $Oa.ReadPath $sha $null $null)
}

function NIR-HuntLogs {
    # Returns @{ Findings; Stats; Summary; ExitCode }. $OnFinding receives each finding as it is produced.
    param([string[]]$Paths, [string]$MinSeverity = 'LOW', [string]$Since, [int]$MaxLine = 65536, [string]$JsonField, [string]$JsonClient, [scriptblock]$Emit, $Extra, [switch]$Quiet)
    NIR-HuntInit
    $H = $script:NirHunt
    $stats = [ordered]@{}
    $byIp = [ordered]@{}
    $warn = { param($m) if (-not $Quiet) { [Console]::Error.WriteLine((NIR-Esc ('warning: ' + $m))) } }
    $min = $H.RANK[$MinSeverity.ToUpperInvariant()]
    $script:NirHuntFindings = ([System.Collections.Generic.List[object]]::new())
    $script:NirHuntUnread = ([System.Collections.Generic.List[string]]::new())
    $on = {
        param($rec, $hits, $uris)
        $f = NIR-HuntFinding $rec $hits $uris
        if ($H.RANK[$f.severity] -lt $min) { return }
        $script:NirHuntFindings.Add($f)
        if ($Emit) { & $Emit $f }
        $ipk = '?'; if ($f.client) { $ipk = $f.client }
        if (-not $byIp.Contains($ipk)) { $byIp[$ipk] = [ordered]@{ HIGH = 0; MEDIUM = 0; LOW = 0; first = $null; last = $null; rules = [ordered]@{}; status = [ordered]@{} } }
        $ip = $byIp[$ipk]
        $ip[$f.severity] = $ip[$f.severity] + 1
        foreach ($ru in $f.rules) { NIR-Inc $ip.rules $ru }
        $st = '-'; if ($f.status) { $st = $f.status } elseif ($f.reason) { $st = $f.reason }
        NIR-Inc $ip.status $st
        if ($f.ts) {
            if ($null -eq $ip.first -or [string]::CompareOrdinal($f.ts, $ip.first) -lt 0) { $ip.first = $f.ts }
            if ($null -eq $ip.last -or [string]::CompareOrdinal($f.ts, $ip.last) -gt 0) { $ip.last = $f.ts }
        }
        NIR-Inc $stats $f.severity
    }
    $files = NIR-HuntExpand $Paths $stats $warn
    foreach ($path in $files) {
        try {
            $low = $path.ToLowerInvariant()
            if ($low.EndsWith('.bz2')) { throw ('bz2 is not supported by the PowerShell port; decompress it first (7-Zip) or use hunt_iis_logs.py') }
            if ($low.EndsWith('.zip')) {
                try { Add-Type -AssemblyName System.IO.Compression -ErrorAction Stop } catch { }
                $oa = NIR-OpenArtifact $path
                $zfs = $oa.Stream
                NIR-HuntRecord $path $oa
                try {
                    $za = New-Object System.IO.Compression.ZipArchive($zfs, [System.IO.Compression.ZipArchiveMode]::Read)
                    foreach ($e in $za.Entries) { if ($e.FullName.EndsWith('/')) { continue }; NIR-Inc $stats 'files'; $es = $e.Open(); try { NIR-HuntStream ($path + '!' + $e.FullName) $es $stats $MaxLine $Since $JsonField $JsonClient $on $Extra } finally { $es.Dispose() } }
                    $za.Dispose()
                } finally { $zfs.Dispose() }
                continue
            }
            $oa = NIR-OpenArtifact $path
            $fs = $oa.Stream
            NIR-HuntRecord $path $oa
            try {
                $st = $fs
                if ($low.EndsWith('.gz')) { $st = New-Object System.IO.Compression.GZipStream($fs, [System.IO.Compression.CompressionMode]::Decompress) }
                NIR-Inc $stats 'files'
                NIR-HuntStream $path $st $stats $MaxLine $Since $JsonField $JsonClient $on $Extra
            } finally { $fs.Dispose() }
        } catch {
            NIR-Inc $stats 'errors'
            $em = [string]$_.Exception.Message
            if (-not ($script:NirHuntUnread -contains $path)) { $script:NirHuntUnread.Add($path + ' -> ' + $em) }
            & $warn ($path + ': ' + $em)
        }
    }
    $sorted = [object[]]@($byIp.Keys)
    $cmp = [Comparison[object]]{ param($a, $b) $x = $byIp[$b].HIGH - $byIp[$a].HIGH; if ($x -ne 0) { return $x }; $x = $byIp[$b].MEDIUM - $byIp[$a].MEDIUM; if ($x -ne 0) { return $x }; return [string]::CompareOrdinal([string]$a, [string]$b) }
    if ($sorted.Count -gt 1) { [Array]::Sort($sorted, $cmp) }
    $clients = [ordered]@{}
    foreach ($k in $sorted) { $clients[$k] = $byIp[$k] }
    $summary = [ordered]@{ stats = $stats; clients = $clients }
    $hi = NIR-Get0 $stats 'HIGH'
    $code = 0
    if ($hi -gt 0) { $code = 1 } elseif ((NIR-Get0 $stats 'errors') -gt 0 -or (NIR-Get0 $stats 'truncated') -gt 0 -or (NIR-Get0 $stats 'lines') -eq 0) { $code = 3 }
    if (-not $Quiet) {
        $e = [Console]::Error
        $e.WriteLine('# files=' + (NIR-Get0 $stats 'files') + ' records=' + (NIR-Get0 $stats 'lines') + ' unparsed=' + (NIR-Get0 $stats 'unparsed') + ' errors=' + (NIR-Get0 $stats 'errors') + ' truncated=' + (NIR-Get0 $stats 'truncated') + ' skipped_since=' + (NIR-Get0 $stats 'skipped_since') + ' HIGH=' + $hi + ' MEDIUM=' + (NIR-Get0 $stats 'MEDIUM') + ' LOW=' + (NIR-Get0 $stats 'LOW'))
        foreach ($k in $clients.Keys) { $v = $clients[$k]; $fi = 'None'; if ($v.first) { $fi = $v.first }; $la = 'None'; if ($v.last) { $la = $v.last }; $rk = [string[]]@($v.rules.Keys); [Array]::Sort($rk, [StringComparer]::Ordinal); $e.WriteLine((NIR-Esc ('#  ' + $k.PadRight(40) + ' H=' + $v.HIGH + ' M=' + $v.MEDIUM + ' L=' + $v.LOW + ' ' + $fi + ' .. ' + $la + ' status=' + (NIR-PyRepr $v.status) + ' rules=' + (NIR-PyRepr $rk)))) }
        if ((NIR-Get0 $stats 'lines') -eq 0) { & $warn 'no log records read; check paths and permissions' }
        if ((NIR-Get0 $stats 'truncated') -gt 0) { & $warn ([string](NIR-Get0 $stats 'truncated') + ' line(s) longer than --max-line ' + $MaxLine + ' were scanned only in part') }
    }
    return @{ Findings = $script:NirHuntFindings; Stats = $stats; Summary = $summary; ExitCode = $code; Unreadable = $script:NirHuntUnread }
}

# ---- included from src/common/Patch.ps1 ----
# ---- Windows wrappers, target context and NemesIIS patch state (shared by triage and installer) ----
# ---------- small wrappers (Pester mocks these) ----------
function NIR-GetHotFixIds {
    return @(Get-HotFix -ErrorAction Stop | ForEach-Object { [string]$_.HotFixID })
}

function NIR-FileVersion {
    param([string]$Path)
    $vi = [Diagnostics.FileVersionInfo]::GetVersionInfo($Path)
    return New-Object Version($vi.FileMajorPart, $vi.FileMinorPart, $vi.FileBuildPart, $vi.FilePrivatePart)
}

function NIR-RegTest {
    param([string]$Hive, [string]$SubKey)
    $k = NIR-RegOpen $Hive $SubKey
    if ($k) { $k.Close(); return $true }
    return $false
}

function NIR-RegValues {
    # Returns an ordered dictionary of value name -> value for one key, or $null when the key is missing.
    param([string]$Hive, [string]$SubKey)
    $k = NIR-RegOpen $Hive $SubKey
    if (-not $k) { return $null }
    $d = [ordered]@{}
    try { foreach ($n in $k.GetValueNames()) { $d[$n] = $k.GetValue($n) } } finally { $k.Close() }
    return $d
}

function NIR-RegSubKeys {
    param([string]$Hive, [string]$SubKey)
    $k = NIR-RegOpen $Hive $SubKey
    if (-not $k) { return @() }
    try { return @($k.GetSubKeyNames()) } finally { $k.Close() }
}

function NIR-GetProcesses {
    return @(Get-CimInstance -ClassName Win32_Process -ErrorAction Stop | ForEach-Object { New-Object psobject -Property @{ ProcessId = $_.ProcessId; ParentProcessId = $_.ParentProcessId; Name = $_.Name; ExecutablePath = $_.ExecutablePath; CommandLine = $_.CommandLine; CreationDate = $_.CreationDate } })
}

function NIR-SourceUrls {
    param([string[]]$Ids)
    $out = ([System.Collections.Generic.List[string]]::new())
    $src = NIR-Prop $script:NirIoc 'sources'
    foreach ($id in @($Ids)) { $s = NIR-Prop $src $id; if ($s) { $out.Add([string](NIR-Prop $s 'url' $id)) } else { $out.Add($id) } }
    return @($out)
}

# ---------- context ----------
function NIR-NewContext {
    param($O)
    $c = @{ Offline = $false; WinDir = $null; SystemDrive = $null; ProgramData = $null; Live = $true; Webroots = (([System.Collections.Generic.List[string]]::new())); LogDirs = (([System.Collections.Generic.List[string]]::new())); TempRoots = (([System.Collections.Generic.List[string]]::new())); ConfigFiles = (([System.Collections.Generic.List[string]]::new())); Sites = @(); IisInstalled = $null; AspNetRoots = (([System.Collections.Generic.List[string]]::new())); EvtxPath = @(); Http = $null }
    if ($O.OfflineRoot) {
        $c.Offline = $true; $c.Live = $false
        $c.SystemDrive = $O.OfflineRoot
        $c.WinDir = NIR-J $O.OfflineRoot 'Windows'
        $c.ProgramData = NIR-J $O.OfflineRoot 'ProgramData'
        $ev = NIR-J $c.WinDir 'System32' 'winevt' 'Logs'
        if (@($O.EvtxPath).Count -eq 0 -and (Test-Path -LiteralPath $ev)) { $c.EvtxPath = @(Get-ChildItem -LiteralPath $ev -Filter *.evtx -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName }) }
    } else {
        $c.WinDir = $O.WinDir
        if (-not $c.WinDir) { $c.WinDir = $env:windir }
        $c.SystemDrive = $env:SystemDrive
        if ($c.SystemDrive) { $c.SystemDrive = $c.SystemDrive + '\' }
        $c.ProgramData = $env:ProgramData
    }
    $ex = @()
    foreach ($p in @($O.EvtxPath | Where-Object { $_ })) { $ex += @(Get-ChildItem -Path $p -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName }) }
    if ($ex.Count -gt 0) { $c.EvtxPath = $ex }
    return $c
}

function NIR-CtxExpand {
    # Expand %VARS% against the target (offline root or live host).
    param($Ctx, [string]$Path)
    if (-not $Path) { return $Path }
    $p = $Path
    $map = @{ '%WINDIR%' = $Ctx.WinDir; '%SYSTEMROOT%' = $Ctx.WinDir; '%SYSTEMDRIVE%' = $Ctx.SystemDrive; '%PROGRAMDATA%' = $Ctx.ProgramData }
    foreach ($k in $map.Keys) {
        $ix = $p.IndexOf($k, [StringComparison]::OrdinalIgnoreCase)
        if ($ix -ge 0 -and $map[$k]) { $p = $p.Substring(0, $ix) + ([string]$map[$k]).TrimEnd('\', '/') + $p.Substring($ix + $k.Length) }
    }
    if (-not $Ctx.Offline) { $p = [Environment]::ExpandEnvironmentVariables($p) }
    if ($Ctx.Offline -and $p -match '^[A-Za-z]:\\') { $p = NIR-J $Ctx.SystemDrive $p.Substring(3) }
    if ([IO.Path]::DirectorySeparatorChar -ne '\') { $p = $p.Replace('\', '/') }
    return $p
}

function NIR-FrameworkDirs {
    param($Ctx)
    $out = ([System.Collections.Generic.List[string]]::new())
    if (-not $Ctx.WinDir) { return $out }
    foreach ($fw in @('Framework', 'Framework64')) {
        $b = NIR-NativePath (NIR-J $Ctx.WinDir 'Microsoft.NET' $fw)
        if (-not (Test-Path -LiteralPath $b)) { continue }
        foreach ($d in @(Get-ChildItem -LiteralPath $b -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^v\d' })) { $out.Add($d.FullName) }
    }
    return $out
}

# ---------- check: Patch ----------
function NIR-BranchOf {
    param([Version]$V, [int]$OsBuild)
    if ($V.Major -eq 2) { return '3.5' }
    if ($V.Major -eq 4 -and ($V.Minor -eq 6 -or $V.Minor -eq 7)) { return '4.6.2-4.7.2' }
    if ($V.Major -eq 4 -and $V.Minor -eq 8) { if ($V.Build -lt 9000) { return '4.8' } return '4.8.1' }
    return $null
}

function NIR-CheckPatch {
    param($Ctx, $O)
    if ($Ctx.Offline) { NIR-Skip 'offline mode: patch state needs the live host (run this check on the server, or use Install-NemesisPatches.ps1 there)' }
    if (-not (NIR-IsWindows)) { NIR-Skip 'not running on Windows' }
    $pd = NIR-Prop $script:NirIoc 'patches'
    if (-not $pd) { NIR-Skip 'no patch data in the IOC file' }
    $os = NIR-OsInfo
    $build = [int]$os.Build
    $state = [ordered]@{ Status = 'Unknown'; Summary = ''; OsName = $os.ProductName; OsBuild = $build; Ubr = $os.UBR; Rows = @(); Kbs = @(); InstalledKbs = @(); RebootPending = $false; IisInstalled = $false; AspNet = @(); LoadedStale = @() }
    $script:NirRun.Patch = $state
    if ($build -le 0) { NIR-Partial 'could not read the OS build from the registry'; $state.Summary = 'OS build unreadable'; return }
    $state.IisInstalled = (NIR-RegTest 'HKLM' 'SYSTEM\CurrentControlSet\Services\W3SVC')
    $Ctx.IisInstalled = $state.IisInstalled
    $comp = NIR-RegValues 'HKLM' 'SOFTWARE\Microsoft\InetStp\Components'
    if ($comp) { $state.AspNet = @(@('ASPNET45', 'ASPNET', 'NetFxExtensibility45', 'NetFxExtensibility') | Where-Object { $comp.Contains($_) -and [int]$comp[$_] -eq 1 }) }
    $installed = @()
    $hfOk = $true
    try { $installed = @(NIR-GetHotFixIds) } catch { $hfOk = $false; NIR-Partial ('Get-HotFix failed: ' + $_.Exception.Message + $(if (-not (NIR-IsAdmin)) { ' (needs elevation)' } else { '' })) }
    $state.InstalledKbs = $installed
    $noFix = $false
    foreach ($nf in @(NIR-Prop $pd 'noFix' @())) { if (@($nf.osBuild) -contains $build) { $noFix = $true; $state.Summary = [string]$nf.note } }
    $entries = @(@(NIR-Prop $pd 'entries' @()) | Where-Object { [int]$_.osBuild -eq $build })
    $dirs = ([System.Collections.Generic.List[string]]::new())
    foreach ($fd in (NIR-FrameworkDirs $Ctx)) { $dirs.Add((NIR-J $fd 'System.Web.dll')) }
    foreach ($g in @('Microsoft.NET\assembly\GAC_32\System.Web', 'Microsoft.NET\assembly\GAC_64\System.Web', 'assembly\GAC_32\System.Web', 'assembly\GAC_64\System.Web')) {
        $gp = NIR-NativePath (NIR-J $Ctx.WinDir $g)
        foreach ($sd in @(Get-ChildItem -LiteralPath $gp -Directory -ErrorAction SilentlyContinue)) { $dirs.Add((NIR-J $sd.FullName 'System.Web.dll')) }
    }
    $rows = ([System.Collections.Generic.List[object]]::new())
    foreach ($dll in $dirs) {
        if (-not (Test-Path -LiteralPath $dll)) { continue }
        try {
            $v = NIR-FileVersion $dll
            $br = NIR-BranchOf $v $build
            $fixed = $null
            foreach ($e in $entries) { if ([string]$e.netBranch -eq $br -and $e.fixedSystemWeb) { $fixed = [string]$e.fixedSystemWeb; break } }
            if ($build -eq 26300 -and $br -eq '4.8.1' -and $v.Build -lt 10000) { $fixed = '4.8.10011.0' }
            $st = 'NO_FIX_LISTED'
            if ($fixed) { if ($v -ge [Version]$fixed) { $st = 'PATCHED' } else { $st = 'VULNERABLE' } }
            $rows.Add([ordered]@{ Path = $dll; Version = $v.ToString(); Branch = $br; FixedIn = $fixed; Status = $st })
        } catch { NIR-Partial ('could not read version of ' + $dll + ': ' + $_.Exception.Message) }
    }
    $state.Rows = @($rows)
    $kbs = ([System.Collections.Generic.List[object]]::new())
    foreach ($e in $entries) {
        $kb = [string](NIR-Prop $e 'kb' '')
        if (-not $kb) { $kbs.Add([ordered]@{ Kb = '(pending)'; Branch = $e.netBranch; Released = $e.released; OutOfBand = $e.outOfBand; Installed = 'n/a'; Url = 'Windows Update'; Note = (NIR-Prop $e 'note' '') }); continue }
        $inst = 'unknown'
        if ($hfOk) { $inst = [string](($installed -contains $kb) -or @(@(NIR-Prop $e 'acceptAlso' @()) | Where-Object { $installed -contains $_ }).Count -gt 0) }
        $kbs.Add([ordered]@{ Kb = $kb; Branch = $e.netBranch; Released = $e.released; OutOfBand = $e.outOfBand; Installed = $inst; Url = (NIR-Prop $e 'catalogUrl' ''); Note = (NIR-Prop $e 'note' '') })
    }
    $state.Kbs = @($kbs)
    $state.RebootPending = (NIR-RegTest 'HKLM' 'SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or (NIR-RegTest 'HKLM' 'SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
    try {
        foreach ($p in @(Get-Process -Name w3wp -ErrorAction SilentlyContinue)) {
            try {
                foreach ($m in @($p.Modules | Where-Object { $_.FileName -match '\\System\.Web(\.ni)?\.dll$' })) {
                    $lv = NIR-FileVersion $m.FileName
                    $lbr = NIR-BranchOf $lv $build
                    foreach ($e in $entries) { if ([string]$e.netBranch -eq $lbr -and $e.fixedSystemWeb -and $lv -lt [Version]$e.fixedSystemWeb) { $state.LoadedStale += @($p.Id) } }
                }
            } catch { NIR-Partial ('w3wp ' + $p.Id + ' modules unreadable (needs elevation or matching bitness)') }
        }
    } catch { }
    $statuses = @($rows | ForEach-Object { $_.Status })
    if ($rows.Count -eq 0) { $state.Status = 'Unknown'; $state.Summary = 'No System.Web.dll found (no .NET Framework ASP.NET on this host, or paths unreadable).'; if (-not $state.IisInstalled) { $state.Status = 'NotApplicable'; $state.Summary = 'No IIS and no System.Web.dll found.' } } elseif ($statuses -contains 'VULNERABLE') { $state.Status = 'Unpatched'; $state.Summary = 'System.Web.dll below the fixed build: ' + ((@($rows | Where-Object { $_.Status -eq 'VULNERABLE' }) | ForEach-Object { $_.Version + ' < ' + $_.FixedIn }) -join ', ') } elseif ($noFix -or $statuses -contains 'NO_FIX_LISTED') { $state.Status = 'NoFixAvailable'; if (-not $state.Summary) { $state.Summary = 'Microsoft lists no fixed build for OS build ' + $build + ' and this .NET line.' } } elseif ($state.RebootPending -or @($state.LoadedStale).Count -gt 0) { $state.Status = 'PendingRestart'; $state.Summary = 'Patched on disk; a restart is pending or a w3wp still has the old System.Web loaded.' } else { $state.Status = 'Patched'; $state.Summary = 'Every System.Web.dll is at or above the fixed build.' }
    if (-not $state.IisInstalled -and $state.Status -ne 'NotApplicable') { $state.Summary = $state.Summary + ' (W3SVC not installed: IIS not present)' }
    foreach ($rel in @(NIR-Prop $script:NirIoc 'related' @())) {
        $hit = $null
        foreach ($e in @($rel.entries)) { if (@($e.osBuild) -contains $build) { $hit = $e; break } }
        $row = [ordered]@{ Cve = $rel.cve; Name = $rel.name; Kb = ''; Status = 'NotAffected'; Summary = $rel.summary; Url = (NIR-SourceUrls @(@($rel.source)[0])) -join '' }
        if ($hit) {
            $row.Kb = [string]$hit.kb
            $ok = $false
            if ($hfOk -and (($installed -contains [string]$hit.kb) -or @(@($hit.supersededBy) | Where-Object { $installed -contains $_ }).Count -gt 0 -or ($hit.hotpatchKb -and $installed -contains [string]$hit.hotpatchKb))) { $ok = $true }
            $mu = NIR-Prop $hit 'minUbr'
            if ($null -ne $mu -and [int]$os.UBR -ge [int]$mu) { $ok = $true }
            if ($ok) { $row.Status = 'Installed' } elseif ($hfOk) { $row.Status = 'Missing' } else { $row.Status = 'Unknown' }
        }
        $script:NirRun.Related.Add($row)
    }
}

# Embedded copy of iocs/nemesiis-iocs.json (gzip + base64). An external file wins: see NIR-LoadIocs.
$script:NemesisEmbeddedIoc = @(
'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'
)

$script:NirToolVersion = '1.0.0'

$script:NirIoc = $null

$script:NirIdx = $null

$script:NirNet = @()

$script:NirLogFindings = @()

$script:NirAllChecks = @('Patch', 'IisConfig', 'Compiled', 'Files', 'MachineKeys', 'EventLogs', 'IisLogs', 'Persistence', 'Processes')

$script:NirNeedsElevation = @('Patch (Get-HotFix, w3wp modules)', 'IisConfig (applicationHost.config)', 'Compiled (other app pools'' Temporary ASP.NET Files)', 'MachineKeys (AutoGenKeys registry)', 'EventLogs (Security log, export fallback)', 'IisLogs (HTTPERR folder)', 'Persistence (Tasks folder, other users'' Run keys)', 'Processes (parent of other users'' processes)', '-UseVSS')

function NIR-ListFiles {
    # Recursive file walk that never throws; unreadable folders are returned in Denied. Stops at Max files.
    param([string]$Root, [int]$Max = 50000, [string[]]$Include, [int]$Depth = 64)
    $files = ([System.Collections.Generic.List[object]]::new())
    $denied = ([System.Collections.Generic.List[string]]::new())
    $truncated = $false
    $stack = ([System.Collections.Generic.Stack[object]]::new())
    $stack.Push(@($Root, 0))
    while ($stack.Count -gt 0) {
        $item = $stack.Pop()
        $dir = [string]$item[0]; $d = [int]$item[1]
        $di = New-Object IO.DirectoryInfo((NIR-FullPath $dir))
        try {
            foreach ($fi in $di.GetFiles()) {
                if ($Include -and -not ($Include -contains $fi.Extension.ToLowerInvariant())) { continue }
                $files.Add($fi)
                if ($files.Count -ge $Max) { $truncated = $true; break }
            }
            if ($truncated) { break }
            if ($d -lt $Depth) {
                foreach ($sd in $di.GetDirectories()) {
                    if (($sd.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { continue }
                    $stack.Push(@($sd.FullName, ($d + 1)))
                }
            }
        } catch {
            if ((NIR-ErrKind $_) -ne 'not-found') { $denied.Add($dir + ' (' + (NIR-ErrKind $_) + ')') }
        }
    }
    return @{ Files = $files; Denied = $denied; Truncated = $truncated }
}

function NIR-LoadXml {
    # Safe XML load: no DTD, no external resolution. Returns @{ Xml; Error }.
    param([string]$Text)
    $r = @{ Xml = $null; Error = $null }
    if ([string]::IsNullOrEmpty($Text) -or $Text.Trim().Length -eq 0) { $r.Error = 'empty'; return $r }
    try {
        $set = New-Object System.Xml.XmlReaderSettings
        $set.DtdProcessing = [System.Xml.DtdProcessing]::Prohibit
        $set.XmlResolver = $null
        $sr = New-Object IO.StringReader($Text)
        $xr = [System.Xml.XmlReader]::Create($sr, $set)
        $doc = New-Object System.Xml.XmlDocument
        $doc.XmlResolver = $null
        $doc.Load($xr)
        $xr.Close()
        $r.Xml = $doc
    } catch { $r.Error = $_.Exception.Message }
    return $r
}

function NIR-DecodeText {
    # BOM-aware decode; UTF-8 without BOM by default.
    param([byte[]]$Bytes)
    if ($null -eq $Bytes -or $Bytes.Length -eq 0) { return '' }
    if ($Bytes.Length -ge 2 -and $Bytes[0] -eq 0xFF -and $Bytes[1] -eq 0xFE) { return [Text.Encoding]::Unicode.GetString($Bytes, 2, $Bytes.Length - 2) }
    if ($Bytes.Length -ge 2 -and $Bytes[0] -eq 0xFE -and $Bytes[1] -eq 0xFF) { return [Text.Encoding]::BigEndianUnicode.GetString($Bytes, 2, $Bytes.Length - 2) }
    if ($Bytes.Length -ge 3 -and $Bytes[0] -eq 0xEF -and $Bytes[1] -eq 0xBB -and $Bytes[2] -eq 0xBF) { return [Text.Encoding]::UTF8.GetString($Bytes, 3, $Bytes.Length - 3) }
    return [Text.Encoding]::UTF8.GetString($Bytes)
}

# ---------- IOC index ----------
function NIR-IocIndex {
    param($Data)
    $idx = ([System.Collections.Generic.List[object]]::new())
    foreach ($s in @(NIR-Prop $Data 'strings' @())) {
        try {
            $cs = [bool](NIR-Prop $s 'caseSensitive' $false)
            $idx.Add(@{ Id = [string]$s.id; Rx = (NIR-NewRegex ([string]$s.regex) $cs); Severity = [string]$s.severity; Category = [string](NIR-Prop $s 'category' ''); Scopes = @(NIR-Prop $s 'scopes' @()); Description = [string](NIR-Prop $s 'description' ''); Source = @(NIR-Prop $s 'source' @()) })
        } catch { NIR-Note ('IOC string ' + (NIR-Prop $s 'id' '?') + ' skipped: bad regex: ' + $_.Exception.Message) }
    }
    return ,$idx
}

function NIR-IocMatch {
    # Returns hits (Id, Severity, Category, Description, Source, Sample) of indicators whose scopes include $Scope.
    param($Index, [string]$Scope, [string]$Text)
    $hits = ([System.Collections.Generic.List[object]]::new())
    if ([string]::IsNullOrEmpty($Text)) { return ,$hits }
    foreach ($i in $Index) {
        if (-not ($i.Scopes -contains $Scope)) { continue }
        $m = $i.Rx.Match($Text)
        if ($m.Success) {
            $a = [Math]::Max(0, $m.Index - 40)
            $len = [Math]::Min($Text.Length - $a, $m.Length + 80)
            $hits.Add(@{ Id = $i.Id; Severity = $i.Severity; Category = $i.Category; Description = $i.Description; Source = $i.Source; Sample = (NIR-Esc $Text.Substring($a, $len) 200) })
        }
    }
    return ,$hits
}

function NIR-SevLevel {
    # critical -> Compromise, high/medium -> Suspicious, low -> Info. Cap lowers the ceiling (e.g. log hits never confirm by themselves).
    param([string]$Severity, [string]$Cap = 'Compromise')
    $l = 'Info'
    switch ($Severity.ToLowerInvariant()) { 'critical' { $l = 'Compromise' } 'high' { $l = 'Suspicious' } 'medium' { $l = 'Suspicious' } default { $l = 'Info' } }
    if ($Cap -eq 'Suspicious' -and $l -eq 'Compromise') { $l = 'Suspicious' }
    if ($Cap -eq 'Info') { $l = 'Info' }
    return $l
}

function NIR-WorstLevel {
    param([string[]]$Levels)
    if ($Levels -contains 'Compromise') { return 'Compromise' }
    if ($Levels -contains 'Suspicious') { return 'Suspicious' }
    return 'Info'
}

function NIR-AddHits {
    # One finding per file with all indicator hits; level = worst hit (capped).
    param($Hits, [string]$Title, [string]$Path, [string]$Cap = 'Compromise', $Data)
    if (@($Hits).Count -eq 0) { return $null }
    $levels = @($Hits | ForEach-Object { NIR-SevLevel $_.Severity $Cap })
    $lv = NIR-WorstLevel $levels
    $ids = @($Hits | ForEach-Object { $_.Id })
    $srcs = @($Hits | ForEach-Object { $_.Source } | Select-Object -Unique)
    $detail = (@($Hits | ForEach-Object { $_.Id + ' [' + $_.Severity + ']: ' + $_.Description + ' Sample: ' + $_.Sample }) -join ' || ')
    return (NIR-AddFinding $lv $Title $detail $Path ($ids -join ',') (NIR-SourceUrls $srcs) $Data)
}

# ---------- check: IisConfig (sites, webroots, log folders, compilation temp folders) ----------
function NIR-CheckIisConfig {
    param($Ctx, $O)
    $Ctx.TempRoots.Clear(); $Ctx.Webroots.Clear(); $Ctx.LogDirs.Clear(); $Ctx.ConfigFiles.Clear()
    foreach ($fd in (NIR-FrameworkDirs $Ctx)) {
        $Ctx.TempRoots.Add((NIR-J $fd 'Temporary ASP.NET Files'))
        foreach ($cf in @('machine.config', 'web.config')) { $p = NIR-J $fd 'Config' $cf; if (Test-Path -LiteralPath $p) { $Ctx.ConfigFiles.Add($p) } }
    }
    if ($Ctx.SystemDrive) {
        $users = NIR-J $Ctx.SystemDrive 'Users'
        foreach ($u in @(Get-ChildItem -LiteralPath $users -Directory -Force -ErrorAction SilentlyContinue)) {
            $t = NIR-J $u.FullName 'AppData' 'Local' 'Temp' 'Temporary ASP.NET Files'
            if (Test-Path -LiteralPath $t) { $Ctx.TempRoots.Add($t) }
        }
    }
    foreach ($r in @($O.ScanRoot | Where-Object { $_ })) { $Ctx.TempRoots.Add($r) }
    $logDefault = '%SystemDrive%\inetpub\logs\LogFiles'
    $ah = $null
    if ($Ctx.WinDir) { $ah = NIR-NativePath (NIR-J $Ctx.WinDir 'System32' 'inetsrv' 'config' 'applicationHost.config') }
    $sites = ([System.Collections.Generic.List[object]]::new())
    if ($ah -and (Test-Path -LiteralPath $ah)) {
        if ($null -eq $Ctx.IisInstalled) { $Ctx.IisInstalled = $true }
        $txt = $null
        try { $rb = NIR-ReadArtifactBytes $ah 33554432; $txt = NIR-DecodeText $rb.Bytes } catch { NIR-Partial ('applicationHost.config unreadable: ' + $_.Exception.Message) }
        if ($txt) {
            $x = NIR-LoadXml $txt
            if ($x.Error) { NIR-Partial ('applicationHost.config did not parse: ' + $x.Error) } else {
                $doc = $x.Xml
                $sd = $doc.SelectSingleNode('/configuration/system.applicationHost/sites/siteDefaults/logFile')
                if ($sd -and $sd.GetAttribute('directory')) { $logDefault = $sd.GetAttribute('directory') }
                foreach ($s in @($doc.SelectNodes('/configuration/system.applicationHost/sites/site'))) {
                    $id = $s.GetAttribute('id')
                    $lf = $s.SelectSingleNode('logFile')
                    $ld = $logDefault
                    if ($lf -and $lf.GetAttribute('directory')) { $ld = $lf.GetAttribute('directory') }
                    $Ctx.LogDirs.Add((NIR-J (NIR-CtxExpand $Ctx $ld) ('W3SVC' + $id)))
                    $binds = @($s.SelectNodes('bindings/binding') | ForEach-Object { $_.GetAttribute('protocol') + '/' + $_.GetAttribute('bindingInformation') })
                    $apps = ([System.Collections.Generic.List[object]]::new())
                    foreach ($a in @($s.SelectNodes('application'))) {
                        $vd = $a.SelectSingleNode("virtualDirectory[@path='/']")
                        if (-not $vd) { continue }
                        $pp = NIR-CtxExpand $Ctx $vd.GetAttribute('physicalPath')
                        $apps.Add([ordered]@{ Path = $a.GetAttribute('path'); PhysicalPath = $pp; AppPool = $a.GetAttribute('applicationPool') })
                        if ($pp -and -not ($Ctx.Webroots -contains $pp)) { $Ctx.Webroots.Add($pp) }
                    }
                    $sites.Add([ordered]@{ Id = $id; Name = $s.GetAttribute('name'); Bindings = ($binds -join ';'); Applications = @($apps) })
                }
            }
        }
    } elseif ($Ctx.Live -and (NIR-IsWindows)) {
        if ($Ctx.IisInstalled) { NIR-Partial 'W3SVC is installed but applicationHost.config was not found or is not readable' }
    }
    $Ctx.Sites = @($sites)
    $defLog = NIR-CtxExpand $Ctx $logDefault
    if ($defLog -and (Test-Path -LiteralPath $defLog) -and -not ($Ctx.LogDirs -contains $defLog)) {
        foreach ($d in @(Get-ChildItem -LiteralPath $defLog -Directory -ErrorAction SilentlyContinue)) { if (-not ($Ctx.LogDirs -contains $d.FullName)) { $Ctx.LogDirs.Add($d.FullName) } }
    }
    if ($Ctx.WinDir) { $Ctx.LogDirs.Add((NIR-NativePath (NIR-J $Ctx.WinDir 'System32' 'LogFiles' 'HTTPERR'))) }
    if ($Ctx.SystemDrive) { $ww = NIR-J $Ctx.SystemDrive 'inetpub' 'wwwroot'; if ((Test-Path -LiteralPath $ww) -and -not ($Ctx.Webroots -contains $ww)) { $Ctx.Webroots.Add($ww) } }
    foreach ($w in @($Ctx.Webroots)) { $wc = NIR-J $w 'web.config'; if (Test-Path -LiteralPath $wc) { $Ctx.ConfigFiles.Add($wc) } }
    foreach ($r in @($O.ScanRoot | Where-Object { $_ })) {
        $lf = NIR-ListFiles $r 2000 @('.config')
        foreach ($f in $lf.Files) { if ($f.Name -ieq 'web.config' -or $f.Name -ieq 'machine.config') { $Ctx.ConfigFiles.Add($f.FullName) } }
    }
    foreach ($cf in @($Ctx.ConfigFiles)) {
        try {
            $rb = NIR-ReadArtifactBytes $cf 16777216
            $t = NIR-DecodeText $rb.Bytes
            foreach ($m in [regex]::Matches($t, '<compilation\b[^>]*\btempDirectory\s*=\s*"([^"]+)"', 'IgnoreCase')) {
                $td = NIR-CtxExpand $Ctx $m.Groups[1].Value
                if (-not ($Ctx.TempRoots -contains $td)) { $Ctx.TempRoots.Add($td); NIR-Note ('Custom compilation tempDirectory in ' + $cf + ': ' + $td) }
            }
        } catch { NIR-Partial ('config unreadable: ' + $_.Exception.Message) }
    }
    if ($Ctx.Live -and (NIR-IsWindows)) {
        $hp = NIR-RegValues 'HKLM' 'SYSTEM\CurrentControlSet\Services\HTTP\Parameters'
        $h2 = 'enabled (default)'; $h3 = 'default'
        if ($hp) { if ($hp.Contains('EnableHttp2Tls') -and [int]$hp['EnableHttp2Tls'] -eq 0) { $h2 = 'disabled' }; if ($hp.Contains('EnableHttp3')) { $h3 = [string]$hp['EnableHttp3'] } }
        $Ctx.Http = [ordered]@{ Http2Tls = $h2; Http3 = $h3 }
    }
    $script:NirRun['Iis'] = [ordered]@{ Installed = $Ctx.IisInstalled; Sites = $Ctx.Sites; Webroots = @($Ctx.Webroots); LogDirs = @($Ctx.LogDirs); TempRoots = @($Ctx.TempRoots); Http = $Ctx.Http }
}

# ---------- check: Compiled (.compiled records, App_Web assemblies, unexpected files) ----------
$script:NirExpectedExt = @('.compiled', '.dll', '.pdb', '.web', '.ccu', '.delete', '.xml', '.resources', '.cmdline', '.out', '.err', '.vb', '.cs', '.res', '.tmp', '.ini', '.manifest', '.config', '.cache', '.map')

$script:NirSourceExt = @('.vb', '.cs', '.cmdline', '.out', '.err')

function NIR-ParseCompiled {
    # Parses a BuildManager .compiled record (<preserve resultType virtualPath hash filehash flags assembly type><filedeps><filedep name/>).
    param([byte[]]$Bytes)
    $r = [ordered]@{ Ok = $false; Error = $null; ResultType = $null; VirtualPath = $null; Assembly = $null; Type = $null; Hash = $null; FileHash = $null; Flags = $null; FileDeps = @() }
    $t = NIR-DecodeText $Bytes
    $x = NIR-LoadXml $t
    if ($x.Error) {
        $r.Error = $x.Error
        $m = [regex]::Match($t, 'virtualPath\s*=\s*"([^"]*)"')
        if ($m.Success) { $r.VirtualPath = [System.Net.WebUtility]::HtmlDecode($m.Groups[1].Value) }
        $m = [regex]::Match($t, 'assembly\s*=\s*"([^"]*)"')
        if ($m.Success) { $r.Assembly = $m.Groups[1].Value }
        return $r
    }
    $p = $x.Xml.DocumentElement
    if ($null -eq $p -or $p.LocalName -ne 'preserve') { $r.Error = 'root element is not <preserve>'; return $r }
    $r.Ok = $true
    foreach ($a in @('resultType', 'virtualPath', 'hash', 'filehash', 'flags', 'assembly', 'type')) {
        $v = $null; if ($p.HasAttribute($a)) { $v = $p.GetAttribute($a) }
        switch ($a) { 'resultType' { $r.ResultType = $v } 'virtualPath' { $r.VirtualPath = $v } 'hash' { $r.Hash = $v } 'filehash' { $r.FileHash = $v } 'flags' { $r.Flags = $v } 'assembly' { $r.Assembly = $v } 'type' { $r.Type = $v } }
    }
    $r.FileDeps = @($p.SelectNodes('filedeps/filedep') | ForEach-Object { $_.GetAttribute('name') })
    return $r
}

function NIR-ExtractStrings {
    # ASCII and UTF-16LE strings (min length), like strings(1) -a and -el, done with regexes over a Latin-1 view (fast). Capped.
    param([byte[]]$Bytes, [int]$Min = 6, [int]$Max = 40000)
    $out = [System.Collections.Generic.List[string]]::new()
    if ($null -eq $Bytes -or $Bytes.Length -eq 0) { return ,$out }
    $l1 = [Text.Encoding]::GetEncoding(28591).GetString($Bytes)
    foreach ($m in [regex]::Matches($l1, '[\x20-\x7E\t]{' + $Min + ',}')) { $out.Add($m.Value); if ($out.Count -ge $Max) { return ,$out } }
    $u = '(?:[\x20-\x7E\t]\x00|[\x18-\x1F\x26\x28\x29]\x20|\x02\xFF|\x0C\xFF|[\x00-\xFF][\x01-\x1F\x4E-\x9F])'
    foreach ($m in [regex]::Matches($l1, '(?:' + $u + '){' + $Min + ',}')) {
        $s = [Text.Encoding]::Unicode.GetString([Text.Encoding]::GetEncoding(28591).GetBytes($m.Value))
        $out.Add($s); if ($out.Count -ge $Max) { return ,$out }
    }
    return ,$out
}

function NIR-Base64Blobs {
    # Decodes base64 runs (40+ chars) found in strings; returns printable decodings (UTF-8 or UTF-16LE).
    param($Strings, [int]$Max = 200)
    $res = ([System.Collections.Generic.List[object]]::new())
    $rx = New-Object System.Text.RegularExpressions.Regex('[A-Za-z0-9+/]{40,}={0,2}')
    foreach ($s in $Strings) {
        foreach ($m in $rx.Matches($s)) {
            if ($res.Count -ge $Max) { return ,$res }
            $v = $m.Value
            $pad = $v.Length % 4
            if ($pad -eq 1) { continue }
            if ($pad -gt 1) { $v = $v + ('=' * (4 - $pad)) }
            try { $raw = [Convert]::FromBase64String($v) } catch { continue }
            $txt = $null
            $u16 = ($raw.Length -gt 3 -and $raw[1] -eq 0 -and $raw[3] -eq 0)
            if ($u16) { $txt = [Text.Encoding]::Unicode.GetString($raw) } else { $txt = [Text.Encoding]::UTF8.GetString($raw) }
            $printable = @($txt.ToCharArray() | Where-Object { ([int]$_ -ge 32 -and [int]$_ -lt 127) -or [int]$_ -eq 10 }).Count
            $kind = 'binary'
            if ($txt.Length -gt 0 -and ($printable / $txt.Length) -gt 0.85) { $kind = 'text' } elseif ($raw.Length -gt 2 -and $raw[0] -eq 0x4D -and $raw[1] -eq 0x5A) { $kind = 'pe' } elseif ($raw.Length -gt 2 -and $raw[0] -eq 0x1F -and $raw[1] -eq 0x8B) { $kind = 'gzip' }
            $res.Add(@{ Encoded = $m.Value.Substring(0, [Math]::Min(60, $m.Value.Length)); Kind = $kind; Length = $raw.Length; Text = $(if ($kind -eq 'text') { $txt } else { $null }); Sha256 = (NIR-Sha256Bytes $raw) })
        }
    }
    return ,$res
}

function NIR-AssemblyResources {
    # Windows PowerShell 5.1 only: reflection-only load from bytes (no code runs, no file lock) to list types and manifest resources.
    param([byte[]]$Bytes)
    $r = @{ Types = @(); Resources = @(); Error = $null }
    if ($PSVersionTable.PSVersion.Major -ge 6) { $r.Error = 'resource listing needs Windows PowerShell 5.1 (reflection-only load); strings were still scanned'; return $r }
    try {
        $asm = [Reflection.Assembly]::ReflectionOnlyLoad($Bytes)
        try { $r.Types = @($asm.GetTypes() | Select-Object -First 200 | ForEach-Object { $_.FullName }) } catch { $r.Types = @() }
        $res = ([System.Collections.Generic.List[object]]::new())
        foreach ($n in $asm.GetManifestResourceNames()) {
            $len = $null; $sha = $null
            try { $st = $asm.GetManifestResourceStream($n); $ms = New-Object IO.MemoryStream; $st.CopyTo($ms); $b = $ms.ToArray(); $len = $b.Length; $sha = NIR-Sha256Bytes $b } catch { }
            $res.Add([ordered]@{ Name = $n; Length = $len; Sha256 = $sha })
        }
        $r.Resources = @($res)
    } catch { $r.Error = 'reflection-only load failed: ' + $_.Exception.Message }
    return $r
}

function NIR-ScanAssembly {
    param([string]$Path, [long]$MaxBytes, [string]$VirtualPath)
    $info = [ordered]@{ Path = $Path; Sha256 = $null; Access = $null; Length = $null; Hits = @(); Base64 = @(); Resources = @(); Types = @(); Note = $null }
    $rb = NIR-ReadArtifactBytes $Path $MaxBytes
    $info.Sha256 = $rb.Sha256; $info.Access = $rb.Mode; $info.Length = $rb.Length
    if ($rb.Truncated) { NIR-Partial ('assembly over size cap, scanned first ' + $MaxBytes + ' bytes: ' + $Path) }
    $strs = NIR-ExtractStrings $rb.Bytes
    $joined = $strs -join ([string][char]10)
    $hits = ([System.Collections.Generic.List[object]]::new())
    foreach ($h in (NIR-IocMatch $script:NirIdx 'assembly' $joined)) { $hits.Add($h) }
    $b64 = NIR-Base64Blobs $strs
    foreach ($b in $b64) {
        if ($b.Text) { foreach ($h in (NIR-IocMatch $script:NirIdx 'text' $b.Text)) { $h.Sample = 'base64-decoded: ' + $h.Sample; $hits.Add($h) } }
    }
    $info.Hits = @($hits)
    $info.Base64 = @($b64 | Select-Object -First 20 | ForEach-Object { [ordered]@{ Kind = $_.Kind; Length = $_.Length; Sha256 = $_.Sha256; Preview = (NIR-Esc $_.Text 200) } })
    if ($hits.Count -gt 0 -or $b64.Count -gt 0) {
        $ar = NIR-AssemblyResources $rb.Bytes
        $info.Resources = $ar.Resources; $info.Types = $ar.Types; $info.Note = $ar.Error
    }
    return $info
}

function NIR-ScanTextFile {
    # Preview, hash, timestamps and IOC hits for an unexpected or source file.
    param([IO.FileInfo]$Fi, [string]$Scope, [long]$MaxBytes)
    $rb = NIR-ReadArtifactBytes $Fi.FullName ([Math]::Min($MaxBytes, 4194304))
    $t = NIR-DecodeText $rb.Bytes
    $hits = NIR-IocMatch $script:NirIdx $Scope $t
    foreach ($h in (NIR-IocMatch $script:NirIdx 'text' $t)) { if (-not (@($hits | ForEach-Object { $_.Id }) -contains $h.Id)) { $hits.Add($h) } }
    $nh = NIR-NetworkHits $t
    foreach ($h in $nh) { $hits.Add($h) }
    return @{ Sha256 = $rb.Sha256; Access = $rb.Mode; Preview = (NIR-Esc $t 300); Hits = $hits; Length = $rb.Length }
}

function NIR-NetworkHits {
    param([string]$Text)
    $hits = ([System.Collections.Generic.List[object]]::new())
    if (-not $script:NirNet) { return ,$hits }
    foreach ($n in $script:NirNet) { if ($Text.IndexOf($n.Value, [StringComparison]::OrdinalIgnoreCase) -ge 0) { $hits.Add(@{ Id = 'net:' + $n.Value; Severity = 'high'; Category = 'network'; Description = $n.Description; Source = $n.Source; Sample = $n.Value }) } }
    return ,$hits
}

function NIR-FileTimes {
    param([IO.FileInfo]$Fi)
    return [ordered]@{ CreatedUtc = (NIR-Time $Fi.CreationTimeUtc); ModifiedUtc = (NIR-Time $Fi.LastWriteTimeUtc); AccessedUtc = (NIR-Time $Fi.LastAccessTimeUtc) }
}

function NIR-CheckCompiled {
    param($Ctx, $O)
    $roots = @($Ctx.TempRoots | Where-Object { $_ } | Select-Object -Unique)
    $existing = @($roots | Where-Object { Test-Path -LiteralPath $_ })
    $script:NirRun['TempRootsScanned'] = $existing
    if ($existing.Count -eq 0) {
        [void](NIR-AddFinding 'Info' 'No Temporary ASP.NET Files folders' ('None of these exist: ' + ($roots -join '; ') + '. Nothing compiled here, or the cache was cleared.') $null $null @() $null)
        if ($Ctx.IisInstalled -and @(NIR-Prop $script:NirRun.Patch 'AspNet' @()).Count -gt 0) { NIR-Note 'ASP.NET is installed but no compilation cache exists: if someone cleared it after an incident, the payload evidence is gone; rely on logs and memory.' }
        return
    }
    $maxB = [long]$O.MaxFileMB * 1MB
    $seenDll = @{}
    foreach ($root in $existing) {
        $lf = NIR-ListFiles $root $O.MaxFiles
        foreach ($d in $lf.Denied) { NIR-Partial ('folder unreadable: ' + $d + $(if (-not (NIR-IsAdmin)) { ' (needs elevation)' } else { '' })) }
        if ($lf.Truncated) { NIR-Partial ('stopped after ' + $O.MaxFiles + ' files in ' + $root + ' (raise -MaxFiles)') }
        $byDir = @{}
        foreach ($fi in $lf.Files) { $k = $fi.DirectoryName; if (-not $byDir.ContainsKey($k)) { $byDir[$k] = ([System.Collections.Generic.List[object]]::new()) }; $byDir[$k].Add($fi) }
        foreach ($fi in $lf.Files) {
            $ext = $fi.Extension.ToLowerInvariant()
            try {
                if ($ext -eq '.compiled') {
                    $row = [ordered]@{ Type = 'compiled'; Root = $root; File = $fi.FullName; VirtualPath = $null; ResultType = $null; Assembly = $null; AssemblyPath = $null; AssemblySha256 = $null; CompiledSha256 = $null; Access = $null; Parse = 'ok'; Flagged = $false; Level = ''; Indicators = '' }
                    foreach ($k in (NIR-FileTimes $fi).Keys) { $row[$k] = (NIR-FileTimes $fi)[$k] }
                    if ($fi.Length -gt $maxB) {
                        $row.Parse = 'skipped: over size cap (' + $fi.Length + ' bytes)'
                        NIR-Partial ('.compiled over size cap ' + $O.MaxFileMB + ' MB, not parsed: ' + $fi.FullName)
                        [void](NIR-AddFinding 'Suspicious' 'Oversized .compiled record' ('A .compiled file of ' + $fi.Length + ' bytes is far larger than normal (a few hundred bytes).') $fi.FullName 'oversized-compiled' @() $null)
                        NIR-AddManifest $row; continue
                    }
                    $rb = NIR-ReadArtifactBytes $fi.FullName $maxB
                    $row.CompiledSha256 = $rb.Sha256; $row.Access = $rb.Mode
                    $pc = NIR-ParseCompiled $rb.Bytes
                    $row.VirtualPath = NIR-Esc $pc.VirtualPath 400; $row.ResultType = $pc.ResultType; $row.Assembly = $pc.Assembly
                    $hits = ([System.Collections.Generic.List[object]]::new())
                    if (-not $pc.Ok) {
                        $row.Parse = 'failed: ' + $pc.Error
                        $lvl = 'Info'
                        [void](NIR-AddFinding 'Info' 'Unparseable .compiled record' ('Could not parse (' + $pc.Error + '); raw text was still scanned.') $fi.FullName 'malformed-compiled' @() $null)
                        foreach ($h in (NIR-IocMatch $script:NirIdx 'virtualPath' (NIR-DecodeText $rb.Bytes))) { $hits.Add($h) }
                    }
                    if ($pc.VirtualPath) { foreach ($h in (NIR-IocMatch $script:NirIdx 'virtualPath' $pc.VirtualPath)) { if (-not (@($hits | ForEach-Object { $_.Id }) -contains $h.Id)) { $hits.Add($h) } } }
                    foreach ($dep in @($pc.FileDeps)) { foreach ($h in (NIR-IocMatch $script:NirIdx 'virtualPath' $dep)) { if (-not (@($hits | ForEach-Object { $_.Id }) -contains $h.Id)) { $h.Sample = 'filedep: ' + $h.Sample; $hits.Add($h) } } }
                    if ($pc.Assembly) {
                        $ap = NIR-J $fi.DirectoryName ($pc.Assembly + '.dll')
                        if (Test-Path -LiteralPath $ap) {
                            $row.AssemblyPath = $ap
                            $seenDll[$ap.ToLowerInvariant()] = $true
                            try {
                                $ai = NIR-ScanAssembly $ap $maxB $pc.VirtualPath
                                $row.AssemblySha256 = $ai.Sha256
                                foreach ($h in $ai.Hits) { $h.Sample = 'assembly: ' + $h.Sample; $hits.Add($h) }
                                if (@($ai.Base64).Count -gt 0 -or @($ai.Hits).Count -gt 0) { $script:NirRun.Manifest.Add([ordered]@{ Type = 'assembly-evidence'; File = $ap; Sha256 = $ai.Sha256; Access = $ai.Access; Base64 = (NIR-ToJson $ai.Base64 4 -Compress); Resources = (NIR-ToJson $ai.Resources 4 -Compress); Types = ((@($ai.Types) | Select-Object -First 30) -join ';'); Note = $ai.Note }) }
                            } catch { NIR-Partial ('assembly unreadable: ' + $_.Exception.Message) }
                        } else { $row.AssemblyPath = '(missing: ' + $pc.Assembly + '.dll)' }
                    }
                    if ($hits.Count -gt 0) {
                        $f = NIR-AddHits $hits 'Compiled page matches NemesIIS indicators' $fi.FullName 'Compromise' ([ordered]@{ VirtualPath = $row.VirtualPath; Assembly = $row.AssemblyPath; AssemblySha256 = $row.AssemblySha256 })
                        $row.Flagged = $true; $row.Level = $f.Level; $row.Indicators = $f.Indicator
                    }
                    NIR-AddManifest $row
                } elseif ($ext -eq '.dll' -and $fi.Name -like 'App_Web_*') {
                    continue
                } elseif ($script:NirSourceExt -contains $ext) {
                    $st = NIR-ScanTextFile $fi 'source' $maxB
                    if ($st.Hits.Count -gt 0) { [void](NIR-AddHits $st.Hits 'Generated page source matches NemesIIS indicators' $fi.FullName 'Compromise' ([ordered]@{ Sha256 = $st.Sha256; Preview = $st.Preview })) }
                } elseif (-not ($script:NirExpectedExt -contains $ext) -and $fi.Name -ne 'hash.web' -and $fi.Name -notlike '*.web') {
                    $row = [ordered]@{ Type = 'unexpected-file'; Root = $root; File = $fi.FullName; Length = $fi.Length; Sha256 = $null; Access = $null; Preview = $null; Level = 'Suspicious'; Indicators = '' }
                    foreach ($k in (NIR-FileTimes $fi).Keys) { $row[$k] = (NIR-FileTimes $fi)[$k] }
                    if ($fi.Length -gt $maxB) { $row.Preview = '(over size cap, not read)'; $row.Sha256 = '(not hashed: over size cap)'; NIR-Partial ('file over size cap, not hashed: ' + $fi.FullName) } else {
                        $st = NIR-ScanTextFile $fi 'text' $maxB
                        $row.Sha256 = $st.Sha256; $row.Access = $st.Access; $row.Preview = $st.Preview
                        if ($st.Hits.Count -gt 0) { $row.Indicators = (@($st.Hits | ForEach-Object { $_.Id }) -join ',') }
                    }
                    $fnHits = NIR-FileNameHits $fi.Name 'aspnetCache'
                    $lv = 'Suspicious'
                    $allHits = ([System.Collections.Generic.List[object]]::new())
                    foreach ($h in $fnHits) { $allHits.Add($h) }
                    if ($fi.Length -le $maxB) { foreach ($h in $st.Hits) { $allHits.Add($h) } }
                    if ($allHits.Count -gt 0) { $lv = NIR-WorstLevel @('Suspicious', (NIR-WorstLevel @($allHits | ForEach-Object { NIR-SevLevel $_.Severity }))) }
                    $row.Level = $lv
                    if ($allHits.Count -gt 0) { $row.Indicators = (@($allHits | ForEach-Object { $_.Id } | Select-Object -Unique) -join ',') }
                    [void](NIR-AddFinding $lv ('Unexpected ' + $ext + ' file in the ASP.NET compilation cache') ('Size ' + $fi.Length + ', modified ' + $row.ModifiedUtc + ', SHA256 ' + $row.Sha256 + '. Preview: ' + $row.Preview + $(if ($row.Indicators) { ' Indicators: ' + $row.Indicators } else { '' })) $fi.FullName $row.Indicators (NIR-SourceUrls @($allHits | ForEach-Object { $_.Source } | Select-Object -Unique)) $null)
                    NIR-AddManifest $row
                }
            } catch { NIR-Partial ('could not read ' + $fi.FullName + ': ' + $_.Exception.Message) }
        }
        foreach ($fi in $lf.Files) {
            if (-not ($fi.Extension -ieq '.dll' -and $fi.Name -like 'App_Web_*')) { continue }
            if ($seenDll.ContainsKey($fi.FullName.ToLowerInvariant())) { continue }
            try {
                $ai = NIR-ScanAssembly $fi.FullName $maxB $null
                $row = [ordered]@{ Type = 'orphan-assembly'; Root = $root; File = $fi.FullName; Sha256 = $ai.Sha256; Access = $ai.Access; Indicators = (@($ai.Hits | ForEach-Object { $_.Id }) -join ','); Level = '' }
                foreach ($k in (NIR-FileTimes $fi).Keys) { $row[$k] = (NIR-FileTimes $fi)[$k] }
                if (@($ai.Hits).Count -gt 0) { $f = NIR-AddHits $ai.Hits 'App_Web assembly without a .compiled record matches indicators' $fi.FullName 'Compromise' $null; $row.Level = $f.Level }
                NIR-AddManifest $row
            } catch { NIR-Partial ('assembly unreadable: ' + $_.Exception.Message) }
        }
    }
}

function NIR-FileNameHits {
    param([string]$Name, [string]$Where)
    $hits = ([System.Collections.Generic.List[object]]::new())
    foreach ($fn in @(NIR-Prop $script:NirIoc 'fileNames' @())) {
        $w = @(NIR-Prop $fn 'where' @())
        if (-not ($w -contains $Where -or $w -contains 'any')) { continue }
        try { if ([regex]::IsMatch($Name, [string]$fn.regex, 'IgnoreCase')) { $hits.Add(@{ Id = 'file:' + $fn.id; Severity = [string]$fn.severity; Category = 'file'; Description = [string]$fn.description; Source = @($fn.source); Sample = $Name }) } } catch { }
    }
    return ,$hits
}

# ---------- check: Files (IOC paths, names, hashes, webshells) ----------
function NIR-CheckFiles {
    param($Ctx, $O)
    $maxB = [long]$O.MaxFileMB * 1MB
    $hashSet = @{}
    foreach ($h in @(NIR-Prop $script:NirIoc 'hashes' @())) { $hashSet[([string]$h.sha256).ToLowerInvariant()] = $h }
    $checkHash = {
        param([IO.FileInfo]$fi, [string]$why)
        if ($fi.Length -gt $maxB) { return }
        $sha = $null
        try { $sha = (NIR-ReadArtifactBytes $fi.FullName 1).Sha256 } catch { NIR-Partial ('could not hash ' + $fi.FullName + ': ' + $_.Exception.Message); return }
        if ($sha -and $hashSet.ContainsKey($sha)) {
            $h = $hashSet[$sha]
            [void](NIR-AddFinding (NIR-SevLevel ([string]$h.severity)) ('Known NemesIIS post-exploitation file: ' + $h.name) ('SHA256 ' + $sha + ' matches the IOC list (' + $why + ').') $fi.FullName ('sha256:' + $sha) (NIR-SourceUrls @($h.source)) $null)
        }
    }
    foreach ($fp in @(NIR-Prop $script:NirIoc 'filePaths' @())) {
        $p = NIR-CtxExpand $Ctx ([string]$fp.path)
        if (-not $p) { continue }
        $parent = Split-Path -Parent $p
        $leaf = Split-Path -Leaf $p
        $hitsP = @()
        if ($parent -match '[\*\?]') { $hitsP = @(Get-ChildItem -Path $p -Force -ErrorAction SilentlyContinue) } elseif (Test-Path -LiteralPath $parent) { $hitsP = @(Get-ChildItem -LiteralPath $parent -Filter $leaf -Force -ErrorAction SilentlyContinue) }
        foreach ($it in $hitsP) {
            $sha = $null
            if (-not $it.PSIsContainer) { try { $sha = (NIR-ReadArtifactBytes $it.FullName 1).Sha256 } catch { $sha = $null } }
            [void](NIR-AddFinding (NIR-SevLevel ([string]$fp.severity)) 'NemesIIS IOC path exists' ([string]$fp.description + ' Modified ' + (NIR-Time $it.LastWriteTimeUtc) + $(if ($sha) { ', SHA256 ' + $sha } else { '' })) $it.FullName ('path:' + $fp.path) (NIR-SourceUrls @($fp.source)) $null)
            NIR-AddManifest ([ordered]@{ Type = 'ioc-path'; File = $it.FullName; Sha256 = $sha; ModifiedUtc = (NIR-Time $it.LastWriteTimeUtc); CreatedUtc = (NIR-Time $it.CreationTimeUtc) })
        }
    }
    if ($Ctx.WinDir) {
        $wt = NIR-J $Ctx.WinDir 'Temp'
        if (Test-Path -LiteralPath $wt) {
            $lf = NIR-ListFiles $wt 5000 $null 1
            foreach ($d in $lf.Denied) { NIR-Partial ('folder unreadable: ' + $d) }
            foreach ($fi in $lf.Files) {
                foreach ($h in (NIR-FileNameHits $fi.Name 'windowsTemp')) { [void](NIR-AddHits @($h) 'Suspicious file name in Windows\Temp' $fi.FullName 'Compromise' $null) }
                if ($fi.Extension -match '^\.(exe|dll|ps1|bat|cmd|vbs|js|b64|txt|tmp|aspx|cs|gz|zip)$') { & $checkHash $fi 'Windows\Temp' }
            }
        }
    }
    $since = (Get-Date).AddDays(-1 * $O.Days)
    $webExt = @('.aspx', '.ashx', '.asmx', '.asp', '.cshtml', '.svc', '.config', '.dll', '.exe', '.ps1', '.bat', '.txt', '.cs', '.vb')
    foreach ($w in @($Ctx.Webroots | Select-Object -Unique)) {
        if (-not (Test-Path -LiteralPath $w)) { continue }
        $lf = NIR-ListFiles $w $O.MaxFiles $webExt
        foreach ($d in $lf.Denied) { NIR-Partial ('webroot folder unreadable: ' + $d) }
        if ($lf.Truncated) { NIR-Partial ('webroot walk stopped at ' + $O.MaxFiles + ' files: ' + $w) }
        foreach ($fi in $lf.Files) {
            try {
                foreach ($h in (NIR-FileNameHits $fi.Name 'webroot')) { [void](NIR-AddHits @($h) 'Webshell-style file name in a webroot' $fi.FullName 'Compromise' ([ordered]@{ ModifiedUtc = (NIR-Time $fi.LastWriteTimeUtc) })) }
                $recent = ($fi.LastWriteTime -ge $since -or $fi.CreationTime -ge $since)
                if (-not $recent) { continue }
                & $checkHash $fi 'webroot'
                if ($fi.Extension -match '^\.(aspx|ashx|asmx|asp|cshtml|svc)$' -and $fi.Length -le 2097152) {
                    $rb = NIR-ReadArtifactBytes $fi.FullName 2097152
                    $t = NIR-DecodeText $rb.Bytes
                    $hits = NIR-IocMatch $script:NirIdx 'webshell' $t
                    foreach ($h in (NIR-NetworkHits $t)) { $hits.Add($h) }
                    if ($hits.Count -gt 0) {
                        [void](NIR-AddHits $hits 'Recently changed script page with webshell traits' $fi.FullName 'Suspicious' ([ordered]@{ Sha256 = $rb.Sha256; ModifiedUtc = (NIR-Time $fi.LastWriteTimeUtc); CreatedUtc = (NIR-Time $fi.CreationTimeUtc) }))
                        NIR-AddManifest ([ordered]@{ Type = 'webroot-file'; File = $fi.FullName; Sha256 = $rb.Sha256; ModifiedUtc = (NIR-Time $fi.LastWriteTimeUtc); CreatedUtc = (NIR-Time $fi.CreationTimeUtc); Indicators = (@($hits | ForEach-Object { $_.Id }) -join ',') })
                    }
                }
            } catch { NIR-Partial ('could not read ' + $fi.FullName + ': ' + $_.Exception.Message) }
        }
    }
    if ($Ctx.ProgramData -and (Test-Path -LiteralPath $Ctx.ProgramData)) {
        foreach ($fi in @(Get-ChildItem -LiteralPath $Ctx.ProgramData -File -Force -ErrorAction SilentlyContinue)) {
            foreach ($h in (NIR-FileNameHits $fi.Name 'any')) { [void](NIR-AddHits @($h) 'Suspicious file name in ProgramData' $fi.FullName 'Compromise' $null) }
            if ($fi.Extension -match '^\.(exe|dll|ps1|bat|cmd|vbs)$') { & $checkHash $fi 'ProgramData' }
        }
    }
}

# ---------- check: MachineKeys (location, explicit vs auto, fingerprint only; never the value) ----------
function NIR-KeyDesc {
    param([string]$Value)
    if ([string]::IsNullOrEmpty($Value)) { return @{ Explicit = $false; Text = '(default AutoGenerate,IsolateApps)' } }
    if ($Value.StartsWith('AutoGenerate', [StringComparison]::OrdinalIgnoreCase)) { return @{ Explicit = $false; Text = (NIR-Esc $Value 60) } }
    return @{ Explicit = $true; Text = ('explicit, ' + $Value.Length + ' chars, fingerprint sha256:' + (NIR-Fingerprint $Value)) }
}

function NIR-CheckMachineKeys {
    param($Ctx, $O)
    $files = @($Ctx.ConfigFiles | Select-Object -Unique)
    if ($files.Count -eq 0) { NIR-Partial 'no machine.config or web.config files found to inspect' }
    foreach ($cf in $files) {
        try {
            $rb = NIR-ReadArtifactBytes $cf 16777216
            $t = NIR-DecodeText $rb.Bytes
            $scope = 'site web.config'
            if ($cf -match 'machine\.config$') { $scope = 'machine.config' } elseif ($cf -match '[\\/]Microsoft\.NET[\\/]Framework') { $scope = 'root web.config' }
            if ($t -match '<system\.web[^>]*configProtectionProvider' -or $t -match '<machineKey[^>]*configProtectionProvider') {
                $script:NirRun.MachineKeys.Add([ordered]@{ Location = $cf; Scope = $scope; Explicit = $null; Validation = ''; Decryption = ''; ValidationKey = 'encrypted section (cannot inspect without decrypting)'; DecryptionKey = 'encrypted'; Sha256File = $rb.Sha256 })
                continue
            }
            $nodes = @()
            $x = NIR-LoadXml $t
            if ($x.Error) {
                NIR-Partial ('config did not parse, used text fallback: ' + $cf)
                foreach ($m in [regex]::Matches($t, '<machineKey\b[^>]*>', 'IgnoreCase')) {
                    $attrs = @{}
                    foreach ($am in [regex]::Matches($m.Value, '(\w+)\s*=\s*"([^"]*)"')) { $attrs[$am.Groups[1].Value] = $am.Groups[2].Value }
                    $nodes += , $attrs
                }
            } else {
                foreach ($n in @($x.Xml.SelectNodes('//*[local-name()="machineKey"]'))) {
                    $attrs = @{}
                    foreach ($a in $n.Attributes) { $attrs[$a.Name] = $a.Value }
                    $loc = $n.ParentNode; $path = ''
                    if ($loc -and $loc.ParentNode -and $loc.ParentNode.LocalName -eq 'location') { $path = $loc.ParentNode.GetAttribute('path') }
                    $attrs['__location'] = $path
                    $nodes += , $attrs
                }
            }
            foreach ($a in $nodes) {
                $vk = NIR-KeyDesc ([string](NIR-Prop $a 'validationKey' ''))
                $dk = NIR-KeyDesc ([string](NIR-Prop $a 'decryptionKey' ''))
                $loc = $cf; $lp = [string](NIR-Prop $a '__location' ''); if ($lp) { $loc = $cf + ' <location path="' + $lp + '">' }
                $row = [ordered]@{ Location = $loc; Scope = $scope; Explicit = ($vk.Explicit -or $dk.Explicit); Validation = [string](NIR-Prop $a 'validation' 'HMACSHA256 (default)'); Decryption = [string](NIR-Prop $a 'decryption' 'Auto (default)'); ValidationKey = $vk.Text; DecryptionKey = $dk.Text; CompatibilityMode = [string](NIR-Prop $a 'compatibilityMode' ''); Sha256File = $rb.Sha256 }
                $script:NirRun.MachineKeys.Add($row)
            }
            if ($t -match 'runAllManagedModulesForAllRequests\s*=\s*"true"') { NIR-Note ('runAllManagedModulesForAllRequests=true in ' + $cf + ' (blocks the IIS2Bleed short-name web.config route)') }
        } catch { NIR-Partial ('config unreadable: ' + $_.Exception.Message) }
    }
    if ($Ctx.Live -and (NIR-IsWindows)) {
        $found = 0
        foreach ($ver in @('4.0.30319.0', '2.0.50727.0')) {
            foreach ($sid in (NIR-RegSubKeys 'HKLM' ('SOFTWARE\Microsoft\ASP.NET\' + $ver + '\AutoGenKeys'))) {
                $vals = NIR-RegValues 'HKLM' ('SOFTWARE\Microsoft\ASP.NET\' + $ver + '\AutoGenKeys\' + $sid)
                $names = @(); if ($vals) { $names = @($vals.Keys) }
                $fp = ''
                foreach ($n in $names) { if ($n -like 'AutoGenKey*' -and $n -notlike '*CreationTime*' -and $vals[$n] -is [byte[]]) { $fp = 'present, ' + $vals[$n].Length + ' bytes, fingerprint sha256:' + (NIR-Sha256Bytes $vals[$n]).Substring(0, 16) } }
                if (-not $fp) { $fp = 'key container present (' + ($names -join ',') + ')' }
                $script:NirRun.MachineKeys.Add([ordered]@{ Location = 'HKLM\SOFTWARE\Microsoft\ASP.NET\' + $ver + '\AutoGenKeys\' + $sid; Scope = 'registry auto-generated (app pool identity)'; Explicit = $false; Validation = ''; Decryption = ''; ValidationKey = $fp; DecryptionKey = '(same container)'; CompatibilityMode = ''; Sha256File = '' })
                $found++
            }
        }
        if (-not (NIR-IsAdmin) -and $found -eq 0) { NIR-Partial 'AutoGenKeys registry not readable without elevation' }
    } elseif (-not $Ctx.Live) { NIR-Note 'Offline mode: registry auto-generated keys not inspected.' }
    $explicit = @($script:NirRun.MachineKeys | Where-Object { $_.Explicit })
    if ($explicit.Count -gt 0) {
        $h2 = NIR-Prop $Ctx.Http 'Http2Tls' 'unknown'
        $rel = @($script:NirRun.Related | Where-Object { $_.Cve -eq 'CVE-2026-145705' -and $_.Status -ne 'Installed' -and $_.Status -ne 'NotAffected' })
        $risk = 'Explicit machine keys in ' + $explicit.Count + ' place(s). HTTP/2 over TLS: ' + $h2 + '.'
        if ($rel.Count -gt 0) { $risk = $risk + ' CVE-2026-145705 (IIS2Bleed) update not confirmed: explicit keys in web.config can be read remotely.' }
        [void](NIR-AddFinding 'Info' 'Machine key exposure risk' ($risk + ' If the host was exposed before patching, rotate the keys and invalidate sessions.') $null 'machinekey-explicit' (NIR-SourceUrls @('elastic', 'honeylabs')) $null)
    }
}

# ---------- check: EventLogs ----------
function NIR-CheckEventLogs {
    param($Ctx, $O)
    if (-not (NIR-IsWindows) -and @($Ctx.EvtxPath).Count -eq 0) { NIR-Skip 'not running on Windows and no -EvtxPath given' }
    if ($Ctx.Offline -and @($Ctx.EvtxPath).Count -eq 0) { NIR-Skip 'offline mode without .evtx files (pass -EvtxPath)' }
    $evtx = @($Ctx.EvtxPath)
    $pick = { param([string]$pattern) if ($evtx.Count -eq 0) { return @() } return @($evtx | Where-Object { [IO.Path]::GetFileName($_) -match $pattern }) }
    $summary = ([System.Collections.Generic.List[object]]::new())
    $netHits = 0
    # Application: ASP.NET web events. 1316 = ViewState/MAC verification failures (forged ViewState with a wrong or stolen key), 1309/1310 = unhandled and compilation errors.
    $app = NIR-ReadEvents 'Application' @{ ProviderName = @('ASP.NET 4.0.30319.0', 'ASP.NET 2.0.50727.0'); Id = @(1309, 1310, 1316) } $O.Days (& $pick '^Application') 5000
    $summary.Add([ordered]@{ Log = 'Application (ASP.NET)'; Status = $app.Status; Mode = $app.Mode; Count = @($app.Events).Count; Error = $app.Error })
    if ($app.Status -eq 'access-denied' -or $app.Status -eq 'failed' -or $app.Status -eq 'other') { NIR-Partial ('Application log: ' + $app.Status + ': ' + $app.Error) } elseif ($app.Status -eq 'not-found') { NIR-Partial 'Application log not found' }
    $vs = 0; $vsSample = $null
    foreach ($e in @($app.Events)) {
        $msg = [string](NIR-Prop $e 'Message' '')
        if ($msg -match 'viewstate|state information is invalid|Validation of viewstate MAC failed|Padding is invalid|Invalid character in a Base-64') { $vs++; if (-not $vsSample) { $vsSample = NIR-Esc $msg 300 } }
        $h = NIR-IocMatch $script:NirIdx 'virtualPath' $msg
        foreach ($x in (NIR-NetworkHits $msg)) { $h.Add($x) }
        if ($h.Count -gt 0) { [void](NIR-AddHits $h ('ASP.NET event ' + (NIR-Prop $e 'Id') + ' at ' + (NIR-Time (NIR-Prop $e 'TimeCreated')) + ' references exploit shapes') ('eventlog:Application') 'Suspicious' $null) }
    }
    if ($vs -gt 0) {
        $lv = 'Info'; if ($vs -ge 3) { $lv = 'Suspicious' }
        [void](NIR-AddFinding $lv 'ViewState / MAC validation failures' ([string]$vs + ' ASP.NET event(s) in ' + $O.Days + ' days show ViewState or MAC failures (forged ViewState or key probing; also seen after legit key changes). First: ' + $vsSample) 'eventlog:Application' 'viewstate-failure' (NIR-SourceUrls @('elastic')) $null)
    }
    # Security 4688 and Sysmon 1: processes started by w3wp.exe.
    $pp = @(NIR-Prop $script:NirIoc 'processPatterns' @())
    $checkProc = {
        param([string]$parent, [string]$image, $when, [string]$cmd, [string]$src)
        if ($parent -notmatch '\\w3wp\.exe$') { return }
        foreach ($p in $pp) {
            if ([regex]::IsMatch($image, [string]$p.imageRegex, 'IgnoreCase')) {
                $lv = NIR-SevLevel ([string]$p.severity) 'Suspicious'
                [void](NIR-AddFinding $lv ('w3wp.exe started ' + [IO.Path]::GetFileName($image)) ($src + ' at ' + (NIR-Time $when) + ': ' + (NIR-Esc $cmd 300)) $image ('proc:' + $p.id) (NIR-SourceUrls @($p.source)) $null)
            }
        }
    }
    $sec = NIR-ReadEvents 'Security' @{ Id = 4688 } $O.Days (& $pick '^Security') 20000
    $summary.Add([ordered]@{ Log = 'Security 4688'; Status = $sec.Status; Mode = $sec.Mode; Count = @($sec.Events).Count; Error = $sec.Error })
    if ($sec.Status -eq 'access-denied') { NIR-Partial ('Security log access denied' + $(if (-not (NIR-IsAdmin)) { ' (needs elevation: rerun as administrator or SYSTEM)' } else { '' }) + ': ' + $sec.Error) } elseif ($sec.Status -eq 'failed' -or $sec.Status -eq 'other') { NIR-Partial ('Security log: ' + $sec.Error) }
    foreach ($e in @($sec.Events)) {
        $m = [string](NIR-Prop $e 'Message' '')
        $img = ''; $par = ''; $cl = ''
        $mm = [regex]::Match($m, 'New Process Name:\s*(.+)'); if ($mm.Success) { $img = $mm.Groups[1].Value.Trim() }
        $mm = [regex]::Match($m, 'Creator Process Name:\s*(.+)'); if ($mm.Success) { $par = $mm.Groups[1].Value.Trim() }
        $mm = [regex]::Match($m, 'Process Command Line:\s*(.+)'); if ($mm.Success) { $cl = $mm.Groups[1].Value.Trim() }
        & $checkProc $par $img (NIR-Prop $e 'TimeCreated') $cl 'Security 4688'
    }
    if ($sec.Status -eq 'no-events') { NIR-Note 'No Security 4688 events: process-creation auditing is probably off, so w3wp child processes cannot be reviewed from the Security log.' }
    $sy = NIR-ReadEvents 'Microsoft-Windows-Sysmon/Operational' @{ Id = 1 } $O.Days (& $pick 'Sysmon') 20000
    $summary.Add([ordered]@{ Log = 'Sysmon 1'; Status = $sy.Status; Mode = $sy.Mode; Count = @($sy.Events).Count; Error = $sy.Error })
    if ($sy.Status -eq 'not-found') { NIR-Note 'Sysmon is not installed (no Microsoft-Windows-Sysmon/Operational log).' } elseif ($sy.Status -eq 'access-denied') { NIR-Partial ('Sysmon log access denied: ' + $sy.Error) }
    foreach ($e in @($sy.Events)) {
        $m = [string](NIR-Prop $e 'Message' '')
        $img = ''; $par = ''; $cl = ''
        $mm = [regex]::Match($m, '(?m)^Image:\s*(.+)$'); if ($mm.Success) { $img = $mm.Groups[1].Value.Trim() }
        $mm = [regex]::Match($m, '(?m)^ParentImage:\s*(.+)$'); if ($mm.Success) { $par = $mm.Groups[1].Value.Trim() }
        $mm = [regex]::Match($m, '(?m)^CommandLine:\s*(.+)$'); if ($mm.Success) { $cl = $mm.Groups[1].Value.Trim() }
        & $checkProc $par $img (NIR-Prop $e 'TimeCreated') $cl 'Sysmon 1'
    }
    # PowerShell script blocks with payload strings or IOC network values.
    $ps = NIR-ReadEvents 'Microsoft-Windows-PowerShell/Operational' @{ Id = 4104 } $O.Days (& $pick 'PowerShell') 5000
    $summary.Add([ordered]@{ Log = 'PowerShell 4104'; Status = $ps.Status; Mode = $ps.Mode; Count = @($ps.Events).Count; Error = $ps.Error })
    if ($ps.Status -eq 'access-denied') { NIR-Partial ('PowerShell Operational log access denied: ' + $ps.Error) }
    foreach ($e in @($ps.Events)) {
        $m = [string](NIR-Prop $e 'Message' '')
        $h = ([System.Collections.Generic.List[object]]::new())
        foreach ($x in (NIR-NetworkHits $m)) { $h.Add($x) }
        foreach ($x in (NIR-IocMatch $script:NirIdx 'text' $m)) { if ($x.Id -eq 'nemesiis-marker' -or $x.Id -eq 'loader-redirect' -or $x.Id -eq 'exec-check' -or $x.Id -eq 'persistence') { $h.Add($x) } }
        if ($h.Count -gt 0) { [void](NIR-AddHits $h ('PowerShell script block at ' + (NIR-Time (NIR-Prop $e 'TimeCreated')) + ' matches indicators') 'eventlog:PowerShell/Operational' 'Suspicious' $null) }
    }
    $script:NirRun['EventLogs'] = @($summary)
}

# ---------- check: IisLogs ----------
function NIR-CheckIisLogs {
    param($Ctx, $O)
    $paths = @($O.LogPath | Where-Object { $_ })
    if ($paths.Count -eq 0) { $paths = @($Ctx.LogDirs | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -Unique) }
    if ($paths.Count -eq 0) {
        $tried = (@($Ctx.LogDirs) -join '; ')
        if ($Ctx.IisInstalled -or $Ctx.Offline) { NIR-Skip ('no IIS or HTTPERR log folders found (tried: ' + $tried + '); logging may be off or moved; pass -LogPath') }
        NIR-Skip ('IIS not installed and no -LogPath given (tried: ' + $tried + ')')
    }
    $extra = ([System.Collections.Generic.List[object]]::new())
    foreach ($lp in @(NIR-Prop $script:NirIoc 'logPatterns' @())) {
        $sev = 'MEDIUM'; if ([string]$lp.severity -match 'critical|high') { $sev = 'HIGH' }
        try { $extra.Add(@{ Id = [string]$lp.id; Sev = $sev; Rx = (NIR-NewRegex ([string]$lp.regex) $false) }) } catch { }
    }
    foreach ($n in $script:NirNet) { if ($n.Type -ne 'url') { $extra.Add(@{ Id = 'net-' + $n.Value; Sev = 'HIGH'; Rx = (NIR-NewRegex ([regex]::Escape($n.Value)) $false) }) } }
    $since = (Get-Date).AddDays(-1 * $O.Days).ToString('yyyy-MM-dd')
    $res = NIR-HuntLogs -Paths $paths -MinSeverity 'MEDIUM' -Since $since -Extra $extra -Quiet
    $script:NirLogFindings = $res.Findings
    $st = $res.Stats
    $script:NirRun['IisLogs'] = [ordered]@{ Paths = $paths; Since = $since; Stats = $st; Clients = $res.Summary.clients }
    foreach ($u in @($res.Unreadable)) { NIR-Partial ('log unreadable: ' + $u) }
    if ((NIR-Get0 $st 'files') -eq 0) { NIR-Partial ('no log files found under ' + ($paths -join '; ')) }
    foreach ($ip in $res.Summary.clients.Keys) {
        $c = $res.Summary.clients[$ip]
        $ok200 = 0
        foreach ($f in @($res.Findings | Where-Object { $_.client -eq $ip -or (-not $_.client -and $ip -eq '?') })) { if ($f.severity -eq 'HIGH' -and $f.status -eq '200' -and $f.reached_iis) { $ok200++ } }
        $rules = (@($c.rules.Keys) -join ',')
        $lv = 'Info'
        if ($c.HIGH -gt 0) { $lv = 'Suspicious' }
        $detail = 'HIGH=' + $c.HIGH + ' MEDIUM=' + $c.MEDIUM + ' first=' + $c.first + ' last=' + $c.last + ' rules=' + $rules
        if ($ok200 -gt 0) { $detail = $detail + '. ' + $ok200 + ' exploit-shaped request(s) got HTTP 200 from IIS: check the compiled cache and webroots for what ran.' }
        [void](NIR-AddFinding $lv ('Exploit-shaped requests from ' + $ip) $detail 'IIS/HTTPERR logs' $rules (NIR-SourceUrls @('offseq', 'huntress')) $null)
    }
}

# ---------- check: Persistence ----------
function NIR-CheckPersistence {
    param($Ctx, $O)
    $names = @(NIR-Prop $script:NirIoc 'scheduledTasks' @())
    if ($Ctx.WinDir) {
        $td = NIR-NativePath (NIR-J $Ctx.WinDir 'System32' 'Tasks')
        if (Test-Path -LiteralPath $td) {
            $lf = NIR-ListFiles $td 20000
            foreach ($d in $lf.Denied) { NIR-Partial ('Tasks folder unreadable: ' + $d + $(if (-not (NIR-IsAdmin)) { ' (needs elevation)' } else { '' })) }
            foreach ($fi in $lf.Files) {
                foreach ($t in $names) { if ($fi.Name -ieq [string]$t.name) { [void](NIR-AddFinding (NIR-SevLevel ([string]$t.severity)) ('Persistence scheduled task ' + $t.name) ([string]$t.description + ', created ' + (NIR-Time $fi.CreationTimeUtc)) $fi.FullName ('task:' + $t.name) (NIR-SourceUrls @($t.source)) $null) } }
            }
        } elseif ($Ctx.Live -and (NIR-IsWindows)) { NIR-Partial 'Tasks folder not found' }
    }
    if ($Ctx.Live -and (NIR-IsWindows)) {
        $rv = @(NIR-Prop $script:NirIoc 'runValues' @())
        $keys = ([System.Collections.Generic.List[object]]::new())
        $keys.Add(@('HKLM', 'SOFTWARE\Microsoft\Windows\CurrentVersion\Run')); $keys.Add(@('HKLM', 'SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce')); $keys.Add(@('HKLM', 'SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'))
        foreach ($sid in (NIR-RegSubKeys 'HKU' '')) { if ($sid -notmatch '_Classes$') { $keys.Add(@('HKU', ($sid + '\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'))) } }
        foreach ($k in $keys) {
            $vals = $null
            try { $vals = NIR-RegValues $k[0] $k[1] } catch { NIR-Partial ('registry unreadable: ' + $k[0] + '\' + $k[1]) }
            if (-not $vals) { continue }
            foreach ($n in $vals.Keys) {
                foreach ($r in $rv) { if ($n -ieq [string]$r.name) { [void](NIR-AddFinding (NIR-SevLevel ([string]$r.severity)) ('Persistence Run value ' + $n) ([string]$r.description + ' -> ' + (NIR-Esc ([string]$vals[$n]) 200)) ($k[0] + '\' + $k[1]) ('run:' + $r.name) (NIR-SourceUrls @($r.source)) $null) } }
                $data = [string]$vals[$n]
                $nh = NIR-NetworkHits $data
                if ($nh.Count -gt 0) { [void](NIR-AddHits $nh ('Run value ' + $n + ' references an IOC host') ($k[0] + '\' + $k[1]) 'Compromise' $null) }
            }
        }
    } else { NIR-Partial 'registry Run keys not inspected (offline or not Windows)' }
}

# ---------- check: Processes ----------
function NIR-CheckProcesses {
    param($Ctx, $O)
    if (-not $Ctx.Live) { NIR-Skip 'offline mode' }
    if (-not (NIR-IsWindows)) { NIR-Skip 'not running on Windows' }
    $procs = @(NIR-GetProcesses)
    $byId = @{}
    foreach ($p in $procs) { $byId[[int]$p.ProcessId] = $p }
    $pp = @(NIR-Prop $script:NirIoc 'processPatterns' @())
    $noPath = 0
    foreach ($p in $procs) {
        $par = $null
        if ($byId.ContainsKey([int]$p.ParentProcessId)) { $par = $byId[[int]$p.ParentProcessId] }
        if (-not $par -or [string]$par.Name -ne 'w3wp.exe') { continue }
        $img = [string]$p.ExecutablePath
        if (-not $img) { $img = '\' + [string]$p.Name; $noPath++ }
        foreach ($x in $pp) {
            if ([regex]::IsMatch($img, [string]$x.imageRegex, 'IgnoreCase')) {
                [void](NIR-AddFinding (NIR-SevLevel ([string]$x.severity) 'Suspicious') ('Running child of w3wp.exe: ' + $p.Name) ('PID ' + $p.ProcessId + ' parent w3wp PID ' + $p.ParentProcessId + ': ' + (NIR-Esc ([string]$p.CommandLine) 300) + '. Capture memory before killing it.') $img ('proc:' + $x.id) (NIR-SourceUrls @($x.source)) $null)
            }
        }
    }
    if ($noPath -gt 0 -and -not (NIR-IsAdmin)) { NIR-Partial ('executable path hidden for ' + $noPath + ' process(es) (needs elevation)') }
}

# ---------- evidence ----------
function NIR-CollectEvidenceZip {
    param($Run, [string]$OutDir, [long]$MaxTotal = 524288000)
    $paths = ([System.Collections.Generic.List[string]]::new())
    foreach ($f in $Run.Findings) { if ($f.Path -and $f.Level -ne 'Info' -and (Test-Path -LiteralPath $f.Path -PathType Leaf)) { $paths.Add($f.Path) } }
    foreach ($m in $Run.Manifest) {
        foreach ($k in @('File', 'AssemblyPath')) { $v = NIR-Prop $m $k; $lv = [string](NIR-Prop $m 'Level' ''); $fl = NIR-Prop $m 'Flagged' $false; if ($v -and ($fl -or $lv -eq 'Suspicious' -or $lv -eq 'Compromise') -and (Test-Path -LiteralPath $v -PathType Leaf)) { $paths.Add($v) } }
    }
    foreach ($k in $Run.Outputs.Keys) { $v = $Run.Outputs[$k]; if ($k -ne 'evidenceZip' -and $v -and (Test-Path -LiteralPath $v -PathType Leaf)) { $paths.Add($v) } }
    $stage = NIR-J $OutDir 'evidence'
    [void](New-Item -ItemType Directory -Path $stage -Force)
    $total = 0; $rows = ([System.Collections.Generic.List[object]]::new())
    foreach ($p in @($paths | Select-Object -Unique)) {
        try {
            $o = NIR-OpenArtifact $p
            try {
                if ($total + $o.Stream.Length -gt $MaxTotal) { NIR-Note ('evidence size cap reached, not copied: ' + $p); continue }
                $name = NIR-SafeName ($p.TrimStart('\', '/'))
                if ($name.Length -gt 150) { $name = $name.Substring($name.Length - 150) }
                $dest = NIR-J $stage $name
                $fs = [IO.File]::Create((NIR-FullPath $dest))
                try { $o.Stream.CopyTo($fs) } finally { $fs.Dispose() }
                $total += $o.Stream.Length
                $rows.Add([ordered]@{ Original = $p; Copy = $name; Access = $o.Mode; Sha256 = (NIR-Sha256 $dest) })
            } finally { $o.Stream.Dispose() }
        } catch { NIR-Note ('could not collect ' + $p + ': ' + $_.Exception.Message) }
    }
    NIR-WriteText (NIR-J $stage 'evidence-manifest.csv') (NIR-ToCsv $rows)
    $zip = NIR-J $OutDir ('nemesis-evidence_' + (NIR-SafeName $Run.Host) + '.zip')
    try {
        try { Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction Stop } catch { }
        if (Test-Path -LiteralPath $zip) { Remove-Item -LiteralPath $zip -Force }
        [IO.Compression.ZipFile]::CreateFromDirectory((NIR-FullPath $stage), (NIR-FullPath $zip))
        Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue
        $Run.Outputs['evidenceZip'] = $zip
        $Run.Outputs['evidenceZipSha256'] = NIR-Sha256 $zip
    } catch { NIR-Note ('evidence zip failed, files left in ' + $stage + ': ' + $_.Exception.Message); $Run.Outputs['evidenceFolder'] = $stage }
}

# ---------- options and main ----------
function NIR-TriageOptions {
    # Script parameter > environment variable (Datto input variable) > default. Works when pasted (no parameters bound).
    param($Bound)
    if ($null -eq $Bound) { $Bound = @{} }
    $spec = [ordered]@{ OutputDir = 'string'; IocPath = 'string'; ScanRoot = 'array'; LogPath = 'array'; EvtxPath = 'array'; OfflineRoot = 'string'; Days = 'int'; MaxFileMB = 'int'; MaxFiles = 'int'; CollectEvidence = 'bool'; UseVSS = 'bool'; KeepWorkingCopies = 'bool'; Checks = 'array'; SkipChecks = 'array'; UdfSlot = 'int'; NoReport = 'bool'; MaxConsoleLines = 'int'; WinDir = 'string' }
    $defaults = @{ Days = 45; MaxFileMB = 25; MaxFiles = 50000; UdfSlot = 0; MaxConsoleLines = 60 }
    $o = @{}
    foreach ($k in $spec.Keys) {
        $cur = $null
        if ($Bound.ContainsKey($k)) { $cur = $Bound[$k] } elseif ($defaults.ContainsKey($k)) { $cur = $defaults[$k] }
        $v = NIR-Opt $k $cur $Bound $spec[$k]
        if ($spec[$k] -eq 'bool') { $v = NIR-IsTrue $v }
        if ($spec[$k] -eq 'array' -and $null -ne $v) { $v = @(@($v) | ForEach-Object { [string]$_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ }) }
        $o[$k] = $v
    }
    foreach ($k in @('OutputDir', 'IocPath', 'OfflineRoot', 'WinDir')) { if ($o[$k]) { $o[$k] = NIR-FullPath ([string]$o[$k]) } }
    foreach ($k in @('ScanRoot', 'LogPath', 'EvtxPath')) { if ($null -ne $o[$k]) { $o[$k] = @(@($o[$k]) | ForEach-Object { NIR-FullPath ([string]$_) }) } }
    if ($o.Days -lt 1) { $o.Days = 45 }
    if ($o.MaxFileMB -lt 1) { $o.MaxFileMB = 25 }
    if ($o.MaxFiles -lt 100) { $o.MaxFiles = 50000 }
    return $o
}

function NIR-TriageMain {
    param($Bound)
    Set-StrictMode -Version 2
    $ErrorActionPreference = 'Continue'
    $code = 3
    $run = $null
    try {
        $O = NIR-TriageOptions $Bound
        $re = NIR-Relaunch64 $Bound
        if ($null -ne $re) { return [int]$re }
        $script:NirArtifacts = ([System.Collections.Generic.List[object]]::new())
        $run = NIR-NewRun 'Invoke-NemesisCompiledTriage' $script:NirToolVersion
        $run['Artifacts'] = $script:NirArtifacts
        $run['Options'] = $O
        $script:NirUseVss = [bool]$O.UseVSS; $script:NirKeepWork = [bool]$O.KeepWorkingCopies
        $script:NirLogFindings = @()
        [void](NIR-PrivilegeReport $script:NirNeedsElevation)
        Write-Host ('[i] NemesIIS triage ' + $script:NirToolVersion + ' on ' + $run.Host + ' | admin=' + $run.IsAdmin + ' system=' + $run.Privilege.IsSystem + ' 64bit=' + $run.Is64BitProcess + ' wow64=' + $run.IsWow64 + ' PS ' + $run.PSVersion)
        $script:NirIoc = $null; $script:NirIdx = ([System.Collections.Generic.List[object]]::new()); $script:NirNet = @()
        try {
            $li = NIR-LoadIocs $O.IocPath
            if ($li) {
                $script:NirIoc = $li.Data; $run.IocSource = $li.Source
                $script:NirIdx = NIR-IocIndex $li.Data
                $script:NirNet = @(@(NIR-Prop $li.Data 'network' @()) | ForEach-Object { New-Object psobject -Property @{ Type = [string]$_.type; Value = (NIR-Refang ([string]$_.value)).Replace('http://', '').Replace('https://', '').TrimEnd('/'); Description = [string]$_.description; Source = @($_.source) } })
            } else { $run.IocSource = 'none'; NIR-Note 'No IOC file found and no embedded copy: indicator-based checks are skipped. Use the standalone build or pass -IocPath.' }
        } catch { $run.IocSource = 'error'; NIR-Note ('IOC load failed: ' + $_.Exception.Message) }
        $ctx = NIR-NewContext $O
        if ($ctx.Offline) { NIR-Note ('Offline mode against ' + $O.OfflineRoot + ': live-only checks (patch, processes, registry) are skipped.') }
        $needIoc = @('Compiled', 'Files', 'EventLogs', 'IisLogs', 'Persistence', 'Processes')
        $bodies = [ordered]@{
            Patch = @('System.Web.dll builds, installed KBs and related CVEs', { NIR-CheckPatch $ctx $O })
            IisConfig = @('Sites, webroots, log folders and compilation folders from applicationHost.config', { NIR-CheckIisConfig $ctx $O })
            Compiled = @('.compiled records, App_Web assemblies and unexpected files in Temporary ASP.NET Files', { NIR-CheckCompiled $ctx $O })
            Files = @('IOC paths, file names, hashes and webshell traits', { NIR-CheckFiles $ctx $O })
            MachineKeys = @('Machine key locations (values never shown)', { NIR-CheckMachineKeys $ctx $O })
            EventLogs = @('ASP.NET, Security 4688, Sysmon and PowerShell events', { NIR-CheckEventLogs $ctx $O })
            IisLogs = @('IIS W3C and HTTPERR log hunt (port of hunt_iis_logs.py)', { NIR-CheckIisLogs $ctx $O })
            Persistence = @('Scheduled tasks and Run keys from the IOC list', { NIR-CheckPersistence $ctx $O })
            Processes = @('Running children of w3wp.exe', { NIR-CheckProcesses $ctx $O })
        }
        foreach ($name in $bodies.Keys) {
            if (-not (NIR-WantCheck $name $O.Checks $O.SkipChecks)) { continue }
            if (($needIoc -contains $name) -and -not $script:NirIoc) { [void](NIR-RunCheck $name $bodies[$name][0] { NIR-Skip 'no IOC data loaded' }); continue }
            if ($name -ne 'IisConfig' -and $name -ne 'Patch' -and -not (@($run.Checks | ForEach-Object { $_.Name }) -contains 'IisConfig')) { $null = NIR-RunCheck 'IisConfig' $bodies['IisConfig'][0] $bodies['IisConfig'][1] }
            if ($name -eq 'IisConfig' -and (@($run.Checks | ForEach-Object { $_.Name }) -contains 'IisConfig')) { continue }
            $c = NIR-RunCheck $name $bodies[$name][0] $bodies[$name][1]
            if ($O.MaxConsoleLines -gt 0) { Write-Host ('[i] check ' + $c.Name + ': ' + $c.Status + ' (' + $c.Seconds + 's)') }
        }
        [void](NIR-ComputeVerdict $run)
        [void](NIR-NextSteps $run)
        $run.FinishedUtc = NIR-Time (Get-Date)
        if (-not $O.NoReport) {
            $od = $O.OutputDir
            if (-not $od) { $od = NIR-DefaultOutDir 'triage' }
            if (@($script:NirLogFindings).Count -gt 0) {
                try {
                    if (-not (Test-Path -LiteralPath $od)) { [void](New-Item -ItemType Directory -Path $od -Force) }
                    $jl = NIR-J $od ('nemesis-loghunt_' + (NIR-SafeName $run.Host) + '.jsonl')
                    NIR-WriteText $jl ((@($script:NirLogFindings) | ForEach-Object { NIR-PyJson $_ }) -join ([string][char]10))
                    $run.Outputs['logFindings'] = $jl
                } catch { NIR-Note ('could not write log findings: ' + $_.Exception.Message) }
            }
            NIR-WriteReports $run $od
            if ($O.CollectEvidence) { NIR-CollectEvidenceZip $run $od }
        }
        if ($O.UdfSlot -gt 0) {
            $c1 = @($run.Findings | Where-Object { $_.Level -eq 'Compromise' }).Count; $s1 = @($run.Findings | Where-Object { $_.Level -eq 'Suspicious' }).Count
            $pst = 'n/a'; if ($run.Patch) { $pst = $run.Patch.Status }
            [void](NIR-WriteUdf $O.UdfSlot ('NemesIIS ' + $run.Verdict + ' | patch ' + $pst + ' | C' + $c1 + ' S' + $s1 + ' | ' + (Get-Date).ToString('yyyy-MM-dd HH:mm')))
        }
        NIR-PrintSummary $run $O.MaxConsoleLines
        $code = [int]$run.ExitCode
    } catch {
        Write-Host ('[!] Unexpected error: ' + $_.Exception.Message + ' (line ' + $_.InvocationInfo.ScriptLineNumber + ')')
        Write-Host 'VERDICT: Incomplete coverage | exit 3'
        Write-Host '  1. The triage stopped early. Rerun elevated; if it repeats, send this output to the maintainer.'
        $code = 3
    } finally {
        try { NIR-CleanupWork } catch { }
    }
    return $code
}

if ($env:NIR_NO_MAIN -ne '1') {
    $nirBound = @{}
    if ((Test-Path variable:PSBoundParameters) -and $PSBoundParameters) { foreach ($k in $PSBoundParameters.Keys) { $nirBound[$k] = $PSBoundParameters[$k] } }
    $nirCode = @(NIR-TriageMain $nirBound)[-1]
    NIR-Exit $nirCode
}

