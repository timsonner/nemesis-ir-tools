<#
.SYNOPSIS
  Hunt IIS W3C and HTTP.sys HTTPERR logs for NemesIIS (CVE-2026-142748) attempts. PowerShell port of offseq/nemesiis-check hunt_iis_logs.py.
.DESCRIPTION
  Same rules, severities, JSONL findings (stdout or -Output) and exit codes as the Python tool (1 = HIGH findings, 3 = errors, truncation or no
  records, 0 = nothing). Read-only; no network. In-use logs are read with shared access, then from a temp copy, then (-UseVSS, admin) from a
  shadow copy. Always include HTTPERR: most breakout attempts are rejected by HTTP.sys and never reach the W3C log.
  Original: https://github.com/offseq/nemesiis-check/blob/main/hunt_iis_logs.py (MIT, Copyright (c) 2026 OffSeq).
.EXAMPLE
  .\Invoke-NemesisLogHunt.ps1 C:\inetpub\logs\LogFiles C:\Windows\System32\LogFiles\HTTPERR -Summary clients.json
.EXAMPLE
  .\Invoke-NemesisLogHunt.ps1 .\logs -Since 2026-11-01 -MinSeverity MEDIUM -Output findings.jsonl
#>
param(
    [Parameter(Position = 0, ValueFromRemainingArguments = $true)][string[]]$Path,
    [string]$Output,
    [string]$Summary,
    [string]$MinSeverity = 'LOW',
    [string]$Since,
    [int]$MaxLine = 65536,
    [string]$JsonField,
    [string]$JsonClient,
    [switch]$UseVSS,
    [switch]$KeepWorkingCopies,
    [switch]$NoVerdict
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

function NIR-LogHuntMain {
    param($Bound)
    Set-StrictMode -Version 2
    $code = 3
    try {
        if ($null -eq $Bound) { $Bound = @{} }
        $spec = [ordered]@{ Path = 'array'; Output = 'string'; Summary = 'string'; MinSeverity = 'string'; Since = 'string'; MaxLine = 'int'; JsonField = 'string'; JsonClient = 'string'; UseVSS = 'bool'; KeepWorkingCopies = 'bool'; NoVerdict = 'bool' }
        $def = @{ MinSeverity = 'LOW'; MaxLine = 65536 }
        $O = @{}
        foreach ($k in $spec.Keys) { $cur = $null; if ($Bound.ContainsKey($k)) { $cur = $Bound[$k] } elseif ($def.ContainsKey($k)) { $cur = $def[$k] }; $O[$k] = NIR-Opt $k $cur $Bound $spec[$k] }
        $paths = @(@($O.Path) | Where-Object { $_ })
        if ($paths.Count -eq 0) {
            $paths = @()
            foreach ($d in @((NIR-ExpandEnv '%SystemDrive%\inetpub\logs\LogFiles'), (NIR-NativePath (NIR-ExpandEnv '%windir%\System32\LogFiles\HTTPERR')))) { if ($d -and (Test-Path -LiteralPath $d)) { $paths += $d } }
            if ($paths.Count -eq 0) { [Console]::Error.WriteLine('error: no paths given and no default IIS/HTTPERR log folder found'); [Console]::Error.WriteLine('VERDICT: Incomplete coverage | exit 3'); return 3 }
            [Console]::Error.WriteLine('# no paths given; using ' + ($paths -join ', '))
        }
        $sev = ([string]$O.MinSeverity).ToUpperInvariant()
        if (@('LOW', 'MEDIUM', 'HIGH') -notcontains $sev) { [Console]::Error.WriteLine('error: -MinSeverity must be LOW, MEDIUM or HIGH'); return 2 }
        if ($O.Since -and $O.Since -notmatch '^\d{4}-\d{2}-\d{2}$') { [Console]::Error.WriteLine('error: -Since must be YYYY-MM-DD'); return 2 }
        if ([int]$O.MaxLine -lt 1024) { [Console]::Error.WriteLine('error: -MaxLine must be at least 1024'); return 2 }
        $script:NirUseVss = NIR-IsTrue $O.UseVSS; $script:NirKeepWork = NIR-IsTrue $O.KeepWorkingCopies
        $script:NirArtifacts = [System.Collections.Generic.List[object]]::new()
        $sw = $null
        if ($O.Output) { $sw = New-Object IO.StreamWriter((NIR-FullPath ([string]$O.Output)), $false, (NIR-Utf8NoBom)); $sw.NewLine = [string][char]10 }
        $emit = { param($f) $line = NIR-PyJson $f; if ($sw) { $sw.WriteLine($line) } else { [Console]::Out.Write($line + [char]10) } }
        try {
            $res = NIR-HuntLogs -Paths $paths -MinSeverity $sev -Since $O.Since -MaxLine $O.MaxLine -JsonField $O.JsonField -JsonClient $O.JsonClient -Emit $emit
        } finally { if ($sw) { $sw.Dispose() } }
        if ($O.Summary) { NIR-WriteText $O.Summary (NIR-PyJson $res.Summary 1) }
        $code = [int]$res.ExitCode
        if (-not (NIR-IsTrue $O.NoVerdict)) {
            $e = [Console]::Error
            foreach ($a in $script:NirArtifacts) { if ($a.Access -ne 'live') { $e.WriteLine((NIR-Esc ('# read via ' + $a.Access + ': ' + $a.Path))) } }
            $v = 'No evidence'
            if ($code -eq 1) { $v = 'Suspicious' } elseif ($code -eq 3) { $v = 'Incomplete coverage' }
            $e.WriteLine('VERDICT: ' + $v + ' | exit ' + $code)
            if ($code -eq 1) {
                $e.WriteLine('  1. Exploit-shaped requests were logged. Run Invoke-NemesisCompiledTriage.ps1 on this host to look for compiled payloads, dropped files and persistence.')
                $e.WriteLine('  2. Block the listed client IPs at the edge and search other servers'' logs for them.')
                $e.WriteLine('  3. Requests with status 200 in W3C logs reached ASP.NET: treat those hosts as likely compromised until triaged; keep them powered on.')
                $e.WriteLine('  4. Make sure the December 2026 .NET Framework update (CVE-2026-142748) and the 2026-12-10 IIS out-of-band update (CVE-2026-105519) are installed.')
            } elseif ($code -eq 3) {
                $e.WriteLine('  1. Some logs could not be read or no records were found (see warnings). Rerun elevated, check the paths, or pass collected copies.')
                $e.WriteLine('  2. Include HTTPERR (C:\Windows\System32\LogFiles\HTTPERR): most attempts only appear there.')
            } else {
                $e.WriteLine('  1. No attempts in the logs read. Logs only cover the retention window; also run Invoke-NemesisCompiledTriage.ps1 for host artifacts.')
            }
        }
    } catch {
        [Console]::Error.WriteLine('error: ' + $_.Exception.Message)
        [Console]::Error.WriteLine('VERDICT: Incomplete coverage | exit 3')
        $code = 3
    } finally { try { NIR-CleanupWork } catch { } }
    return $code
}

if ($env:NIR_NO_MAIN -ne '1') {
    $nirBound = @{}
    if ((Test-Path variable:PSBoundParameters) -and $PSBoundParameters) { foreach ($k in $PSBoundParameters.Keys) { $nirBound[$k] = $PSBoundParameters[$k] } }
    $nirCode = @(NIR-LogHuntMain $nirBound)[-1]
    NIR-Exit $nirCode
}

