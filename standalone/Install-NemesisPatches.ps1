<#
.SYNOPSIS
  Installs the missing NemesIIS (CVE-2026-142748) .NET Framework updates, and optionally the related IIS updates, on this host.
.DESCRIPTION
  Default is a dry run (WhatIf): it shows what is missing and the exact command to install. Nothing changes without -Install.
  It never reboots unless -AllowReboot is given. After installing it verifies with Get-HotFix and System.Web.dll versions.
  Sources: a folder of downloaded .msu/.cab files (-SourcePath; offline, uses wusa.exe or DISM), otherwise Windows Update / WSUS through
  the Windows Update Agent (needs the host to reach its update source).
  -IncludeRelated adds the separate Windows updates for CVE-2026-145705 (IIS2Bleed, 2026-12-08) and CVE-2026-105519 (IIS, out-of-band 2026-12-10).
  Exit codes (Datto friendly): 0 nothing missing / installed and verified, 4 missing (dry run) or restart pending, 3 failed or state unknown.
.EXAMPLE
  .\Install-NemesisPatches.ps1                      # dry run
.EXAMPLE
  .\Install-NemesisPatches.ps1 -Install -IncludeRelated
.EXAMPLE
  .\Install-NemesisPatches.ps1 -Install -SourcePath \\fileserver\patches\2026-12 -AllowReboot
#>
param(
    [switch]$Install,
    [switch]$AllowReboot,
    [switch]$IncludeRelated,
    [string]$SourcePath,
    [string]$IocPath,
    [int]$RebootDelaySeconds = 120,
    [switch]$WhatIf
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

$script:NirIoc = $null

function NIR-WuaInstall {
    # Search, download and install one KB through the Windows Update Agent. Never reboots. Returns @{ Ok; RebootRequired; Message }.
    param([string]$Kb)
    $num = $Kb -replace '^KB', ''
    $session = New-Object -ComObject Microsoft.Update.Session
    $session.ClientApplicationID = 'nemesis-ir-tools'
    $searcher = $session.CreateUpdateSearcher()
    $result = $searcher.Search("IsInstalled=0 and IsHidden=0")
    $coll = New-Object -ComObject Microsoft.Update.UpdateColl
    foreach ($u in $result.Updates) {
        $ids = @(); foreach ($id in $u.KBArticleIDs) { $ids += [string]$id }
        if ($ids -contains $num) { if (-not $u.EulaAccepted) { $u.AcceptEula() }; [void]$coll.Add($u) }
    }
    if ($coll.Count -eq 0) { return @{ Ok = $false; RebootRequired = $false; Message = $Kb + ' not offered by Windows Update/WSUS (not approved, superseded, or not applicable)' } }
    $dl = $session.CreateUpdateDownloader(); $dl.Updates = $coll
    $dr = $dl.Download()
    if ([int]$dr.ResultCode -ne 2 -and [int]$dr.ResultCode -ne 3) { return @{ Ok = $false; RebootRequired = $false; Message = 'download failed, result code ' + $dr.ResultCode } }
    $inst = $session.CreateUpdateInstaller(); $inst.Updates = $coll
    $ir = $inst.Install()
    $ok = ([int]$ir.ResultCode -eq 2 -or [int]$ir.ResultCode -eq 3)
    return @{ Ok = $ok; RebootRequired = [bool]$ir.RebootRequired; Message = 'Windows Update result code ' + $ir.ResultCode }
}

function NIR-FileInstall {
    # Install from a downloaded package. wusa for .msu, DISM for .cab. Both with /norestart.
    param([string]$File)
    $ext = [IO.Path]::GetExtension($File).ToLowerInvariant()
    if ($ext -eq '.msu') {
        $exe = NIR-NativePath (NIR-J $env:windir 'System32' 'wusa.exe')
        $p = Start-Process -FilePath $exe -ArgumentList @('"' + $File + '"', '/quiet', '/norestart') -Wait -PassThru -WindowStyle Hidden
    } else {
        $exe = NIR-NativePath (NIR-J $env:windir 'System32' 'dism.exe')
        $p = Start-Process -FilePath $exe -ArgumentList @('/online', '/add-package', ('/packagepath:"' + $File + '"'), '/quiet', '/norestart') -Wait -PassThru -WindowStyle Hidden
    }
    $c = [int]$p.ExitCode
    if ($c -eq 0) { return @{ Ok = $true; RebootRequired = $false; Message = 'installed' } }
    if ($c -eq 3010 -or $c -eq 1641) { return @{ Ok = $true; RebootRequired = $true; Message = 'installed, restart required' } }
    if ($c -eq 2359302 -or $c -eq -2145124329) { return @{ Ok = $true; RebootRequired = $false; Message = 'already installed or not applicable (' + $c + ')' } }
    return @{ Ok = $false; RebootRequired = $false; Message = 'installer exit code ' + $c }
}

function NIR-PatchPlan {
    # Which KBs are missing for this host. Returns list of @{ Kb; Cve; Why; Url }.
    param($State, [bool]$Related)
    $plan = [System.Collections.Generic.List[object]]::new()
    $vulnBranches = @($State.Rows | Where-Object { $_.Status -eq 'VULNERABLE' } | ForEach-Object { $_.Branch } | Select-Object -Unique)
    foreach ($k in @($State.Kbs)) {
        if (-not ($vulnBranches -contains $k.Branch)) { continue }
        if ($k.Installed -eq 'True') { continue }
        if (@($plan | Where-Object { $_.Kb -eq $k.Kb }).Count -gt 0) { continue }
        $plan.Add([ordered]@{ Kb = $k.Kb; Cve = 'CVE-2026-142748'; Why = '.NET ' + $k.Branch + ' System.Web below the fixed build'; Url = $k.Url })
    }
    if ($Related) {
        foreach ($r in $script:NirRun.Related) { if ($r.Status -eq 'Missing' -and $r.Kb -and -not (@($plan | Where-Object { $_.Kb -eq $r.Kb }).Count -gt 0)) { $plan.Add([ordered]@{ Kb = $r.Kb; Cve = $r.Cve; Why = $r.Name; Url = ('https://www.catalog.update.microsoft.com/Search.aspx?q=' + $r.Kb) }) } }
        # The 2026-12-10 out-of-band update is cumulative and includes the 2026-12-08 cumulative update: install only the newer one.
        $oob = @($plan | Where-Object { $_.Cve -eq 'CVE-2026-105519' })
        if ($oob.Count -gt 0) {
            $keep = [System.Collections.Generic.List[object]]::new()
            foreach ($p in $plan) { if ($p.Cve -eq 'CVE-2026-145705') { NIR-Note ($p.Kb + ' (CVE-2026-145705) skipped: superseded by the cumulative out-of-band ' + $oob[0].Kb) } else { $keep.Add($p) } }
            $plan = $keep
        }
    }
    return ,$plan
}

function NIR-PatchMain {
    param($Bound)
    Set-StrictMode -Version 2
    $code = 3
    try {
        if ($null -eq $Bound) { $Bound = @{} }
        $spec = [ordered]@{ Install = 'bool'; AllowReboot = 'bool'; IncludeRelated = 'bool'; SourcePath = 'string'; IocPath = 'string'; RebootDelaySeconds = 'int'; WhatIf = 'bool' }
        $O = @{}
        foreach ($k in $spec.Keys) { $cur = $null; if ($Bound.ContainsKey($k)) { $cur = $Bound[$k] } elseif ($k -eq 'RebootDelaySeconds') { $cur = 120 }; $v = NIR-Opt $k $cur $Bound $spec[$k]; if ($spec[$k] -eq 'bool') { $v = NIR-IsTrue $v }; $O[$k] = $v }
        foreach ($k in @('SourcePath', 'IocPath')) { if ($O[$k]) { $O[$k] = NIR-FullPath ([string]$O[$k]) } }
        if ($O.WhatIf) { $O.Install = $false }
        $re = NIR-Relaunch64 $Bound
        if ($null -ne $re) { return [int]$re }
        $run = NIR-NewRun 'Install-NemesisPatches' '1.0.0'
        $li = NIR-LoadIocs $O.IocPath
        if (-not $li) { Write-Host '[!] No IOC/patch data found (pass -IocPath or use the standalone build).'; Write-Host 'VERDICT: Unknown | exit 3'; return 3 }
        $script:NirIoc = $li.Data; $run.IocSource = $li.Source
        $ctx = NIR-NewContext @{ OfflineRoot = $null; WinDir = $null; EvtxPath = @() }
        $c = NIR-RunCheck 'Patch' 'patch state' { NIR-CheckPatch $ctx @{} }
        if ($c.Status -eq 'skipped' -or $c.Status -eq 'failed') { Write-Host ('[!] Patch state could not be read: ' + $c.Reason); Write-Host 'VERDICT: Unknown | exit 3'; Write-Host '  1. Run on the Windows host, elevated (Datto runs as SYSTEM).'; return 3 }
        $st = $run.Patch
        Write-Host ('[i] ' + $st.OsName + ' build ' + $st.OsBuild + '.' + $st.Ubr + ' | NemesIIS patch state: ' + $st.Status + ' - ' + (NIR-Esc $st.Summary 300))
        foreach ($r in $st.Rows) { Write-Host ('    ' + $r.Path + '  ' + $r.Version + '  fixed in ' + $r.FixedIn + '  ' + $r.Status) }
        foreach ($r in $run.Related) { Write-Host ('[i] Related ' + $r.Cve + ' (' + $r.Name + '): ' + $r.Status + ' ' + $r.Kb) }
        if ($st.Status -eq 'NoFixAvailable') { Write-Host 'VERDICT: No fix available | exit 3'; Write-Host '  1. Microsoft ships no fix for this OS build: isolate the server from the internet and plan migration.'; return 3 }
        $plan = NIR-PatchPlan $st ([bool]$O.IncludeRelated)
        $relMissing = @($run.Related | Where-Object { $_.Status -eq 'Missing' })
        if ($plan.Count -eq 0) {
            if ($st.Status -eq 'PendingRestart') { Write-Host 'VERDICT: Installed, restart pending | exit 4'; Write-Host '  1. Restart the server (or recycle all app pools) to load the fixed System.Web.'; if ($O.AllowReboot -and $O.Install) { & (NIR-NativePath (NIR-J $env:windir 'System32' 'shutdown.exe')) /r /t $O.RebootDelaySeconds /c 'NemesIIS patch restart (nemesis-ir-tools)' /d p:2:17; Write-Host ('[i] Restart scheduled in ' + $O.RebootDelaySeconds + ' s (cancel: shutdown /a)') }; return 4 }
            if ($st.Status -eq 'Unknown') { Write-Host 'VERDICT: Unknown | exit 3'; Write-Host '  1. No System.Web.dll versions could be read; rerun elevated.'; return 3 }
            Write-Host ('VERDICT: Nothing to install for CVE-2026-142748 | exit 0')
            if ($relMissing.Count -gt 0 -and -not $O.IncludeRelated) { Write-Host ('  1. Related updates missing: ' + ((@($relMissing) | ForEach-Object { $_.Kb + ' (' + $_.Cve + ')' }) -join ', ') + '. Add -IncludeRelated to install them.') }
            return 0
        }
        Write-Host 'Plan:'
        $i = 1
        foreach ($p in $plan) { Write-Host ('  ' + $i + '. ' + $p.Kb + '  ' + $p.Cve + '  ' + $p.Why + '  ' + $p.Url); $i++ }
        if (-not $O.Install) {
            Write-Host 'DRY RUN (WhatIf): nothing was installed. To install, run elevated:'
            $cmd = '  powershell -NoProfile -ExecutionPolicy Bypass -File .\Install-NemesisPatches.ps1 -Install'
            if ($O.IncludeRelated) { $cmd = $cmd + ' -IncludeRelated' }
            Write-Host $cmd
            Write-Host '  (Datto: set input variable Install=true; add AllowReboot=true only inside a maintenance window)'
            Write-Host ('VERDICT: Missing updates (' + $plan.Count + ') | exit 4')
            return 4
        }
        if (-not (NIR-IsAdmin)) { Write-Host '[!] -Install needs an elevated session (administrator or SYSTEM).'; Write-Host 'VERDICT: Not installed | exit 3'; return 3 }
        $reboot = $false; $failed = 0
        foreach ($p in $plan) {
            $r = $null
            try {
                $file = $null
                if ($O.SourcePath -and (Test-Path -LiteralPath $O.SourcePath)) { $file = @(Get-ChildItem -LiteralPath $O.SourcePath -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -match ($p.Kb + '.*\.(msu|cab)$') } | Select-Object -First 1) }
                if ($file -and $file.Count -gt 0) { Write-Host ('[i] Installing ' + $p.Kb + ' from ' + $file[0].FullName); $r = NIR-FileInstall $file[0].FullName } else { Write-Host ('[i] Installing ' + $p.Kb + ' through Windows Update/WSUS'); $r = NIR-WuaInstall $p.Kb }
            } catch { $r = @{ Ok = $false; RebootRequired = $false; Message = $_.Exception.Message } }
            Write-Host ('    ' + $p.Kb + ': ' + $(if ($r.Ok) { 'OK' } else { 'FAILED' }) + ' - ' + $r.Message)
            if (-not $r.Ok) { $failed++ }
            if ($r.RebootRequired) { $reboot = $true }
        }
        $installed = @(); try { $installed = @(NIR-GetHotFixIds) } catch { }
        $run.Related.Clear()
        $c2 = NIR-RunCheck 'PatchVerify' 'verify' { NIR-CheckPatch $ctx @{} }
        $st2 = $run.Patch
        foreach ($p in $plan) { Write-Host ('[verify] ' + $p.Kb + ' in Get-HotFix: ' + ($installed -contains $p.Kb)) }
        Write-Host ('[verify] NemesIIS patch state now: ' + $st2.Status + ' - ' + (NIR-Esc $st2.Summary 300))
        if ($st2.RebootPending) { $reboot = $true }
        if ($failed -gt 0) { Write-Host ('VERDICT: ' + $failed + ' update(s) failed | exit 3'); Write-Host '  1. Check C:\Windows\Logs\CBS\CBS.log and WindowsUpdate.log; download the KB from the catalog link and rerun with -SourcePath.'; $code = 3 } elseif ($reboot -or $st2.Status -eq 'PendingRestart' -or $st2.Status -eq 'Unpatched') {
            if ($O.AllowReboot) {
                & (NIR-NativePath (NIR-J $env:windir 'System32' 'shutdown.exe')) /r /t $O.RebootDelaySeconds /c 'NemesIIS patch restart (nemesis-ir-tools)' /d p:2:17
                Write-Host ('[i] Restart scheduled in ' + $O.RebootDelaySeconds + ' s (cancel with: shutdown /a). Rerun this script after the restart to verify.')
            } else { Write-Host '[i] A restart is required to finish. Not restarting (no -AllowReboot).' }
            Write-Host 'VERDICT: Installed, restart pending | exit 4'
            Write-Host '  1. Restart in the next window, then rerun this script (dry run) to confirm the state is Patched.'
            $code = 4
        } else { Write-Host 'VERDICT: Installed and verified | exit 0'; $code = 0 }
    } catch {
        Write-Host ('[!] Unexpected error: ' + $_.Exception.Message)
        Write-Host 'VERDICT: Unknown | exit 3'
        $code = 3
    } finally { try { NIR-CleanupWork } catch { } }
    return $code
}

if ($env:NIR_NO_MAIN -ne '1') {
    $nirBound = @{}
    if ((Test-Path variable:PSBoundParameters) -and $PSBoundParameters) { foreach ($k in $PSBoundParameters.Keys) { $nirBound[$k] = $PSBoundParameters[$k] } }
    $nirCode = @(NIR-PatchMain $nirBound)[-1]
    NIR-Exit $nirCode
}

