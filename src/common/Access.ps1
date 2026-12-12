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
