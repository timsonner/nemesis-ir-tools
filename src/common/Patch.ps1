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
