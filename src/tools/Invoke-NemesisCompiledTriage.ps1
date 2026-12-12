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
#@@INCLUDE common/Core.ps1
#@@INCLUDE common/Access.ps1
#@@INCLUDE common/Report.ps1
#@@INCLUDE common/LogHunt.ps1
#@@INCLUDE common/Patch.ps1
#@@EMBED_IOCS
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
