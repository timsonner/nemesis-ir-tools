# Pester 5 tests for Invoke-NemesisCompiledTriage (standalone build).
BeforeAll {
    . (Join-Path $PSScriptRoot '_Common.ps1')
    . (Use-NirTool 'Invoke-NemesisCompiledTriage'); $env:NIR_NO_MAIN = $null
    $li = NIR-LoadIocs (Join-Path $RepoRoot 'iocs/nemesiis-iocs.json')
    $script:NirIoc = $li.Data
    $script:NirIdx = NIR-IocIndex $li.Data
    $script:NirNet = @()
    function New-TestRun { $r = NIR-NewRun 'test' '0'; $script:NirArtifacts = [System.Collections.Generic.List[object]]::new(); $r['Artifacts'] = $script:NirArtifacts; return $r }
    function New-TestOpts { param([hashtable]$Over) $o = NIR-TriageOptions @{}; if ($Over) { foreach ($k in $Over.Keys) { $o[$k] = $Over[$k] } }; return $o }
    $script:T = 'Temporary ASP.NET Files/root/1a2b3c4d/5e6f7a8b'
}
Describe '.compiled parsing' {
    It 'parses a valid record' {
        $b = [IO.File]::ReadAllBytes((Join-Path $Samples ('clean/' + $T + '/default.aspx.cdcab7d2.compiled')))
        $r = NIR-ParseCompiled $b
        $r.Ok | Should -BeTrue
        $r.VirtualPath | Should -Be '/default.aspx'
        $r.Assembly | Should -Be 'App_Web_kq1x0dzl'
        $r.ResultType | Should -Be '3'
        @($r.FileDeps) | Should -Contain '/default.aspx'
    }
    It 'handles malformed XML without throwing and still recovers attributes' {
        $b = [IO.File]::ReadAllBytes((Join-Path $Samples ('suspicious/' + $T + '/broken.aspx.1234abcd.compiled')))
        $r = NIR-ParseCompiled $b
        $r.Ok | Should -BeFalse
        $r.Error | Should -Not -BeNullOrEmpty
        $r.VirtualPath | Should -Be '/broken.aspx'
        $r.Assembly | Should -Be 'App_Web_broken'
    }
    It 'handles an empty file' {
        $r = NIR-ParseCompiled ([byte[]]@())
        $r.Ok | Should -BeFalse
        $r.Error | Should -Be 'empty'
    }
    It 'rejects DTDs (no XXE)' {
        $x = '<?xml version="1.0"?><!DOCTYPE p [<!ENTITY e SYSTEM "file:///etc/passwd">]><preserve virtualPath="&e;"/>'
        $r = NIR-ParseCompiled ([Text.Encoding]::UTF8.GetBytes($x))
        $r.Ok | Should -BeFalse
    }
    It 'flags the NemesIIS WinSxS carrier and breakout as compromise' {
        $b = [IO.File]::ReadAllBytes((Join-Path $Samples ('compromised/' + $T + '/default.aspx.0b3e9f11.compiled')))
        $r = NIR-ParseCompiled $b
        $ids = @(NIR-IocMatch $script:NirIdx 'virtualPath' $r.VirtualPath | ForEach-Object { $_.Id })
        $ids | Should -Contain 'vb-directive-breakout'
        $ids | Should -Contain 'winsxs-webadmin-carrier'
    }
}
Describe 'Compiled check' {
    BeforeEach { $script:run = New-TestRun }
    It 'records missing Temporary ASP.NET Files folders as info, not failure' {
        $ctx = NIR-NewContext (New-TestOpts @{ WinDir = (Join-Path $TestDrive 'nowin') })
        $ctx.TempRoots.Add((Join-Path $TestDrive 'does-not-exist'))
        $c = NIR-RunCheck 'Compiled' 'x' { NIR-CheckCompiled $ctx (New-TestOpts) }
        $c.Status | Should -Be 'ok'
        @($run.Findings | Where-Object { $_.Title -like 'No Temporary ASP.NET Files*' }).Count | Should -Be 1
    }
    It 'reports unexpected .txt files with preview, hash and timestamps' {
        $ctx = NIR-NewContext (New-TestOpts @{ WinDir = (Join-Path $TestDrive 'nowin') })
        $ctx.TempRoots.Add((Join-Path $Samples 'suspicious'))
        $null = NIR-RunCheck 'Compiled' 'x' { NIR-CheckCompiled $ctx (New-TestOpts) }
        $row = @($run.Manifest | Where-Object { $_.Type -eq 'unexpected-file' })[0]
        $row.Preview | Should -Match 'operator scratch file'
        $row.Sha256 | Should -Match '^[0-9a-f]{64}$'
        $row.ModifiedUtc | Should -Match 'Z$'
        @($run.Findings | Where-Object { $_.Level -eq 'Suspicious' }).Count | Should -BeGreaterThan 0
    }
    It 'extracts payload evidence from the App_Web assembly (markers, base64)' {
        $ctx = NIR-NewContext (New-TestOpts @{ WinDir = (Join-Path $TestDrive 'nowin') })
        $ctx.TempRoots.Add((Join-Path $Samples 'compromised'))
        $null = NIR-RunCheck 'Compiled' 'x' { NIR-CheckCompiled $ctx (New-TestOpts) }
        $ev = @($run.Manifest | Where-Object { $_.Type -eq 'assembly-evidence' })
        $ev.Count | Should -Be 1
        $ev[0].Base64 | Should -Match 'o_ab12cd'
        $f = @($run.Findings | Where-Object { $_.Title -eq 'Compiled page matches NemesIIS indicators' })[0]
        $f.Level | Should -Be 'Compromise'
        $f.Indicator | Should -Match 'nemesiis-marker'
    }
    It 'handles non-ASCII paths' {
        $ctx = NIR-NewContext (New-TestOpts @{ WinDir = (Join-Path $TestDrive 'nowin') })
        $ctx.TempRoots.Add((Join-Path $Samples 'unicode'))
        $c = NIR-RunCheck 'Compiled' 'x' { NIR-CheckCompiled $ctx (New-TestOpts) }
        $c.Status | Should -Be 'ok'
        $row = @($run.Manifest | Where-Object { $_.Type -eq 'compiled' })[0]
        $row.File | Should -Match 'caf'
        $row.VirtualPath | Should -Be '/caf\xe9/men\xfc.aspx'
        $row.AssemblySha256 | Should -Match '^[0-9a-f]{64}$'
    }
    It 'applies the size cap to huge files and marks the run incomplete' {
        $root = Join-Path $TestDrive 'huge'
        $d = Join-Path $root 'Temporary ASP.NET Files/root/a/b'
        New-Item -ItemType Directory -Path $d -Force | Out-Null
        foreach ($n in @('big.aspx.11111111.compiled', 'big.bin')) { $fs = [IO.File]::Create((Join-Path $d $n)); $fs.SetLength(3MB); $fs.Dispose() }
        $ctx = NIR-NewContext (New-TestOpts @{ WinDir = (Join-Path $TestDrive 'nowin') })
        $ctx.TempRoots.Add($root)
        $c = NIR-RunCheck 'Compiled' 'x' { NIR-CheckCompiled $ctx (New-TestOpts @{ MaxFileMB = 1 }) }
        $c.Status | Should -Be 'partial'
        $c.Reason | Should -Match 'size cap'
        @($run.Findings | Where-Object { $_.Indicator -eq 'oversized-compiled' }).Count | Should -Be 1
        (@($run.Manifest | Where-Object { $_.File -like '*big.bin' })[0]).Sha256 | Should -Match 'not hashed'
    }
}
Describe 'Graceful failure' {
    BeforeEach { $script:run = New-TestRun }
    It 'records a throwing check as failed and keeps going' {
        $c = NIR-RunCheck 'Boom' 'x' { throw 'kaboom' }
        $c.Status | Should -Be 'failed'
        $c.Reason | Should -Match 'kaboom'
        $c2 = NIR-RunCheck 'Next' 'x' { 1 }
        $c2.Status | Should -Be 'ok'
    }
    It 'records NIR-Skip as skipped with the reason' {
        $c = NIR-RunCheck 'S' 'x' { NIR-Skip 'not on Windows' }
        $c.Status | Should -Be 'skipped'
        $c.Reason | Should -Be 'not on Windows'
    }
    It 'main still emits a verdict when a check blows up' {
        Mock NIR-CheckFiles { throw 'unexpected' }
        $code = NIR-TriageMain @{ ScanRoot = @((Join-Path $Samples 'clean')); Checks = @('Compiled', 'Files'); OutputDir = (Join-Path $TestDrive 'o1'); WinDir = (Join-Path $TestDrive 'nowin') } 6>$null
        @($code)[-1] | Should -Be 3
        $j = Get-Content (Get-ChildItem (Join-Path $TestDrive 'o1') -Filter *.json | Where-Object { $_.Name -notlike '*manifest*' })[0].FullName -Raw | ConvertFrom-Json
        $j.Verdict | Should -Be 'Incomplete coverage'
        @($j.Checks | Where-Object { $_.Name -eq 'Files' })[0].Status | Should -Be 'failed'
        (Get-Content (Get-ChildItem (Join-Path $TestDrive 'o1') -Filter *.md)[0].FullName -Raw) | Should -Match 'check could not run: unexpected'
    }
}
Describe 'Verdict logic' {
    BeforeEach { $script:run = New-TestRun }
    It 'clean -> No evidence (0)' { $null = NIR-RunCheck 'A' 'x' { 1 }; NIR-ComputeVerdict $run | Should -Be 'No evidence'; $run.ExitCode | Should -Be 0 }
    It 'suspicious -> 1' { $null = NIR-AddFinding 'Suspicious' 't' 'd' $null $null @() $null; NIR-ComputeVerdict $run | Should -Be 'Suspicious'; $run.ExitCode | Should -Be 1 }
    It 'compromise beats everything -> 2' { $null = NIR-AddFinding 'Suspicious' 't' 'd' $null $null @() $null; $null = NIR-AddFinding 'Compromise' 't' 'd' $null $null @() $null; $null = NIR-RunCheck 'A' 'x' { NIR-Skip 'x' }; NIR-ComputeVerdict $run | Should -Be 'Confirmed compromise'; $run.ExitCode | Should -Be 2 }
    It 'skipped checks -> Incomplete coverage (3)' { $null = NIR-RunCheck 'A' 'x' { NIR-Skip 'no logs' }; NIR-ComputeVerdict $run | Should -Be 'Incomplete coverage'; $run.ExitCode | Should -Be 3; @($run.Incomplete)[0] | Should -Match 'check could not run: no logs' }
    It 'unpatched with no evidence -> 4' { $run.Patch = @{ Status = 'Unpatched' }; $null = NIR-RunCheck 'A' 'x' { 1 }; NIR-ComputeVerdict $run | Should -Be 'No evidence'; $run.ExitCode | Should -Be 4 }
    It 'info findings alone stay clean' { $null = NIR-AddFinding 'Info' 't' 'd' $null $null @() $null; NIR-ComputeVerdict $run | Should -Be 'No evidence' }
    It 'next steps are numbered and mention memory capture on compromise' {
        $null = NIR-AddFinding 'Compromise' 't' 'd' $null $null @() $null; $null = NIR-ComputeVerdict $run; $s = NIR-NextSteps $run
        ($s -join ' ') | Should -Match 'Capture memory first'
        (NIR-RenderMarkdown $run) | Should -Match '(?m)^1\. Treat this host as compromised'
    }
}
Describe 'Fixture runs and exit codes (child process, as a .ps1 file)' {
    It 'clean fixture exits 0' { $r = Invoke-NirScript 'Invoke-NemesisCompiledTriage' @('-ScanRoot', (Join-Path $Samples 'clean'), '-Checks', 'Compiled', '-OutputDir', (Join-Path $TestDrive 'c'), '-WinDir', (Join-Path $TestDrive 'nowin')); $r.Code | Should -Be 0; $r.Out | Should -Match 'VERDICT: No evidence' }
    It 'suspicious fixture exits 1' { $r = Invoke-NirScript 'Invoke-NemesisCompiledTriage' @('-ScanRoot', (Join-Path $Samples 'suspicious'), '-Checks', 'Compiled', '-OutputDir', (Join-Path $TestDrive 's'), '-WinDir', (Join-Path $TestDrive 'nowin')); $r.Code | Should -Be 1; $r.Out | Should -Match 'VERDICT: Suspicious' }
    It 'compromised fixture exits 2' { $r = Invoke-NirScript 'Invoke-NemesisCompiledTriage' @('-ScanRoot', (Join-Path $Samples 'compromised'), '-Checks', 'Compiled', '-OutputDir', (Join-Path $TestDrive 'x'), '-WinDir', (Join-Path $TestDrive 'nowin')); $r.Code | Should -Be 2; $r.Out | Should -Match 'VERDICT: Confirmed compromise' }
    It 'all checks on a non-Windows box exit 3 with coverage notes' { $r = Invoke-NirScript 'Invoke-NemesisCompiledTriage' @('-ScanRoot', (Join-Path $Samples 'clean'), '-OutputDir', (Join-Path $TestDrive 'a'), '-WinDir', (Join-Path $TestDrive 'nowin')); if ($IsWindows) { Set-ItResult -Skipped -Because 'Windows host has real checks' } else { $r.Code | Should -Be 3; $r.Out | Should -Match '\[COVERAGE\] Patch: check could not run' } }
    It 'writes JSON, Markdown, HTML and manifest CSV' {
        $od = Join-Path $TestDrive 'rep'
        $null = Invoke-NirScript 'Invoke-NemesisCompiledTriage' @('-ScanRoot', (Join-Path $Samples 'compromised'), '-Checks', 'Compiled', '-OutputDir', $od, '-WinDir', (Join-Path $TestDrive 'nowin'), '-CollectEvidence')
        @(Get-ChildItem $od -Filter *.json).Count | Should -BeGreaterOrEqual 2
        @(Get-ChildItem $od -Filter *.md).Count | Should -Be 1
        @(Get-ChildItem $od -Filter *.html).Count | Should -Be 1
        @(Get-ChildItem $od -Filter *_manifest.csv).Count | Should -Be 1
        @(Get-ChildItem $od -Filter *.zip).Count | Should -Be 1
    }
}
Describe 'Datto environment variables vs parameters' {
    AfterEach { foreach ($n in 'Days', 'CollectEvidence', 'ScanRoot', 'UdfSlot', 'Checks') { [Environment]::SetEnvironmentVariable($n, $null) } }
    It 'uses the environment variable when the parameter is not bound' { $env:Days = '7'; (NIR-TriageOptions @{}).Days | Should -Be 7 }
    It 'parameter wins over the environment variable' { $env:Days = '7'; (NIR-TriageOptions @{ Days = 3 }).Days | Should -Be 3 }
    It 'parses Datto booleans and lists' { $env:CollectEvidence = 'true'; $env:ScanRoot = 'D:\a;E:\b'; $o = NIR-TriageOptions @{}; $o.CollectEvidence | Should -BeTrue; @($o.ScanRoot) | Should -Be @('D:\a', 'E:\b') }
    It 'never reads system variables such as PATH or WINDIR as inputs' {
        NIR-Opt 'Path' $null @{} 'array' | Should -BeNullOrEmpty
        $env:LogPath = 'D:\logs'; try { @(NIR-Opt 'Path' $null @{} 'array') | Should -Be @('D:\logs') } finally { $env:LogPath = $null }
        $env:NIR_Days = '9'; try { NIR-Opt 'Days' 45 @{} 'int' | Should -Be 9 } finally { $env:NIR_Days = $null }
    }
    It 'falls back to defaults on junk' { $env:Days = 'abc'; (NIR-TriageOptions @{}).Days | Should -Be 45 }
    It 'env vars drive a child run (Datto style)' { $r = Invoke-NirScript 'Invoke-NemesisCompiledTriage' @() @{ ScanRoot = (Join-Path $Samples 'compromised'); Checks = 'Compiled'; OutputDir = (Join-Path $TestDrive 'env'); TargetWinDir = (Join-Path $TestDrive 'nowin') }; $r.Code | Should -Be 2 }
}
Describe 'IOC loading' {
    It 'falls back to the embedded IOCs when the IOC file is missing' {
        # Run from an empty folder so the repo's iocs/ directory is not found next to the script.
        Mock NIR-ScriptDir { $TestDrive }
        Push-Location $TestDrive
        try { $li = NIR-LoadIocs (Join-Path $TestDrive 'missing.json') 6>$null } finally { Pop-Location }
        $li.Source | Should -Be 'embedded'
        @($li.Data.strings).Count | Should -BeGreaterThan 10
    }
    It 'standalone run in an empty folder reports embedded IOCs' {
        $d = Join-Path $TestDrive 'lonely'; New-Item -ItemType Directory $d | Out-Null
        Copy-Item (Join-Path $Standalone 'Invoke-NemesisCompiledTriage.ps1') $d
        Push-Location $d
        try { $out = & $Pwsh -NoProfile -File (Join-Path $d 'Invoke-NemesisCompiledTriage.ps1') -ScanRoot (Join-Path $Samples 'compromised') -Checks Compiled -OutputDir (Join-Path $d 'o') -IocPath (Join-Path $d 'nope.json') -WinDir (Join-Path $d 'nowin') 2>&1 | Out-String; $code = $LASTEXITCODE } finally { Pop-Location }
        $code | Should -Be 2
        (Get-Content (Get-ChildItem (Join-Path $d 'o') -Filter *.md)[0].FullName -Raw) | Should -Match 'IOCs: embedded'
    }
}
Describe 'Machine keys never leak' {
    It 'shows location, algorithm and fingerprint but never the value' {
        $od = Join-Path $TestDrive 'mk'
        $r = Invoke-NirScript 'Invoke-NemesisCompiledTriage' @('-ScanRoot', (Join-Path $Samples 'config'), '-Checks', 'MachineKeys', '-OutputDir', $od, '-WinDir', (Join-Path $TestDrive 'nowin'), '-CollectEvidence')
        $all = $r.Out + (Get-ChildItem $od -File -Recurse | Where-Object { $_.Extension -ne '.zip' } | ForEach-Object { Get-Content $_.FullName -Raw }) -join ''
        $cfg = Get-Content (Join-Path $Samples 'config/site/web.config') -Raw
        $vk = [regex]::Match($cfg, 'validationKey="([^"]+)"').Groups[1].Value
        $dk = [regex]::Match($cfg, 'decryptionKey="([^"]+)"').Groups[1].Value
        for ($i = 0; $i + 16 -le $vk.Length; $i += 8) { $all.Contains($vk.Substring($i, 16)) | Should -BeFalse }
        for ($i = 0; $i + 16 -le $dk.Length; $i += 8) { $all.Contains($dk.Substring($i, 16)) | Should -BeFalse }
        $all | Should -Match 'fingerprint sha256:[0-9a-f]{16}'
        $all | Should -Match 'HMACSHA256'
    }
}
Describe 'Windows behaviour with mocks' {
    BeforeEach { $script:run = New-TestRun }
    It 'patch check: unpatched System.Web on Server 2022 -> Unpatched, related KBs evaluated' {
        $win = Join-Path $TestDrive 'win'
        $fw = Join-Path $win 'Microsoft.NET/Framework64/v4.0.30319'
        New-Item -ItemType Directory $fw -Force | Out-Null; Set-Content (Join-Path $fw 'System.Web.dll') 'x'
        Mock NIR-IsWindows { $true }
        Mock NIR-OsInfo { [pscustomobject]@{ ProductName = 'Windows Server 2022'; Build = 20348; UBR = 5866; DisplayVersion = ''; Is64 = $true } }
        Mock NIR-FileVersion { [Version]'4.8.4800.0' }
        Mock NIR-GetHotFixIds { @('KB5000001') }
        Mock NIR-RegTest { $true }
        Mock NIR-RegValues { $null }
        $ctx = NIR-NewContext (New-TestOpts @{ WinDir = $win })
        $c = NIR-RunCheck 'Patch' 'x' { NIR-CheckPatch $ctx (New-TestOpts) }
        $c.Status | Should -Be 'ok'
        $run.Patch.Status | Should -Be 'Unpatched'
        (@($run.Related | Where-Object { $_.Cve -eq 'CVE-2026-105519' })[0]).Status | Should -Be 'Missing'
        (@($run.Related | Where-Object { $_.Cve -eq 'CVE-2026-105519' })[0]).Kb | Should -Be 'KB5143584'
    }
    It 'patch check: Get-HotFix failure without admin is partial with an elevation hint' {
        Mock NIR-IsWindows { $true }; Mock NIR-IsAdmin { $false }
        Mock NIR-OsInfo { [pscustomobject]@{ ProductName = 'x'; Build = 20348; UBR = 6016; DisplayVersion = ''; Is64 = $true } }
        Mock Get-HotFix { throw (New-Object UnauthorizedAccessException('Access is denied')) }
        Mock NIR-RegTest { $false }; Mock NIR-RegValues { $null }
        $ctx = NIR-NewContext (New-TestOpts @{ WinDir = (Join-Path $TestDrive 'none') })
        $c = NIR-RunCheck 'Patch' 'x' { NIR-CheckPatch $ctx (New-TestOpts) }
        $c.Status | Should -Be 'partial'
        $c.Reason | Should -Match 'needs elevation'
    }
    It 'privilege report notes missing elevation' {
        Mock NIR-IsWindows { $true }; Mock NIR-IsAdmin { $false }; Mock NIR-IsSystem { $false }
        $p = NIR-PrivilegeReport @('EventLogs (Security log)')
        $p.IsAdmin | Should -BeFalse
        ($run.Notes -join ' ') | Should -Match 'Not elevated'
    }
    It 'missing Sysmon log is a note, not a coverage gap; Security access denied is partial' {
        Mock NIR-IsWindows { $true }; Mock NIR-IsAdmin { $false }
        Mock NIR-WevtutilExport { throw 'wevtutil epl failed (5): Access is denied.' }
        Mock NIR-GetWinEventSafe {
            if ($Filter.LogName -eq 'Microsoft-Windows-Sysmon/Operational') { throw 'There is not an event log on the localhost computer that matches "Microsoft-Windows-Sysmon/Operational".' }
            if ($Filter.LogName -eq 'Security') { throw (New-Object UnauthorizedAccessException('Attempted to perform an unauthorized operation.')) }
            if ($Filter.LogName -eq 'Application') { return @(New-NirFakeEvent 1316 'Event code: 4009 Viewstate verification failed. Reason: The viewstate supplied failed integrity check.') }
            throw 'No events were found that match the specified selection criteria.'
        }
        $ctx = NIR-NewContext (New-TestOpts @{ WinDir = (Join-Path $TestDrive 'none') })
        $c = NIR-RunCheck 'EventLogs' 'x' { NIR-CheckEventLogs $ctx (New-TestOpts) }
        $c.Status | Should -Be 'partial'
        $c.Reason | Should -Match 'Security log access denied'
        $c.Reason | Should -Match 'needs elevation'
        $c.Reason | Should -Not -Match 'Sysmon'
        ($run.Notes -join ' ') | Should -Match 'Sysmon is not installed'
        @($run.Findings | Where-Object { $_.Indicator -eq 'viewstate-failure' }).Count | Should -Be 1
    }
    It 'flags w3wp spawning cmd.exe from Security 4688' {
        Mock NIR-IsWindows { $true }
        Mock NIR-GetWinEventSafe {
            if ($Filter.LogName -eq 'Security') { return @(New-NirFakeEvent 4688 ("New Process Name:`tC:\Windows\System32\cmd.exe`r`nCreator Process Name:`tC:\Windows\System32\inetsrv\w3wp.exe`r`nProcess Command Line:`tcmd /c whoami") 'Microsoft-Windows-Security-Auditing') }
            throw 'No events were found that match the specified selection criteria.'
        }
        $ctx = NIR-NewContext (New-TestOpts @{ WinDir = (Join-Path $TestDrive 'none') })
        $null = NIR-RunCheck 'EventLogs' 'x' { NIR-CheckEventLogs $ctx (New-TestOpts) }
        @($run.Findings | Where-Object { $_.Indicator -eq 'proc:w3wp-child-shell' }).Count | Should -Be 1
    }
    It 'missing IIS logs skip the IIS log check with a reason' {
        $ctx = NIR-NewContext (New-TestOpts @{ WinDir = (Join-Path $TestDrive 'none') })
        $ctx.IisInstalled = $true
        $c = NIR-RunCheck 'IisLogs' 'x' { NIR-CheckIisLogs $ctx (New-TestOpts) }
        $c.Status | Should -Be 'skipped'
        $c.Reason | Should -Match 'no IIS or HTTPERR log folders found'
    }
    It 'IIS logs given by -LogPath are hunted and exploit clients become suspicious' {
        $ctx = NIR-NewContext (New-TestOpts @{ WinDir = (Join-Path $TestDrive 'none') })
        $c = NIR-RunCheck 'IisLogs' 'x' { NIR-CheckIisLogs $ctx (New-TestOpts @{ LogPath = @((Join-Path $Samples 'logs/w3c_lab.log')); Days = 100000 }) }
        $c.Status | Should -Be 'ok'
        @($run.Findings | Where-Object { $_.Level -eq 'Suspicious' -and $_.Title -like '*192.0.2.10*' }).Count | Should -Be 1
    }
}
Describe '32-bit host' {
    It 'maps System32 to Sysnative under WOW64' {
        Mock NIR-IsWow64 { $true }
        $old = $env:windir; $env:windir = [string]$TestDrive
        try {
            $sep = [IO.Path]::DirectorySeparatorChar
            $in = (Join-Path $TestDrive 'System32') + $sep + 'inetsrv' + $sep + 'config' + $sep + 'applicationHost.config'
            $want = (Join-Path $TestDrive 'Sysnative') + $sep + 'inetsrv' + $sep + 'config' + $sep + 'applicationHost.config'
            NIR-NativePath $in | Should -Be $want
        } finally { $env:windir = $old }
    }
    It 'does not relaunch when 64-bit PowerShell is unavailable and records a 32-bit note' {
        Mock NIR-IsWow64 { $true }
        $old = $env:windir; $env:windir = [string]$TestDrive
        try { NIR-Relaunch64 @{} | Should -BeNullOrEmpty } finally { $env:windir = $old }
        $script:run = NIR-NewRun 't' '0'
        Mock NIR-IsWindows { $true }; Mock NIR-IsAdmin { $true }
        $null = NIR-PrivilegeReport @()
        ($run.Notes -join ' ') | Should -Match '32-bit PowerShell'
    }
}
