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
#@@INCLUDE common/Core.ps1
#@@INCLUDE common/Access.ps1
#@@INCLUDE common/Report.ps1
#@@INCLUDE common/Patch.ps1
#@@EMBED_IOCS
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
