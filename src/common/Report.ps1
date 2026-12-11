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
