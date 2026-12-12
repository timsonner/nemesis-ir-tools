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
#@@INCLUDE common/Core.ps1
#@@INCLUDE common/Access.ps1
#@@INCLUDE common/Report.ps1
#@@INCLUDE common/LogHunt.ps1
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
