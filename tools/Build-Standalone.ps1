<#
.SYNOPSIS
  Builds paste-safe, single-file tools in standalone/ from src/tools and src/common.
.DESCRIPTION
  Inlines every "#@@INCLUDE common/<file>.ps1" line, embeds iocs/nemesiis-iocs.json (gzip + base64) at "#@@EMBED_IOCS",
  then rewrites the script so it survives being pasted into a console: no blank lines inside a statement and one blank
  line after every top-level statement. Fails on parse errors, non-ASCII characters, backticks or here-strings.
  Run: pwsh -NoProfile -File tools/Build-Standalone.ps1   (add -Check to verify standalone/ is up to date)
#>
param([switch]$Check)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$src = Join-Path $root 'src'
$out = Join-Path $root 'standalone'
if (-not (Test-Path $out)) { [void](New-Item -ItemType Directory -Path $out) }
$iocBytes = [IO.File]::ReadAllBytes((Join-Path $root 'iocs/nemesiis-iocs.json'))
$ms = New-Object IO.MemoryStream
$gz = New-Object IO.Compression.GZipStream($ms, [IO.Compression.CompressionLevel]::Optimal)
$gz.Write($iocBytes, 0, $iocBytes.Length); $gz.Dispose()
$b64 = [Convert]::ToBase64String($ms.ToArray())
$chunks = New-Object System.Collections.Generic.List[string]
for ($i = 0; $i -lt $b64.Length; $i += 200) { $chunks.Add($b64.Substring($i, [Math]::Min(200, $b64.Length - $i))) }
$embed = '$script:NemesisEmbeddedIoc = @(' + [Environment]::NewLine + (($chunks | ForEach-Object { "'" + $_ + "'" }) -join (',' + [Environment]::NewLine)) + [Environment]::NewLine + ')'
$failed = $false
$stale = $false
foreach ($tool in Get-ChildItem (Join-Path $src 'tools') -Filter *.ps1) {
    $lines = [IO.File]::ReadAllLines($tool.FullName)
    $sb = New-Object System.Text.StringBuilder
    foreach ($l in $lines) {
        if ($l -match '^\s*#@@INCLUDE\s+(\S+)\s*$') {
            $inc = Join-Path $src $Matches[1]
            [void]$sb.AppendLine(('# ---- included from src/' + $Matches[1] + ' ----'))
            foreach ($il in [IO.File]::ReadAllLines($inc)) { [void]$sb.AppendLine($il) }
        } elseif ($l -match '^\s*#@@EMBED_IOCS\s*$') {
            [void]$sb.AppendLine('# Embedded copy of iocs/nemesiis-iocs.json (gzip + base64). An external file wins: see NIR-LoadIocs.')
            [void]$sb.AppendLine($embed)
        } else { [void]$sb.AppendLine($l) }
    }
    $text = $sb.ToString()
    $tokens = $null; $errs = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseInput($text, [ref]$tokens, [ref]$errs)
    if ($errs.Count -gt 0) { Write-Host ('PARSE ERRORS in ' + $tool.Name); $errs | ForEach-Object { Write-Host ('  line ' + $_.Extent.StartLineNumber + ': ' + $_.Message) }; $failed = $true; continue }
    foreach ($t in $tokens) {
        if ($t.Kind -eq 'HereStringExpandable' -or $t.Kind -eq 'HereStringLiteral') { Write-Host ($tool.Name + ': here-string at line ' + $t.Extent.StartLineNumber + ' (not paste safe)'); $failed = $true }
    }
    $bad = [regex]::Matches($text, '[^\x09\x0A\x0D\x20-\x7E]')
    if ($bad.Count -gt 0) { Write-Host ($tool.Name + ': ' + $bad.Count + ' non-ASCII character(s)'); $failed = $true }
    if ($text.Contains([string][char]96)) { Write-Host ($tool.Name + ': backtick found (not RMM/paste safe)'); $failed = $true }
    foreach ($ln in ($text -split "`r?`n")) { if ($ln -match '^\s*(else|elseif|catch|finally)\b') { Write-Host ($tool.Name + ': line starts with ' + $Matches[1] + ': ' + $ln.Trim()); $failed = $true } }
    $outSb = New-Object System.Text.StringBuilder
    $nl = "`r`n"
    $emitClean = {
        param([string]$chunk, [bool]$keepBlank)
        foreach ($cl in ($chunk -split "`r?`n")) { if ($cl.Trim().Length -gt 0) { [void]$outSb.Append($cl.TrimEnd() + $nl) } }
    }
    $pos = 0
    $items = New-Object System.Collections.Generic.List[object]
    if ($ast.ParamBlock) {
        $start = $ast.ParamBlock.Extent.StartOffset
        foreach ($a in $ast.ParamBlock.Attributes) { if ($a.Extent.StartOffset -lt $start) { $start = $a.Extent.StartOffset } }
        $items.Add(@($start, $ast.ParamBlock.Extent.EndOffset))
    }
    foreach ($blk in @($ast.BeginBlock, $ast.ProcessBlock, $ast.EndBlock)) { if ($blk) { foreach ($st in $blk.Statements) { $items.Add(@($st.Extent.StartOffset, $st.Extent.EndOffset)) } } }
    foreach ($it in $items) {
        $gap = $text.Substring($pos, $it[0] - $pos)
        & $emitClean $gap $false
        & $emitClean ($text.Substring($it[0], $it[1] - $it[0])) $false
        [void]$outSb.Append($nl)
        $pos = $it[1]
    }
    & $emitClean ($text.Substring($pos)) $false
    $final = $outSb.ToString()
    $e2 = $null; [void][System.Management.Automation.Language.Parser]::ParseInput($final, [ref]$null, [ref]$e2)
    if ($e2.Count -gt 0) { Write-Host ('PARSE ERRORS after paste-safe rewrite of ' + $tool.Name + ': ' + $e2[0].Message + ' line ' + $e2[0].Extent.StartLineNumber); $failed = $true; continue }
    $dest = Join-Path $out $tool.Name
    if ($Check) {
        $cur = ''; if (Test-Path $dest) { $cur = [IO.File]::ReadAllText($dest) }
        if ($cur -ne $final) { Write-Host ('STALE: standalone/' + $tool.Name); $stale = $true }
    } else {
        [IO.File]::WriteAllText($dest, $final, (New-Object Text.UTF8Encoding($false)))
        Write-Host ('built standalone/' + $tool.Name + ' (' + ($final -split "`n").Count + ' lines)')
    }
}
if ($failed) { exit 1 }
if ($stale) { exit 2 }
exit 0
