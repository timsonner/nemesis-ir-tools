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
