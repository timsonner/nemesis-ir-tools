<#
.SYNOPSIS
  NemesIIS (CVE-2026-142748) external exposure check: does ASP.NET Framework on IIS answer at these URLs? Port of offseq/nemesiis-check nemesiis_exposure.py.
.DESCRIPTION
  Run from any machine against your own servers. Non-intrusive: six benign GETs per target (plus up to three same-host redirects); exploit-shaped
  paths are refused, also in redirects. TLS is not verified. A positive result means "affected platform present"; only the host check
  (Invoke-NemesisCompiledTriage.ps1 / Install-NemesisPatches.ps1) can see patch level. This is the only tool here that uses the network.
  Verdicts: LIKELY_EXPOSED, POSSIBLE_ASPNET, ASPNET_CORE, IIS_ONLY, NOT_DETECTED, UNREACHABLE, TLS_LEGACY_UNSUPPORTED, ERROR.
  Exit: 1 any LIKELY_EXPOSED/POSSIBLE_ASPNET, else 3 any ERROR/TLS_LEGACY_UNSUPPORTED, else 0. Targets run one at a time (no worker pool).
  Original: https://github.com/offseq/nemesiis-check/blob/main/nemesiis_exposure.py (MIT, Copyright (c) 2026 OffSeq).
.EXAMPLE
  .\Test-NemesisExposure.ps1 https://www.example.com http://198.51.100.7:8080/app/
.EXAMPLE
  .\Test-NemesisExposure.ps1 -File targets.txt -OutDir results -Resolve intranet.example.com:443:192.0.2.10
#>
param(
    [Parameter(Position = 0, ValueFromRemainingArguments = $true)][string[]]$Target,
    [string]$File,
    [string]$OutDir = 'evidence/scan',
    [double]$Timeout = 10,
    [switch]$Jsonl,
    [string[]]$Resolve
)
#@@INCLUDE common/Core.ps1
#@@INCLUDE common/Report.ps1
$script:XUA = 'Mozilla/5.0 (compatible; exposure-check)'
$script:XIISOS = @{ '7.5' = '2008 R2'; '8.0' = '2012'; '8.5' = '2012 R2'; '10.0' = '2016/2019/2022/2025' }
$script:XYSOD = [regex]::new("Server Error in '[^']*' Application|System\.Web\.HttpException|ASP\.NET is configured|Version Information:\s*Microsoft \.NET Framework|potentially dangerous Request\.Path", 'IgnoreCase')
$script:XWEBFORMS = [regex]::new('name="__VIEWSTATE|name="__EVENTVALIDATION|/(?:Web|Script)Resource\.axd\?d=', 'IgnoreCase')
$script:XFWCOOKIE = [regex]::new('(?:^|[\s,])(ASP\.NET_SessionId|\.ASPXAUTH|\.ASPXANONYMOUS|__AntiXsrfToken)=', 'IgnoreCase')
$script:XEXPLOITY = [regex]::new("['" + [char]34 + "\u2018-\u201f\uff02\uff07\x00-\x1f\x7f-\x9f\u2028\u2029\\]|%u|winsxs|(?:^|/)\.+(?:/|$)|/\([a-z]\(", 'IgnoreCase')
$script:XBODYMAX = 262144
function X-Now { return (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss+00:00') }
function X-Clean { param([string]$S) return [regex]::Replace([string]$S, '[\x00-\x1f\x7f-\x9f]', { param($m) '\x' + ([int][char]$m.Value).ToString('x2') }) }
function X-IsIp { param([string]$H) $ip = $null; return [Net.IPAddress]::TryParse($H, [ref]$ip) }
function X-Hostname {
    param([string]$H)
    $idn = New-Object Globalization.IdnMapping
    $h = $H
    try { $h = $idn.GetAscii($H.TrimEnd('.')) } catch { }
    $h = $h.ToLowerInvariant()
    if (-not ((X-IsIp $h) -or $h -match '^[a-z0-9_-]+(?:\.[a-z0-9_-]+)*\.?$')) { throw ('invalid host: ' + $H) }
    return $h
}
function X-Quote {
    # urllib.parse.quote(s, safe=printable ASCII 33..126): percent-encode spaces, controls and non-ASCII as UTF-8.
    param([string]$S)
    $sb = New-Object Text.StringBuilder
    foreach ($b in [Text.Encoding]::UTF8.GetBytes($S)) { if ($b -ge 33 -and $b -le 126) { [void]$sb.Append([char]$b) } else { [void]$sb.Append('%' + $b.ToString('X2')) } }
    return $sb.ToString()
}
function X-Endpoint {
    param([string]$Url, $ResolveMap)
    if ($Url -match '[\x00-\x20\x7f-\x9f\\]') { throw ('control character, space or backslash in URL: ' + (X-Clean $Url)) }
    if ($Url -notmatch '://') { if ($Url -match '^[^/]*:443(?:/|$)') { $Url = 'https://' + $Url } else { $Url = 'http://' + $Url } }
    $u = $null
    if (-not [Uri]::TryCreate($Url, [UriKind]::Absolute, [ref]$u)) { throw ('unsupported URL: ' + $Url) }
    if (@('http', 'https') -notcontains $u.Scheme -or -not $u.Host) { throw ('unsupported URL: ' + $Url) }
    $m = [regex]::Match($Url, '^[a-zA-Z]+://[^/?#]*([^?#]*)(?:\?([^#]*))?')
    $rawPath = $m.Groups[1].Value; $rawQuery = $m.Groups[2].Value
    foreach ($x in @($rawPath, $rawQuery, [Uri]::UnescapeDataString($rawPath), [Uri]::UnescapeDataString($rawQuery))) { if ($script:XEXPLOITY.IsMatch($x)) { throw ('refused path shape: ' + (X-Clean $Url)) } }
    $h = (X-Hostname ($u.Host.Trim('[', ']'))).TrimEnd('.')
    $defPort = 80; if ($u.Scheme -eq 'https') { $defPort = 443 }
    $port = $u.Port; if ($port -le 0) { $port = $defPort }
    $hh = $h; if ($h.Contains(':')) { $hh = '[' + $h + ']' }
    if ($port -ne $defPort) { $hh = $hh + ':' + $port }
    if (-not $rawPath) { $rawPath = '/' }
    $path = X-Quote $rawPath
    $last = $path.Substring($path.LastIndexOf('/') + 1)
    $prefix = $path
    if ($last) { if ($last.Contains('.')) { $prefix = $path.Substring(0, $path.Length - $last.Length) } else { $prefix = $path + '/' } }
    $connect = $h
    if ($ResolveMap.ContainsKey($h + '|' + $port)) { $connect = $ResolveMap[$h + '|' + $port] } elseif ($ResolveMap.ContainsKey($h + '|')) { $connect = $ResolveMap[$h + '|'] }
    $sni = $h; if (X-IsIp $h) { $sni = $null }
    $full = $path; if ($rawQuery) { $full = $path + '?' + (X-Quote $rawQuery) }
    return @{ scheme = $u.Scheme; host = $h; port = $port; hosthdr = $hh; prefix = $prefix; sni = $sni; connect = $connect; path = $full }
}
function X-ReadResponse {
    # Minimal HTTP/1.1 response reader: status line, headers, body (Content-Length, chunked or until close), capped at BODY_MAX.
    param([IO.Stream]$S, [int]$TimeoutMs)
    $buf = New-Object IO.MemoryStream
    $one = New-Object byte[] 65536
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $hdrEnd = -1
    $truncated = $false
    while ($true) {
        if ($sw.ElapsedMilliseconds -gt (2 * $TimeoutMs)) { $truncated = $true; break }
        $n = 0
        try { $n = $S.Read($one, 0, $one.Length) } catch { $truncated = $true; break }
        if ($n -le 0) { break }
        $buf.Write($one, 0, $n)
        if ($hdrEnd -lt 0) {
            $txt = [Text.Encoding]::GetEncoding(28591).GetString($buf.ToArray())
            $hdrEnd = $txt.IndexOf(([string][char]13 + [char]10 + [char]13 + [char]10))
        }
        if ($buf.Length -ge ($script:XBODYMAX + 65536)) { $truncated = $true; break }
    }
    $all = $buf.ToArray()
    $l1 = [Text.Encoding]::GetEncoding(28591).GetString($all)
    $he = $l1.IndexOf(([string][char]13 + [char]10 + [char]13 + [char]10))
    if ($he -lt 0) { throw 'no complete HTTP response header received' }
    $lines = $l1.Substring(0, $he).Split([string[]]@(([string][char]13 + [char]10)), [StringSplitOptions]::None)
    $sm = [regex]::Match($lines[0], '^HTTP/(\d)\.(\d)\s+(\d{3})\s*(.*)$')
    if (-not $sm.Success) { throw ('bad status line: ' + (X-Clean $lines[0])) }
    $headers = [Collections.Generic.List[object]]::new()
    for ($i = 1; $i -lt $lines.Count; $i++) { $ix = $lines[$i].IndexOf(':'); if ($ix -gt 0) { $headers.Add(@($lines[$i].Substring(0, $ix).Trim(), $lines[$i].Substring($ix + 1).Trim())) } }
    $body = New-Object byte[] 0
    $start = $he + 4
    if ($start -lt $all.Length) { $body = New-Object byte[] ($all.Length - $start); [Array]::Copy($all, $start, $body, 0, $body.Length) }
    $te = (@($headers | Where-Object { $_[0] -ieq 'transfer-encoding' } | ForEach-Object { $_[1] }) -join ',')
    if ($te -match 'chunked') {
        $out = New-Object IO.MemoryStream; $p = 0
        while ($p -lt $body.Length) {
            $e = -1; for ($j = $p; $j + 1 -lt $body.Length; $j++) { if ($body[$j] -eq 13 -and $body[$j + 1] -eq 10) { $e = $j; break } }
            if ($e -lt 0) { $truncated = $true; break }
            $szs = ([Text.Encoding]::ASCII.GetString($body, $p, $e - $p) -split ';')[0].Trim()
            $sz = 0; try { $sz = [Convert]::ToInt32($szs, 16) } catch { $truncated = $true; break }
            if ($sz -eq 0) { break }
            $p = $e + 2
            $take = [Math]::Min($sz, $body.Length - $p); $out.Write($body, $p, $take)
            if ($take -lt $sz) { $truncated = $true; break }
            $p = $p + $sz + 2
        }
        $body = $out.ToArray()
    } else {
        $cl = @($headers | Where-Object { $_[0] -ieq 'content-length' } | ForEach-Object { $_[1] } | Select-Object -First 1)
        if ($cl.Count -gt 0) { $n = 0; if ([int]::TryParse([string]$cl[0], [ref]$n) -and $n -lt $body.Length) { $b2 = New-Object byte[] $n; [Array]::Copy($body, 0, $b2, 0, $n); $body = $b2 } }
    }
    if ($body.Length -gt $script:XBODYMAX) { $b2 = New-Object byte[] $script:XBODYMAX; [Array]::Copy($body, 0, $b2, 0, $script:XBODYMAX); $body = $b2; $truncated = $true }
    return @{ VMajor = [int]$sm.Groups[1].Value; VMinor = [int]$sm.Groups[2].Value; Status = [int]$sm.Groups[3].Value; Reason = $sm.Groups[4].Value; Headers = $headers; Body = $body; Truncated = $truncated }
}
function X-HGet { param($P, [string]$Name) if (-not $P.Contains('headers')) { return '' } return ((@($P.headers | Where-Object { $_[0] -ieq $Name } | ForEach-Object { $_[1] })) -join ', ') }
function X-Fetch {
    param($Ep, [string]$Path, [double]$TimeoutS)
    $tms = [int]($TimeoutS * 1000)
    $hdrs = @(@('Host', $Ep.hosthdr), @('User-Agent', $script:XUA), @('Accept', '*/*'), @('Connection', 'close'))
    $ip = $Ep.connect; if ($ip.Contains(':')) { $ip = '[' + $ip + ']' }
    $p = [ordered]@{ ts = (X-Now); url = ($Ep.scheme + '://' + $Ep.hosthdr + $Path); connect = ($ip + ':' + $Ep.port); raw_request = ('GET ' + $Path + ' HTTP/1.1' + $script:NirCrLf + (($hdrs | ForEach-Object { $_[0] + ': ' + $_[1] + $script:NirCrLf }) -join '')) }
    $tcp = New-Object Net.Sockets.TcpClient
    try {
        try {
            $ar = $tcp.BeginConnect($Ep.connect, $Ep.port, $null, $null)
            if (-not $ar.AsyncWaitHandle.WaitOne($tms)) { throw (New-Object TimeoutException('timed out')) }
            $tcp.EndConnect($ar)
        } catch { $p.Remove('raw_request'); $p['error'] = [string]$_.Exception.GetBaseException().Message; $p['connect_failed'] = $true; return $p }
        $tcp.ReceiveTimeout = $tms; $tcp.SendTimeout = $tms
        $s = $tcp.GetStream()
        if ($Ep.scheme -eq 'https') {
            try {
                $cb = [Net.Security.RemoteCertificateValidationCallback] { param($a, $b, $c, $d) return $true }
                $ssl = New-Object Net.Security.SslStream($s, $false, $cb)
                $prot = [Security.Authentication.SslProtocols]::Tls12
                foreach ($n in @('Tls', 'Tls11', 'Tls13')) { try { $prot = $prot -bor [Security.Authentication.SslProtocols]$n } catch { } }
                $sniName = $Ep.sni; if (-not $sniName) { $sniName = $Ep.host }
                $ssl.AuthenticateAsClient($sniName, $null, $prot, $false)
                $certSha = ''
                try { $certSha = (NIR-Sha256Bytes $ssl.RemoteCertificate.GetRawCertData()) } catch { }
                $p['tls'] = [ordered]@{ version = [string]$ssl.SslProtocol; cipher = [string]$ssl.CipherAlgorithm; cert_sha256 = $certSha }
                $s = $ssl
            } catch {
                $p.Remove('raw_request'); $msg = [string]$_.Exception.GetBaseException().Message
                $p['error'] = $msg; $p['connect_failed'] = $true; $p['tls_legacy'] = [bool]($msg -match 'protocol|cipher|algorithm|handshake')
                return $p
            }
        }
        $req = [Text.Encoding]::ASCII.GetBytes($p.raw_request + $script:NirCrLf)
        $s.Write($req, 0, $req.Length); $s.Flush()
        $r = X-ReadResponse $s $tms
    } catch { $p['error'] = [string]$_.Exception.GetBaseException().Message; return $p } finally { $tcp.Close() }
    $raw = $r.Body
    $data = $raw
    $ce = (X-HGet @{ headers = $r.Headers } 'content-encoding').ToLowerInvariant()
    if (@('gzip', 'x-gzip', 'deflate') -contains $ce) {
        try {
            $ms = New-Object IO.MemoryStream(, $raw)
            if ($raw.Length -gt 1 -and $raw[0] -eq 0x1f -and $raw[1] -eq 0x8b) { $z = New-Object IO.Compression.GZipStream($ms, [IO.Compression.CompressionMode]::Decompress) } else { if ($raw.Length -gt 2 -and ($raw[0] -band 0x0f) -eq 8) { [void]$ms.Seek(2, 'Begin') }; $z = New-Object IO.Compression.DeflateStream($ms, [IO.Compression.CompressionMode]::Decompress) }
            $o2 = New-Object IO.MemoryStream; $z.CopyTo($o2); $data = $o2.ToArray()
        } catch { $data = $raw }
    }
    $ct = X-HGet @{ headers = $r.Headers } 'content-type'
    $cs = [regex]::Match($ct, 'charset=([\w-]+)')
    $body = $null
    try { $enc = [Text.Encoding]::UTF8; if ($cs.Success) { $enc = [Text.Encoding]::GetEncoding($cs.Groups[1].Value) }; $body = (New-Object Text.UTF8Encoding($false, $true)).GetString($data); if ($cs.Success -and $cs.Groups[1].Value -notmatch '^utf-?8$') { $body = $enc.GetString($data) } } catch { $body = [Text.Encoding]::GetEncoding(28591).GetString($data) }
    $p['truncated'] = $r.Truncated
    $p['status'] = $r.Status; $p['reason'] = $r.Reason; $p['headers'] = @($r.Headers | ForEach-Object { , @($_[0], $_[1]) })
    $p['body'] = $body.Substring(0, [Math]::Min(65536, $body.Length)); $p['body_bytes'] = $raw.Length; $p['body_sha256'] = (NIR-Sha256Bytes $raw); $p['ts_response'] = (X-Now)
    $p['raw_response'] = 'HTTP/' + $r.VMajor + '.' + $r.VMinor + ' ' + $r.Status + ' ' + $r.Reason + $script:NirCrLf + (($r.Headers | ForEach-Object { $_[0] + ': ' + $_[1] + $script:NirCrLf }) -join '') + $script:NirCrLf + $body.Substring(0, [Math]::Min(4000, $body.Length))
    return $p
}
function X-Check {
    param([string]$TargetUrl, [double]$TimeoutS, $ResolveMap)
    $ep = X-Endpoint $TargetUrl $ResolveMap
    $rnd = [Guid]::NewGuid().ToString('N').Substring(0, 12)
    $probes = [ordered]@{}; $strong = [Collections.Generic.HashSet[string]]::new(); $weak = [Collections.Generic.HashSet[string]]::new()
    $url = $ep.scheme + '://' + $ep.hosthdr + $ep.path
    $p = X-Fetch $ep $ep.path $TimeoutS
    $probes['root'] = $p
    for ($hop = 1; $hop -le 3; $hop++) {
        $loc = X-HGet $p 'location'
        $stt = 0; if ($p.Contains('status')) { $stt = $p.status }
        if (@(301, 302, 303, 307, 308) -notcontains $stt -or -not $loc) { break }
        try { $url = (New-Object Uri((New-Object Uri($url)), $loc)).AbsoluteUri; $nxt = X-Endpoint $url $ResolveMap } catch { [void]$weak.Add('redirect-invalid:' + (X-Clean $loc)); break }
        if ($nxt.host -ne $ep.host) { [void]$weak.Add('redirect-offhost:' + $nxt.hosthdr); break }
        [void]$weak.Add('redirect:' + $url)
        $p = X-Fetch $nxt $nxt.path $TimeoutS
        $probes['root' + $hop] = $p
        if ($p.Contains('connect_failed')) { break }
        $ep = $nxt
    }
    $base = $ep.prefix
    foreach ($pair in @(@('aspx', ($rnd + '.aspx')), @('webresource', 'WebResource.axd'), @('trace', 'trace.axd'), @('badchar', ($rnd + ':')), @('control', $rnd))) {
        if ($probes['root'].Contains('connect_failed')) { $probes[$pair[0]] = [ordered]@{} } else { $probes[$pair[0]] = X-Fetch $ep ($base + $pair[1]) $TimeoutS }
    }
    foreach ($key in @($probes.Keys)) {
        $p = $probes[$key]
        if (-not $p.Contains('status')) { continue }
        $server = X-HGet $p 'server'; $loc = X-HGet $p 'location'
        $m = [regex]::Match($server, 'Microsoft-IIS/([\d.]+)'); if ($m.Success) { [void]$weak.Add('iis:' + $m.Groups[1].Value) }
        if ($server.StartsWith('Microsoft-HTTPAPI')) { if ($p.body.Contains('Invalid Hostname')) { [void]$weak.Add('httpapi:invalid-hostname') } else { [void]$weak.Add('httpapi') } }
        if ((X-HGet $p 'x-powered-by').ToLowerInvariant().Contains('asp.net')) { [void]$weak.Add('x-powered-by:asp.net') }
        if ($server.ToLowerInvariant().Contains('kestrel') -or (X-HGet $p 'set-cookie').Contains('.AspNetCore.')) { [void]$weak.Add('aspnetcore') }
        foreach ($h in @('x-aspnet-version', 'x-aspnetmvc-version')) { $v = X-HGet $p $h; if ($v) { [void]$strong.Add($h + ':' + (X-Clean $v)) } }
        if ($script:XYSOD.IsMatch($p.body)) { [void]$strong.Add('aspnet-error-page:' + $key) }
        if ($loc.Contains('aspxerrorpath=')) { [void]$strong.Add('aspxerrorpath-redirect:' + $key) }
        foreach ($cm in $script:XFWCOOKIE.Matches((X-HGet $p 'set-cookie'))) { [void]$strong.Add('cookie:' + $cm.Groups[1].Value) }
        if ($key.StartsWith('root') -and $script:XWEBFORMS.IsMatch($p.body)) { [void]$strong.Add('webforms-markup') }
    }
    $t = $probes['trace']; $b = $probes['badchar']; $c = $probes['control']
    if ($t.Contains('status') -and $t.status -eq 403 -and $t.body.ToLowerInvariant().Contains('trace error')) { [void]$strong.Add('trace.axd-handler') }
    if ($b.Contains('status') -and $b.status -eq 400 -and $c.Contains('status') -and $c.status -ne 400 -and -not (X-HGet $b 'server').StartsWith('Microsoft-HTTPAPI')) { [void]$strong.Add('request-validation:400/' + $c.status) }
    $iis = $null; foreach ($s in $weak) { if ($s.StartsWith('iis:')) { $iis = $s.Split(':')[1]; break } }
    $iisHint = [bool]$iis; foreach ($s in $weak) { if ($s.StartsWith('httpapi') -or $s.StartsWith('x-powered-by')) { $iisHint = $true } }
    $onlyRv = ($strong.Count -gt 0 -and @($strong | Where-Object { -not $_.StartsWith('request-validation') }).Count -eq 0)
    $tls = @($probes.Keys | Where-Object { $probes[$_].Contains('tls_legacy') -and $probes[$_].tls_legacy })
    foreach ($k in $tls) { [void]$weak.Add('tls-legacy:' + $k) }
    $any = @($probes.Keys | Where-Object { $probes[$_].Contains('status') }).Count -gt 0
    $verdict = 'NOT_DETECTED'
    if ($onlyRv -and -not $iisHint) { $verdict = 'POSSIBLE_ASPNET' } elseif ($strong.Count -gt 0) { $verdict = 'LIKELY_EXPOSED' } elseif ($tls.Count -gt 0) { $verdict = 'TLS_LEGACY_UNSUPPORTED' } elseif (-not $any) { $verdict = 'UNREACHABLE' } elseif ($weak.Contains('aspnetcore')) { $verdict = 'ASPNET_CORE' } elseif ($iisHint) { $verdict = 'IIS_ONLY' }
    $sig = [string[]]@($strong); [Array]::Sort($sig, [StringComparer]::Ordinal)
    $hin = [string[]]@($weak); [Array]::Sort($hin, [StringComparer]::Ordinal)
    $ws = $null; if ($iis -and $script:XIISOS.ContainsKey($iis)) { $ws = $script:XIISOS[$iis] }
    $kept = [ordered]@{}; foreach ($k in $probes.Keys) { if ($probes[$k].Count -gt 0) { $kept[$k] = $probes[$k] } }
    $res = [ordered]@{ target = $TargetUrl; effective_base = ($ep.scheme + '://' + $ep.hosthdr + $base); ts = (X-Now); verdict = $verdict; iis_version = $iis; windows_server = $ws; signals = @($sig); hints = @($hin); probes = $kept }
    if ($verdict -eq 'TLS_LEGACY_UNSUPPORTED') { $tp = $probes[$tls[0]]; $res['error'] = $tp.url + ': ' + $tp.error + ' (local .NET ' + [Environment]::Version + ')' } elseif ($verdict -eq 'UNREACHABLE') { $res['error'] = $probes['root'].error }
    return $res
}
function X-Main {
    param($Bound)
    Set-StrictMode -Version 2
    try {
        if ($null -eq $Bound) { $Bound = @{} }
        $spec = [ordered]@{ Target = 'array'; File = 'string'; OutDir = 'string'; Timeout = 'string'; Jsonl = 'bool'; Resolve = 'array' }
        $O = @{}
        foreach ($k in $spec.Keys) { $cur = $null; if ($Bound.ContainsKey($k)) { $cur = $Bound[$k] } elseif ($k -eq 'OutDir') { $cur = 'evidence/scan' } elseif ($k -eq 'Timeout') { $cur = 10 }; $O[$k] = NIR-Opt $k $cur $Bound $spec[$k] }
        $O.OutDir = NIR-FullPath ([string]$O.OutDir)
        if ($O.File) { $O.File = NIR-FullPath ([string]$O.File) }
        $targets = [Collections.Generic.List[string]]::new()
        foreach ($t in @($O.Target | Where-Object { $_ })) { $targets.Add([string]$t) }
        if ($O.File) { foreach ($l in [IO.File]::ReadAllLines($O.File)) { $s = $l.Trim().TrimStart([char]0xFEFF); if ($s -and -not $s.StartsWith('#')) { $targets.Add($s) } } }
        if ($targets.Count -eq 0) { [Console]::Error.WriteLine('error: no targets'); return 2 }
        $to = [double]$O.Timeout
        if ($to -le 0) { [Console]::Error.WriteLine('error: timeout must be > 0'); return 2 }
        $rmap = @{}
        foreach ($r in @($O.Resolve | Where-Object { $_ })) {
            $m = [regex]::Match($r, '^([^:\[\]]+):(?:(\d{1,5}):)?(\[[^\]]+\]|[^:]+)$')
            $ok = $m.Success -and (X-IsIp ($m.Groups[3].Value.Trim('[', ']'))) -and ($m.Groups[3].Value.Contains(':') -eq $m.Groups[3].Value.StartsWith('['))
            if (-not $ok) { [Console]::Error.WriteLine('error: -Resolve ' + $r + ': expected HOST:ADDR or HOST:PORT:ADDR, IPv6 as [ADDR]'); return 2 }
            $rmap[((X-Hostname $m.Groups[1].Value).TrimEnd('.') + '|' + $m.Groups[2].Value)] = $m.Groups[3].Value.Trim('[', ']')
        }
        if (-not (Test-Path -LiteralPath $O.OutDir)) { [void](New-Item -ItemType Directory -Path $O.OutDir -Force) }
        $stamp = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmss') + 'Z_' + [Guid]::NewGuid().ToString('N').Substring(0, 6)
        $rows = [Collections.Generic.List[object]]::new()
        $verdicts = [Collections.Generic.List[string]]::new()
        foreach ($t in $targets) {
            try { $res = X-Check $t $to $rmap } catch { $res = [ordered]@{ target = $t; ts = (X-Now); verdict = 'ERROR'; error = [string]$_.Exception.Message; iis_version = $null; windows_server = $null; signals = @(); hints = @(); probes = [ordered]@{} } }
            $name = (($res.ts -replace '[-:]', '').Substring(0, 15)) + 'Z_' + (([regex]::Replace($t, '[^A-Za-z0-9.-]+', '_')).Trim('_') | ForEach-Object { $_.Substring(0, [Math]::Min(80, $_.Length)) }) + '_' + [Guid]::NewGuid().ToString('N').Substring(0, 6)
            $basep = NIR-J $O.OutDir $name
            $http = New-Object Text.StringBuilder
            foreach ($k in $res.probes.Keys) { $p = $res.probes[$k]; [void]$http.Append('### ' + $p.ts + ' [' + $k + '] ' + $p.url + $(if ($p.Contains('connect')) { ' (connect ' + $p.connect + ')' } else { '' }) + [char]10 + $(if ($p.Contains('raw_request')) { $p.raw_request } else { '' }) + [char]10 + $(if ($p.Contains('raw_response')) { $p.raw_response } elseif ($p.Contains('error')) { $p.error } else { '' }) + [char]10 + [char]10) }
            NIR-WriteText ($basep + '.http.txt') $http.ToString()
            NIR-WriteText ($basep + '.json') (NIR-ToJson $res 8)
            $err = ''; if ($res.Contains('error')) { $err = [string]$res.error }
            $row = [ordered]@{ ts = $res.ts; target = (X-Clean $t); verdict = $res.verdict; iis_version = [string]$res.iis_version; windows_server = [string]$res.windows_server; signals = (@($res.signals) -join ','); hints = (@($res.hints) -join ','); error = $err; evidence = ($name + '.json') }
            $rows.Add($row); $verdicts.Add($res.verdict)
            if ($O.Jsonl) { Write-Output (NIR-ToJson $row 3 -Compress) } else { $iv = 'None'; if ($row.iis_version) { $iv = $row.iis_version }; $wsv = 'None'; if ($row.windows_server) { $wsv = $row.windows_server }; $sg = '-'; if ($row.signals) { $sg = $row.signals }; $hn = '-'; if ($row.hints) { $hn = $row.hints }; Write-Host ($row.ts + '  ' + $row.verdict.PadRight(22) + ' ' + $row.target + '  IIS=' + $iv + ' (' + $wsv + ')  signals=' + $sg + '  hints=' + $hn + $(if ($err) { '  ' + (X-Clean $err) } else { '' })) }
        }
        NIR-WriteText (NIR-J $O.OutDir ('index_' + $stamp + '.csv')) (NIR-ToCsv $rows)
        $code = 0
        if ($verdicts.Contains('LIKELY_EXPOSED') -or $verdicts.Contains('POSSIBLE_ASPNET')) { $code = 1 } elseif ($verdicts.Contains('ERROR') -or $verdicts.Contains('TLS_LEGACY_UNSUPPORTED')) { $code = 3 }
        $v = 'No exposure detected'; if ($code -eq 1) { $v = 'ASP.NET Framework exposed' } elseif ($code -eq 3) { $v = 'Incomplete coverage' }
        [Console]::Error.WriteLine('VERDICT: ' + $v + ' | exit ' + $code)
        if ($code -eq 1) { [Console]::Error.WriteLine('  1. Run Invoke-NemesisCompiledTriage.ps1 and Install-NemesisPatches.ps1 on each LIKELY_EXPOSED host: this scan cannot see patch level.') }
        if ($code -eq 3) { [Console]::Error.WriteLine('  1. Some targets errored or need legacy TLS; rescan them from another machine.') }
        return $code
    } catch { [Console]::Error.WriteLine('error: ' + $_.Exception.Message); [Console]::Error.WriteLine('VERDICT: Incomplete coverage | exit 3'); return 3 }
}
if ($env:NIR_NO_MAIN -ne '1') {
    $nirBound = @{}
    if ((Test-Path variable:PSBoundParameters) -and $PSBoundParameters) { foreach ($k in $PSBoundParameters.Keys) { $nirBound[$k] = $PSBoundParameters[$k] } }
    $nirCode = @(X-Main $nirBound)[-1]
    NIR-Exit $nirCode
}
