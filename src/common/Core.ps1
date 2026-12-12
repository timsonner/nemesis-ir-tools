# ---- Core helpers (shared by every tool; inlined by tools/Build-Standalone.ps1) ----
function NIR-IsTrue {
    param($Value)
    if ($null -eq $Value) { return $false }
    if ($Value -is [bool]) { return $Value }
    if ($Value -is [System.Management.Automation.SwitchParameter]) { return $Value.IsPresent }
    $s = ([string]$Value).Trim().ToLowerInvariant()
    return ($s -eq 'true' -or $s -eq '1' -or $s -eq 'yes' -or $s -eq 'y' -or $s -eq 'on')
}
$script:NirEnvReserved = @('Path', 'WinDir', 'Temp', 'Tmp', 'SystemRoot', 'SystemDrive', 'ProgramData', 'ComputerName', 'UserName', 'OS', 'PSModulePath', 'PathExt')
$script:NirEnvAlias = @{ Path = 'LogPath'; WinDir = 'TargetWinDir' }
function NIR-Opt {
    # Script parameter wins; otherwise fall back to an environment variable of the same name (Datto RMM input variables).
    param([string]$Name, $Current, $Bound, [string]$Kind = 'string')
    # Names that collide with Windows' own variables (Path, WinDir, ...) are never read directly: use the alias
    # (LogPath, TargetWinDir) or the NIR_<Name> form instead, so a stray system variable is never taken as input.
    if ($Bound -and $Bound.ContainsKey($Name)) { return $Current }
    $names = ([System.Collections.Generic.List[string]]::new())
    $names.Add('NIR_' + $Name)
    if ($script:NirEnvAlias.ContainsKey($Name)) { $names.Add($script:NirEnvAlias[$Name]) }
    if ($script:NirEnvReserved -notcontains $Name) { $names.Add($Name) }
    $ev = $null
    foreach ($n in $names) { $ev = [Environment]::GetEnvironmentVariable($n); if (-not [string]::IsNullOrEmpty($ev)) { break } }
    if ([string]::IsNullOrEmpty($ev)) { return $Current }
    switch ($Kind) {
        'bool' { return (NIR-IsTrue $ev) }
        'int' { $n = 0; if ([int]::TryParse($ev, [ref]$n)) { return $n } else { return $Current } }
        'array' { return @($ev -split '[;|]' | ForEach-Object { $_.Trim() } | Where-Object { $_ }) }
        default { return $ev }
    }
}
function NIR-IsWindows {
    if ($PSVersionTable.PSVersion.Major -lt 6) { return $true }
    return [bool]$IsWindows
}
function NIR-IsWow64 {
    return ((NIR-IsWindows) -and [Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess)
}
function NIR-NativePath {
    # 32-bit hosts (some RMM agents) see SysWOW64 when they ask for System32. Sysnative reaches the real one.
    param([string]$Path)
    if (-not $Path) { return $Path }
    if (NIR-IsWow64) {
        $sys32 = Join-Path $env:windir 'System32'
        if ($Path.StartsWith($sys32, [StringComparison]::OrdinalIgnoreCase)) {
            return (Join-Path (Join-Path $env:windir 'Sysnative') $Path.Substring($sys32.Length).TrimStart('\'))
        }
    }
    return $Path
}
function NIR-Relaunch64 {
    # Re-run this script in 64-bit Windows PowerShell when started from a 32-bit host. Returns $null when not relaunched.
    param($Bound)
    if (-not (NIR-IsWow64)) { return $null }
    if (-not $PSCommandPath) { return $null }
    if ($env:NIR_RELAUNCHED -eq '1') { return $null }
    $ps = Join-Path $env:windir 'Sysnative\WindowsPowerShell\v1.0\powershell.exe'
    if (-not (Test-Path -LiteralPath $ps)) { return $null }
    $argList = ([System.Collections.Generic.List[string]]::new())
    foreach ($a in @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $PSCommandPath)) { $argList.Add($a) }
    if ($Bound) {
        foreach ($k in $Bound.Keys) {
            $v = $Bound[$k]
            if ($v -is [System.Management.Automation.SwitchParameter]) { if ($v.IsPresent) { $argList.Add('-' + $k) } ; continue }
            if ($v -is [array]) { $argList.Add('-' + $k); $argList.Add(($v -join ',')); continue }
            $argList.Add('-' + $k); $argList.Add([string]$v)
        }
    }
    $env:NIR_RELAUNCHED = '1'
    Write-Host ('[i] 32-bit PowerShell on 64-bit Windows: relaunching in 64-bit (' + $ps + ')')
    & $ps @argList
    return $LASTEXITCODE
}
function NIR-Exit {
    # Exit with a code when run as a file (Datto, -File). When pasted into a console, do not close the window.
    param([int]$Code)
    if ($PSCommandPath) { exit $Code }
    $global:LASTEXITCODE = $Code
    Write-Host ('[i] Exit code ' + $Code + ' (pasted session: window left open; see $LASTEXITCODE)')
}
function NIR-IsAdmin {
    if (-not (NIR-IsWindows)) { return $false }
    try {
        $id = [Security.Principal.WindowsIdentity]::GetCurrent()
        return (New-Object Security.Principal.WindowsPrincipal $id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch { return $false }
}
function NIR-FullPath {
    # .NET calls ([IO.File], FileStream, DirectoryInfo...) resolve relative paths against the process directory
    # ([Environment]::CurrentDirectory), which does not follow Set-Location/cd. Resolve against PowerShell's current
    # filesystem location instead. Absolute paths come back unchanged; Windows-style rooted paths are left alone on Linux.
    param([string]$Path)
    if ([string]::IsNullOrEmpty($Path)) { return $Path }
    if ($Path -match '^(?:[A-Za-z]:[\\/]|\\\\|//)') { return $Path }
    try {
        $sp = $ExecutionContext.SessionState.Path
        if ($sp.CurrentLocation.Provider.Name -eq 'FileSystem' -or $Path -match '^[A-Za-z][A-Za-z0-9]*:') { return $sp.GetUnresolvedProviderPathFromPSPath($Path) }
        return [IO.Path]::GetFullPath([IO.Path]::Combine($sp.CurrentFileSystemLocation.ProviderPath, $Path))
    } catch { return $Path }
}
function NIR-OpenRead {
    param([string]$Path)
    $Path = NIR-FullPath $Path
    return New-Object System.IO.FileStream($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, ([System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete))
}
function NIR-ReadBytes {
    param([string]$Path, [long]$Max = 52428800)
    $fs = $null
    try {
        $fs = NIR-OpenRead $Path
        $len = [long][Math]::Min($fs.Length, $Max)
        $buf = New-Object byte[] $len
        $off = 0
        while ($off -lt $len) { $n = $fs.Read($buf, $off, [int]($len - $off)); if ($n -le 0) { break }; $off += $n }
        return ,$buf
    } finally { if ($fs) { $fs.Dispose() } }
}
function NIR-Sha256 {
    param([string]$Path)
    $fs = $null
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $fs = NIR-OpenRead $Path
        return ([BitConverter]::ToString($sha.ComputeHash($fs))).Replace('-', '').ToLowerInvariant()
    } catch { return $null } finally { if ($fs) { $fs.Dispose() }; $sha.Dispose() }
}
function NIR-Sha256Bytes {
    param([byte[]]$Bytes)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($sha.ComputeHash($Bytes))).Replace('-', '').ToLowerInvariant() } finally { $sha.Dispose() }
}
function NIR-Fingerprint {
    # Short one-way fingerprint for secrets (machine keys). Never print the secret itself.
    param([string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return $null }
    return (NIR-Sha256Bytes ([Text.Encoding]::UTF8.GetBytes($Text))).Substring(0, 16)
}
function NIR-Esc {
    # ASCII-only, control-free text for consoles and RMM logs.
    param($Text, [int]$Max = 0)
    if ($null -eq $Text) { return '' }
    $sb = New-Object System.Text.StringBuilder
    foreach ($ch in ([string]$Text).ToCharArray()) {
        $c = [int]$ch
        if ($c -ge 32 -and $c -lt 127) { [void]$sb.Append($ch) } elseif ($c -lt 256) { [void]$sb.Append('\x' + $c.ToString('x2')) } else { [void]$sb.Append('\u' + $c.ToString('x4')) }
    }
    $s = $sb.ToString()
    if ($Max -gt 0 -and $s.Length -gt $Max) { $s = $s.Substring(0, $Max) + '...' }
    return $s
}
function NIR-Utf8NoBom { return New-Object System.Text.UTF8Encoding($false) }
function NIR-WriteText {
    param([string]$Path, [string]$Text)
    $Path = NIR-FullPath $Path
    $dir = Split-Path -Parent $Path
    if ($dir -and -not (Test-Path -LiteralPath $dir)) { [void](New-Item -ItemType Directory -Path $dir -Force) }
    [IO.File]::WriteAllText($Path, $Text, (NIR-Utf8NoBom))
}
function NIR-ToJson {
    param($Object, [int]$Depth = 10, [switch]$Compress)
    if ($Compress) { return ($Object | ConvertTo-Json -Depth $Depth -Compress) }
    return ($Object | ConvertTo-Json -Depth $Depth)
}
function NIR-Time {
    param($Date)
    if ($null -eq $Date) { return $null }
    return ([datetime]$Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
}
function NIR-ScriptDir {
    if ($PSScriptRoot) { return $PSScriptRoot }
    return (NIR-FullPath '.')
}
function NIR-LoadIocs {
    # Order: -IocPath / $env:IocPath, iocs\nemesiis-iocs.json beside the script, nemesiis-iocs.json beside the script or in the
    # working directory (a Datto component attachment lands there), then the copy embedded by the standalone build.
    param([string]$IocPath)
    $cands = ([System.Collections.Generic.List[string]]::new())
    if ($IocPath) { $IocPath = NIR-FullPath $IocPath; $cands.Add($IocPath) }
    $sd = NIR-ScriptDir
    $cands.Add((Join-Path $sd 'iocs\nemesiis-iocs.json'))
    $cands.Add((Join-Path (Split-Path -Parent $sd) 'iocs\nemesiis-iocs.json'))
    $cands.Add((Join-Path $sd 'nemesiis-iocs.json'))
    $cands.Add((Join-Path (NIR-FullPath '.') 'nemesiis-iocs.json'))
    foreach ($c in $cands) {
        $p = $c.Replace('\', [IO.Path]::DirectorySeparatorChar)
        if ($p -and (Test-Path -LiteralPath $p)) {
            try {
                $obj = [IO.File]::ReadAllText($p) | ConvertFrom-Json
                return New-Object psobject -Property @{ Data = $obj; Source = $p }
            } catch { Write-Host ('[!] Could not parse IOC file ' + $p + ': ' + $_.Exception.Message) }
        } elseif ($IocPath -and $c -eq $IocPath) { Write-Host ('[!] IOC file not found: ' + $IocPath) }
    }
    $emb = Get-Variable -Name NemesisEmbeddedIoc -Scope Script -ValueOnly -ErrorAction SilentlyContinue
    if ($emb) {
        $gz = New-Object System.IO.Compression.GZipStream((New-Object System.IO.MemoryStream(,[Convert]::FromBase64String(($emb -join '')))), [System.IO.Compression.CompressionMode]::Decompress)
        $rd = New-Object System.IO.StreamReader($gz, [Text.Encoding]::UTF8)
        $json = $rd.ReadToEnd(); $rd.Dispose()
        return New-Object psobject -Property @{ Data = ($json | ConvertFrom-Json); Source = 'embedded' }
    }
    return $null
}
function NIR-Refang {
    param([string]$Value)
    return $Value.Replace('[.]', '.').Replace('hxxps', 'https').Replace('hxxp', 'http')
}
function NIR-NewRegex {
    param([string]$Pattern, [bool]$CaseSensitive = $false)
    $o = [System.Text.RegularExpressions.RegexOptions]::CultureInvariant
    if (-not $CaseSensitive) { $o = $o -bor [System.Text.RegularExpressions.RegexOptions]::IgnoreCase }
    return New-Object System.Text.RegularExpressions.Regex($Pattern, $o)
}
function NIR-ExpandEnv {
    param([string]$Path)
    return [Environment]::ExpandEnvironmentVariables($Path)
}
function NIR-RegOpen {
    # Open HKLM / HKU in the 64-bit view even from a 32-bit host.
    param([string]$Hive, [string]$SubKey)
    try {
        $h = [Microsoft.Win32.RegistryHive]::LocalMachine
        if ($Hive -eq 'HKU') { $h = [Microsoft.Win32.RegistryHive]::Users }
        $view = [Microsoft.Win32.RegistryView]::Default
        if ([Environment]::Is64BitOperatingSystem) { $view = [Microsoft.Win32.RegistryView]::Registry64 }
        $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey($h, $view)
        if (-not $SubKey) { return $base }
        return $base.OpenSubKey($SubKey, $false)
    } catch { return $null }
}
function NIR-OsInfo {
    $o = [ordered]@{ ProductName = $null; Build = 0; UBR = 0; DisplayVersion = $null; Is64 = [Environment]::Is64BitOperatingSystem }
    $k = NIR-RegOpen 'HKLM' 'SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    if ($k) {
        $o.ProductName = $k.GetValue('ProductName'); $o.DisplayVersion = $k.GetValue('DisplayVersion')
        $b = 0; if ([int]::TryParse([string]$k.GetValue('CurrentBuildNumber'), [ref]$b)) { $o.Build = $b }
        $u = $k.GetValue('UBR'); if ($null -ne $u) { $o.UBR = [int]$u }
        $k.Close()
    }
    return New-Object psobject -Property $o
}
