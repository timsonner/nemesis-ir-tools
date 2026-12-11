# Shared test setup. Dot-source inside BeforeAll. Loads a standalone tool without running its main block.
$script:RepoRoot = Split-Path -Parent $PSScriptRoot
$script:Samples = Join-Path $script:RepoRoot 'samples'
$script:Standalone = Join-Path $script:RepoRoot 'standalone'
$script:Pwsh = (Get-Process -Id $PID).Path
function Use-NirTool {
    # Returns the standalone path and suppresses its main block. Use: . (Use-NirTool 'Name'); $env:NIR_NO_MAIN = $null
    # (dot-sourcing must happen in the caller's scope, not inside a helper function)
    param([string]$Name)
    $env:NIR_NO_MAIN = '1'
    return (Join-Path $script:Standalone ($Name + '.ps1'))
}
# Windows-only cmdlets do not exist on Linux/macOS; Pester can only mock commands that exist.
if (-not (Get-Command Get-HotFix -ErrorAction SilentlyContinue)) { function global:Get-HotFix { param([string]$Id) throw 'Get-HotFix stub: not available on this OS' } }
if (-not (Get-Command Get-WinEvent -ErrorAction SilentlyContinue)) { function global:Get-WinEvent { param([hashtable]$FilterHashtable, [int]$MaxEvents, [string]$Path) throw 'Get-WinEvent stub: not available on this OS' } }
function New-NirFakeEvent {
    param([int]$Id, [string]$Message, [string]$Provider = 'ASP.NET 4.0.30319.0')
    return [pscustomobject]@{ Id = $Id; Message = $Message; ProviderName = $Provider; TimeCreated = (Get-Date) }
}
function Invoke-NirScript {
    # Runs a standalone script in a child pwsh as a file. Returns @{ Code; Out }.
    param([string]$Name, [string[]]$Arguments, [hashtable]$Env)
    $saved = @{}
    if ($Env) { foreach ($k in $Env.Keys) { $saved[$k] = [Environment]::GetEnvironmentVariable($k); [Environment]::SetEnvironmentVariable($k, $Env[$k]) } }
    try {
        $out = & $script:Pwsh -NoProfile -NonInteractive -File (Join-Path $script:Standalone ($Name + '.ps1')) @Arguments 2>&1 | Out-String
        return @{ Code = $LASTEXITCODE; Out = $out }
    } finally { if ($Env) { foreach ($k in $Env.Keys) { [Environment]::SetEnvironmentVariable($k, $saved[$k]) } } }
}
