# Builds standalone/ then runs every Pester 5 test. Usage: pwsh -NoProfile -File tests/Run-Tests.ps1
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
& (Get-Process -Id $PID).Path -NoProfile -File (Join-Path $root 'tools/Build-Standalone.ps1')
if ($LASTEXITCODE -ne 0) { throw 'build failed' }
Import-Module Pester -MinimumVersion 5.5 -MaximumVersion 5.99 -ErrorAction Stop
$cfg = New-PesterConfiguration
$cfg.Run.Path = $PSScriptRoot
$cfg.Run.Exit = $true
$cfg.Output.Verbosity = 'Detailed'
$cfg.TestResult.Enabled = $true
$cfg.TestResult.OutputPath = (Join-Path $root 'tests/testResults.xml')
Invoke-Pester -Configuration $cfg
