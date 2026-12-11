# Install-NemesisPatches: dry run by default, never reboots without -AllowReboot, plan logic.
BeforeAll {
    . (Join-Path $PSScriptRoot '_Common.ps1')
    . (Use-NirTool 'Install-NemesisPatches'); $env:NIR_NO_MAIN = $null
    $script:win = Join-Path $TestDrive 'win'
    New-Item -ItemType Directory (Join-Path $win 'Microsoft.NET/Framework64/v4.0.30319') -Force | Out-Null
    Set-Content (Join-Path $win 'Microsoft.NET/Framework64/v4.0.30319/System.Web.dll') 'x'
    function Set-WinMocks {
        param([string]$Version = '4.8.4800.0', [string[]]$Kbs = @(), [bool]$Admin = $false)
        Mock NIR-IsWindows { $true }
        Mock NIR-IsAdmin { $Admin }.GetNewClosure()
        Mock NIR-OsInfo { [pscustomobject]@{ ProductName = 'Windows Server 2022'; Build = 20348; UBR = 5866; DisplayVersion = ''; Is64 = $true } }
        Mock NIR-FileVersion { [Version]$Version }.GetNewClosure()
        Mock NIR-GetHotFixIds { $Kbs }.GetNewClosure()
        Mock NIR-RegTest { $false }
        Mock NIR-RegValues { $null }
        Mock NIR-NewContext { @{ Offline = $false; Live = $true; WinDir = $script:win; SystemDrive = $null; ProgramData = $null; IisInstalled = $null; EvtxPath = @() } }
        Mock NIR-WuaInstall { @{ Ok = $true; RebootRequired = $true; Message = 'mock' } }
        Mock NIR-FileInstall { @{ Ok = $true; RebootRequired = $false; Message = 'mock' } }
    }
}
Describe 'Install-NemesisPatches defaults' {
    It 'defaults to a dry run: lists missing KBs, installs nothing, exit 4' {
        Set-WinMocks
        $out = NIR-PatchMain @{} 6>&1 | Out-String
        $code = @(NIR-PatchMain @{} 6>$null)[-1]
        $code | Should -Be 4
        $out | Should -Match 'DRY RUN'
        $out | Should -Match 'KB5137287'
        Should -Invoke NIR-WuaInstall -Times 0
        Should -Invoke NIR-FileInstall -Times 0
    }
    It '-WhatIf wins over -Install' {
        Set-WinMocks -Admin $true
        $code = @(NIR-PatchMain @{ Install = $true; WhatIf = $true } 6>$null)[-1]
        $code | Should -Be 4
        Should -Invoke NIR-WuaInstall -Times 0
    }
    It 'Datto env Install=false keeps the dry run' {
        Set-WinMocks -Admin $true
        $env:Install = 'false'
        try { @(NIR-PatchMain @{} 6>$null)[-1] | Should -Be 4 } finally { $env:Install = $null }
        Should -Invoke NIR-WuaInstall -Times 0
    }
    It '-Install without elevation refuses (exit 3) and installs nothing' {
        Set-WinMocks -Admin $false
        @(NIR-PatchMain @{ Install = $true } 6>$null)[-1] | Should -Be 3
        Should -Invoke NIR-WuaInstall -Times 0
    }
    It '-Install installs, does not reboot without -AllowReboot, exits 4 (restart pending)' {
        Set-WinMocks -Admin $true
        $out = NIR-PatchMain @{ Install = $true } 6>&1 | Out-String
        $out | Should -Match 'Not restarting'
        $out | Should -Match 'VERDICT: Installed, restart pending \| exit 4'
        Should -Invoke NIR-WuaInstall -Times 1 -ParameterFilter { $Kb -eq 'KB5137287' }
    }
    It 'uses a local package from -SourcePath when present' {
        Set-WinMocks -Admin $true
        $src = Join-Path $TestDrive 'pkgs'; New-Item -ItemType Directory $src -Force | Out-Null
        Set-Content (Join-Path $src 'windows10.0-kb5137287-x64-ndp48.msu') 'x'
        $null = NIR-PatchMain @{ Install = $true; SourcePath = $src } 6>$null
        Should -Invoke NIR-FileInstall -Times 1
        Should -Invoke NIR-WuaInstall -Times 0
    }
    It 'patched host: nothing to install, exit 0' {
        Set-WinMocks -Version '4.8.4813.0'
        @(NIR-PatchMain @{} 6>$null)[-1] | Should -Be 0
    }
    It '-IncludeRelated adds the OOB IIS update and drops the superseded CU' {
        Set-WinMocks
        $out = NIR-PatchMain @{ IncludeRelated = $true } 6>&1 | Out-String
        $out | Should -Match 'KB5143584'
        $out | Should -Not -Match '  \d\. KB5133464'
    }
    It 'not on Windows: exit 3 with a reason (no exception)' {
        Mock NIR-IsWindows { $false }
        @(NIR-PatchMain @{} 6>$null)[-1] | Should -Be 3
    }
    It 'child run on this box ends with a verdict line' {
        $r = Invoke-NirScript 'Install-NemesisPatches' @()
        if ($IsWindows) { Set-ItResult -Skipped -Because 'real Windows host'; return }
        $r.Code | Should -Be 3
        $r.Out | Should -Match 'VERDICT:'
    }
}
