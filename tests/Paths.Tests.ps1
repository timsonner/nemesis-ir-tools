# Regression: relative paths must resolve against PowerShell's location ($PWD), not the .NET process directory
# ([Environment]::CurrentDirectory), which does not follow cd/Set-Location. Reported with
# Test-NemesisExposure.ps1 default -OutDir evidence/scan: "Could not find a part of the path".
BeforeAll {
    . (Join-Path $PSScriptRoot '_Common.ps1')
    . (Use-NirTool 'Invoke-NemesisCompiledTriage'); $env:NIR_NO_MAIN = $null
    function Enter-Mismatch {
        # PowerShell location = B, .NET process directory = A (as after cd in an interactive pwsh session)
        $script:dirA = Join-Path $TestDrive ('procdir-' + [Guid]::NewGuid().ToString('N').Substring(0, 6))
        $script:dirB = Join-Path $TestDrive ('psloc-' + [Guid]::NewGuid().ToString('N').Substring(0, 6))
        New-Item -ItemType Directory $dirA, $dirB -Force | Out-Null
        $script:savedProc = [Environment]::CurrentDirectory
        Push-Location $dirB
        [Environment]::CurrentDirectory = $dirA
    }
    function Exit-Mismatch { Pop-Location; [Environment]::CurrentDirectory = $script:savedProc }
}
Describe 'Relative paths follow PowerShell location' {
    BeforeEach { Enter-Mismatch }
    AfterEach { Exit-Mismatch }
    It 'the test really has the two directories out of step' {
        (Get-Location).Path | Should -Be $dirB
        [Environment]::CurrentDirectory | Should -Be $dirA
    }
    It 'NIR-FullPath resolves against $PWD' {
        NIR-FullPath (Join-Path 'evidence' 'scan') | Should -Be (Join-Path (Join-Path $dirB 'evidence') 'scan')
    }
    It 'NIR-FullPath leaves absolute and Windows-rooted paths alone' {
        NIR-FullPath $dirA | Should -Be $dirA
        NIR-FullPath 'C:\inetpub\logs' | Should -Be 'C:\inetpub\logs'
        NIR-FullPath '\\server\share\x.log' | Should -Be '\\server\share\x.log'
        NIR-FullPath '' | Should -Be ''
    }
    It 'NIR-FullPath uses the filesystem location when the current location is not a folder' {
        Push-Location Env:
        try { NIR-FullPath 'x.txt' | Should -Be (Join-Path $dirB 'x.txt') } finally { Pop-Location }
    }
    It 'NIR-WriteText writes a relative path under $PWD and creates missing folders' {
        NIR-WriteText (Join-Path (Join-Path 'evidence' 'scan') 'a.txt') 'hello'
        Test-Path (Join-Path $dirB 'evidence/scan/a.txt') | Should -BeTrue
        Test-Path (Join-Path $dirA 'evidence') | Should -BeFalse
    }
    It 'reading helpers open relative paths under $PWD' {
        Set-Content -Path (Join-Path $dirB 'r.log') -Value 'abc' -NoNewline
        $s = NIR-OpenRead 'r.log'; try { $s.Length | Should -Be 3 } finally { $s.Dispose() }
        $s = NIR-TryOpenLive 'r.log'; try { $s.Length | Should -Be 3 } finally { $s.Dispose() }
        NIR-Sha256 'r.log' | Should -Be (Get-FileHash (Join-Path $dirB 'r.log') -Algorithm SHA256).Hash.ToLowerInvariant()
        $script:NirArtifacts = [System.Collections.Generic.List[object]]::new()
        Mock NIR-TryOpenLive { throw (New-Object System.IO.IOException('locked', -2147024864)) }
        $c = NIR-CopyToWork 'r.log'
        try { (Get-Content -Raw $c.Path) | Should -Be 'abc' } finally { NIR-CleanupWork }
    }
    It 'triage options resolve relative folders' {
        $o = NIR-TriageOptions @{ OutputDir = 'out'; ScanRoot = @('sites'); IocPath = 'i.json' }
        $o.OutputDir | Should -Be (Join-Path $dirB 'out')
        @($o.ScanRoot) | Should -Be @((Join-Path $dirB 'sites'))
        $o.IocPath | Should -Be (Join-Path $dirB 'i.json')
    }
    It 'IOC file given as a relative path is found' {
        Copy-Item (Join-Path $RepoRoot 'iocs/nemesiis-iocs.json') (Join-Path $dirB 'mine.json')
        (NIR-LoadIocs 'mine.json').Source | Should -Be (Join-Path $dirB 'mine.json')
    }
}
Describe 'Scripts run after cd (child pwsh, reported bug)' {
    BeforeEach { Enter-Mismatch }
    AfterEach { Exit-Mismatch }
    It 'Test-NemesisExposure writes its default evidence/scan output under the folder you cd to' {
        # The child starts in dirA (process directory), then cd's to dirB, exactly like an interactive session.
        $cmd = "Set-Location -LiteralPath '" + $dirB + "'; & '" + (Join-Path $Standalone 'Test-NemesisExposure.ps1') + "' http://127.0.0.1:9 -Timeout 2; exit `$LASTEXITCODE"
        Push-Location $dirA
        try { $out = & $Pwsh -NoProfile -NonInteractive -Command $cmd 2>&1 | Out-String } finally { Pop-Location }
        $out | Should -Not -Match 'Could not find a part of the path'
        $out | Should -Match 'UNREACHABLE'
        @(Get-ChildItem (Join-Path $dirB 'evidence/scan') -File).Count | Should -BeGreaterThan 1
        Test-Path (Join-Path $dirA 'evidence') | Should -BeFalse
    }
    It 'Test-NemesisExposure reads a relative -File target list after cd' {
        Set-Content (Join-Path $dirB 'targets.txt') 'http://127.0.0.1:9'
        $cmd = "Set-Location -LiteralPath '" + $dirB + "'; & '" + (Join-Path $Standalone 'Test-NemesisExposure.ps1') + "' -File targets.txt -OutDir scan -Timeout 2; exit `$LASTEXITCODE"
        Push-Location $dirA
        try { $out = & $Pwsh -NoProfile -NonInteractive -Command $cmd 2>&1 | Out-String } finally { Pop-Location }
        $out | Should -Match 'UNREACHABLE'
        Test-Path (Join-Path $dirB 'scan') | Should -BeTrue
    }
    It 'Invoke-NemesisLogHunt writes a relative -Output after cd' {
        Copy-Item (Join-Path $Samples 'logs/w3c_lab.log') $dirB
        $cmd = "Set-Location -LiteralPath '" + $dirB + "'; & '" + (Join-Path $Standalone 'Invoke-NemesisLogHunt.ps1') + "' w3c_lab.log -Output hits.jsonl; exit `$LASTEXITCODE"
        Push-Location $dirA
        try { $null = & $Pwsh -NoProfile -NonInteractive -Command $cmd 2>&1 } finally { Pop-Location }
        (Get-Item (Join-Path $dirB 'hits.jsonl')).Length | Should -BeGreaterThan 0
    }
    It 'Invoke-NemesisCompiledTriage writes a relative -OutputDir after cd' {
        $cmd = "Set-Location -LiteralPath '" + $dirB + "'; & '" + (Join-Path $Standalone 'Invoke-NemesisCompiledTriage.ps1') + "' -ScanRoot '" + (Join-Path $Samples 'compromised') + "' -Checks Compiled -OutputDir out -CollectEvidence -WinDir nowin; exit `$LASTEXITCODE"
        Push-Location $dirA
        try { $out = & $Pwsh -NoProfile -NonInteractive -Command $cmd 2>&1 | Out-String } finally { Pop-Location }
        $out | Should -Match 'VERDICT: Confirmed compromise'
        @(Get-ChildItem (Join-Path $dirB 'out') -Filter 'nemesis-triage_*.json').Count | Should -BeGreaterThan 0
        @(Get-ChildItem (Join-Path $dirB 'out') -Filter 'nemesis-evidence_*.zip').Count | Should -Be 1
        Test-Path (Join-Path $dirA 'out') | Should -BeFalse
    }
}
