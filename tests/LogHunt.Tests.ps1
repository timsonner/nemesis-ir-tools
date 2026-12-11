# Parity of the PowerShell IIS log hunt with hunt_iis_logs.py (golden outputs generated from the Python tool).
BeforeDiscovery {
    $script:Cases = @(Get-ChildItem (Join-Path (Split-Path -Parent $PSScriptRoot) 'samples/logs/upstream') -File | ForEach-Object {
        $a = @()
        if ($_.Name -eq 'frontdoor.jsonl') { $a = @('-JsonField', 'properties.requestUri', '-JsonClient', 'properties.clientIp') }
        if ($_.Name -eq 'cloudflare.jsonl') { $a = @('-JsonField', 'ClientRequestURI', '-JsonClient', 'ClientIP') }
        @{ Name = $_.Name; Extra = $a }
    })
}
BeforeAll { . (Join-Path $PSScriptRoot '_Common.ps1') }
Describe 'hunt_iis_logs.py parity' {
    It 'matches the Python output byte for byte on <Name>' -TestCases $Cases {
        param($Name, $Extra)
        $dir = Join-Path $Samples 'logs/upstream'
        Push-Location $dir
        try {
            $outFile = Join-Path $TestDrive ($Name + '.out')
            $errFile = Join-Path $TestDrive ($Name + '.err')
            $p = Start-Process -FilePath $Pwsh -ArgumentList (@('-NoProfile', '-File', (Join-Path $Standalone 'Invoke-NemesisLogHunt.ps1'), $Name, '-NoVerdict') + $Extra) -RedirectStandardOutput $outFile -RedirectStandardError $errFile -Wait -PassThru -NoNewWindow -WorkingDirectory $dir
        } finally { Pop-Location }
        $golden = Join-Path $RepoRoot ('tests/golden/' + $Name)
        [IO.File]::ReadAllBytes($outFile) | Should -Be ([IO.File]::ReadAllBytes($golden + '.jsonl'))
        $p.ExitCode | Should -Be ([int](Get-Content ($golden + '.exit')))
        $sumPs = @(Get-Content $errFile | Where-Object { $_ -like '#*' })
        $sumPy = @(Get-Content ($golden + '.stderr') | Where-Object { $_ -like '#*' })
        $sumPs | Should -Be $sumPy
    }
    It 'missing path is an error with exit 3, not a crash' {
        $r = Invoke-NirScript 'Invoke-NemesisLogHunt' @((Join-Path $TestDrive 'nope'))
        $r.Code | Should -Be 3
        $r.Out | Should -Match 'no such path'
        $r.Out | Should -Match 'VERDICT: Incomplete coverage'
    }
}
