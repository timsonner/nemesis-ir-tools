# Static checks: Windows PowerShell 5.1 syntax, ASCII-only, paste safety, build up to date.
BeforeDiscovery { $script:Files = @(Get-ChildItem (Join-Path (Split-Path -Parent $PSScriptRoot) 'standalone') -Filter *.ps1 | ForEach-Object { @{ Name = $_.Name; Path = $_.FullName } }) }
BeforeAll { . (Join-Path $PSScriptRoot '_Common.ps1') }
Describe 'Standalone scripts' {
    It '<Name> parses and uses no PowerShell 7-only syntax' -TestCases $Files {
        param($Name, $Path)
        $t = $null; $e = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($Path, [ref]$t, [ref]$e)
        $e.Count | Should -Be 0
        $bad = $ast.FindAll({ param($n) $n.GetType().Name -in @('TernaryExpressionAst', 'PipelineChainAst') -or ($n -is [System.Management.Automation.Language.BinaryExpressionAst] -and $n.Operator.ToString() -eq 'QuestionQuestion') -or ($n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Operator.ToString() -eq 'QuestionQuestionEquals') -or ($n -is [System.Management.Automation.Language.MemberExpressionAst] -and $n.NullConditional) }, $true)
        @($bad).Count | Should -Be 0
        $jp = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Join-Path' -and $n.CommandElements.Count -gt 3 }, $true)
        @($jp).Count | Should -Be 0
        $ps7 = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -in @('ForEach-Object', 'Get-Content', 'ConvertFrom-Json') -and ($n.CommandElements | Where-Object { $_ -is [System.Management.Automation.Language.CommandParameterAst] -and $_.ParameterName -in @('Parallel', 'AsHashtable', 'AsByteStream', 'Depth') }) }, $true)
        @($ps7).Count | Should -Be 0
    }
    It '<Name> is ASCII only with no backticks or here-strings' -TestCases $Files {
        param($Name, $Path)
        $s = [IO.File]::ReadAllText($Path)
        [regex]::IsMatch($s, '[^\x09\x0A\x0D\x20-\x7E]') | Should -BeFalse
        $s.Contains([string][char]96) | Should -BeFalse
        $s | Should -Not -Match '@"|@'''
    }
    It '<Name> has no line starting with else/elseif/catch/finally (console paste safe)' -TestCases $Files {
        param($Name, $Path)
        @(Get-Content $Path | Where-Object { $_ -match '^\s*(else|elseif|catch|finally)\b' }).Count | Should -Be 0
    }
    It 'standalone/ is up to date with src/' {
        & $Pwsh -NoProfile -File (Join-Path $RepoRoot 'tools/Build-Standalone.ps1') -Check | Out-Null
        $LASTEXITCODE | Should -Be 0
    }
}
Describe 'Console paste mode' {
    It 'pasting the triage script into a console runs it, prints a verdict and leaves the session open' {
        $src = Get-Content (Join-Path $Standalone 'Invoke-NemesisCompiledTriage.ps1') -Raw
        $tail = [Environment]::NewLine + 'Write-Host ("SESSION-STILL-OPEN " + $LASTEXITCODE)' + [Environment]::NewLine
        $env:ScanRoot = (Join-Path $Samples 'compromised'); $env:Checks = 'Compiled'; $env:OutputDir = (Join-Path $TestDrive 'paste'); $env:TargetWinDir = (Join-Path $TestDrive 'nowin')
        try { $out = ($src + $tail) | & $Pwsh -NoProfile -NonInteractive -Command - 2>&1 | Out-String } finally { foreach ($n in 'ScanRoot', 'Checks', 'OutputDir', 'TargetWinDir') { [Environment]::SetEnvironmentVariable($n, $null) } }
        $out | Should -Match 'VERDICT: Confirmed compromise'
        $out | Should -Match 'SESSION-STILL-OPEN 2'
    }
}
