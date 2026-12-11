# Locked files, access denied, copy and VSS fallbacks, event log fallbacks, cleanup.
BeforeAll {
    . (Join-Path $PSScriptRoot '_Common.ps1')
    . (Use-NirTool 'Invoke-NemesisCompiledTriage'); $env:NIR_NO_MAIN = $null
    $script:run = NIR-NewRun 'test' '0'
    function New-Locked { $e = New-Object System.IO.IOException('The process cannot access the file because it is being used by another process.', -2147024864); return $e }
}
Describe 'Error classification' {
    It 'sharing violation is locked' { NIR-ErrKind (New-Locked) | Should -Be 'locked' }
    It 'UnauthorizedAccess is access-denied' { NIR-ErrKind (New-Object UnauthorizedAccessException('Access to the path is denied.')) | Should -Be 'access-denied' }
    It 'FileNotFound is not-found' { NIR-ErrKind (New-Object IO.FileNotFoundException('nope')) | Should -Be 'not-found' }
}
Describe 'Opening artifacts' {
    BeforeEach {
        $script:NirArtifacts = [System.Collections.Generic.List[object]]::new()
        $script:NirUseVss = $false; $script:NirKeepWork = $false
        $script:f = Join-Path $TestDrive 'u_ex261208.log'
        Set-Content -Path $f -Value 'line one' -NoNewline
    }
    AfterEach { NIR-CleanupWork }
    It 'reads live with shared access and records the original hash' {
        $r = NIR-ReadArtifactBytes $f 1024
        $r.Mode | Should -Be 'live'
        $r.Sha256 | Should -Be (Get-FileHash $f -Algorithm SHA256).Hash.ToLowerInvariant()
        $script:NirArtifacts[0].Access | Should -Be 'live'
    }
    It 'reads a file another process holds open for writing (IIS log style)' {
        $w = [IO.File]::Open($f, 'Open', 'ReadWrite', 'ReadWrite')
        try { (NIR-ReadArtifactBytes $f 1024).Mode | Should -Be 'live' } finally { $w.Dispose() }
    }
    It 'falls back to a temp copy when the live open is locked' {
        Mock NIR-TryOpenLive -ParameterFilter { $Path -eq $script:f } { throw (New-Locked) }
        $r = NIR-ReadArtifactBytes $f 1024
        $r.Mode | Should -Be 'copy'
        [Text.Encoding]::ASCII.GetString($r.Bytes) | Should -Be 'line one'
        $script:NirArtifacts[0].ReadFrom | Should -Not -Be $f
    }
    It 'uses VSS when enabled and copy also fails' {
        $script:NirUseVss = $true
        $shadowCopy = Join-Path $TestDrive 'shadow.log'; Set-Content $shadowCopy 'from shadow' -NoNewline
        Mock NIR-TryOpenLive -ParameterFilter { $Path -eq $script:f } { throw (New-Locked) }
        Mock NIR-CopyToWork { throw (New-Locked) }
        Mock NIR-VssPath { $shadowCopy }
        $r = NIR-ReadArtifactBytes $f 1024
        $r.Mode | Should -Be 'vss'
        [Text.Encoding]::ASCII.GetString($r.Bytes) | Should -Be 'from shadow'
    }
    It 'locked without VSS gives a clear error and suggests -UseVSS' {
        Mock NIR-TryOpenLive -ParameterFilter { $Path -eq $script:f } { throw (New-Locked) }
        Mock NIR-CopyToWork { throw (New-Locked) }
        { NIR-ReadArtifactBytes $f 1024 } | Should -Throw -ExpectedMessage '*locked*-UseVSS*'
        $script:NirArtifacts[0].Access | Should -Be 'unreadable'
        $script:NirArtifacts[0].ErrorKind | Should -Be 'locked'
    }
    It 'access denied (not admin) suggests elevation' {
        Mock NIR-IsAdmin { $false }
        Mock NIR-TryOpenLive -ParameterFilter { $Path -eq $script:f } { throw (New-Object UnauthorizedAccessException('Access to the path is denied.')) }
        Mock NIR-CopyToWork { throw (New-Object UnauthorizedAccessException('Access to the path is denied.')) }
        { NIR-ReadArtifactBytes $f 1024 } | Should -Throw -ExpectedMessage '*access-denied*needs elevation*'
    }
    It 'real access denied on disk (chmod 000) is handled' {
        if ($IsWindows -or ((id -u) -eq '0')) { Set-ItResult -Skipped -Because 'needs a non-root POSIX user' ; return }
        chmod 000 $f
        try { { NIR-ReadArtifactBytes $f 1024 } | Should -Throw -ExpectedMessage '*access-denied*' } finally { chmod 644 $f }
    }
    It 'VSS refuses without elevation' {
        $script:NirUseVss = $true
        Mock NIR-IsAdmin { $false }
        { NIR-VssPath $f } | Should -Throw -ExpectedMessage '*elevated*'
    }
    It 'temp copies are removed unless -KeepWorkingCopies' {
        Mock NIR-TryOpenLive -ParameterFilter { $Path -eq $script:f } { throw (New-Locked) }
        $null = NIR-ReadArtifactBytes $f 1024
        $wd = $script:NirWorkDir
        Test-Path $wd | Should -BeTrue
        NIR-CleanupWork
        Test-Path $wd | Should -BeFalse
    }
    It 'keeps temp copies with -KeepWorkingCopies' {
        $script:NirKeepWork = $true
        Mock NIR-TryOpenLive -ParameterFilter { $Path -eq $script:f } { throw (New-Locked) }
        $null = NIR-ReadArtifactBytes $f 1024
        $wd = $script:NirWorkDir
        NIR-CleanupWork
        Test-Path $wd | Should -BeTrue
        Remove-Item $wd -Recurse -Force
    }
    It 'log hunt reads a locked log from a copy and records it' {
        $log = Join-Path $Samples 'logs/w3c_lab.log'
        Mock NIR-TryOpenLive -ParameterFilter { $Path -eq $log } { throw (New-Locked) }
        $res = NIR-HuntLogs -Paths @($log) -Quiet
        $res.Stats['files'] | Should -Be 1
        @($res.Findings).Count | Should -BeGreaterThan 0
        (@($script:NirArtifacts | Where-Object { $_.Path -eq $log })[0]).Access | Should -Be 'copy'
    }
    It 'log hunt counts an unreadable log as an error, not a crash' {
        $log = Join-Path $Samples 'logs/w3c_lab.log'
        Mock NIR-TryOpenLive -ParameterFilter { $Path -eq $log } { throw (New-Locked) }
        Mock NIR-CopyToWork { throw (New-Locked) }
        $res = NIR-HuntLogs -Paths @($log) -Quiet
        $res.Stats['errors'] | Should -Be 1
        $res.ExitCode | Should -Be 3
        @($res.Unreadable).Count | Should -Be 1
    }
}
Describe 'Event log reading' {
    BeforeEach { $script:NirArtifacts = [System.Collections.Generic.List[object]]::new() }
    AfterEach { NIR-CleanupWork }
    It 'no events is ok, not an error' {
        Mock NIR-GetWinEventSafe { throw 'No events were found that match the specified selection criteria.' }
        $r = NIR-ReadEvents 'Application' @{ Id = 1316 } 7
        $r.Status | Should -Be 'no-events'
        $r.Error | Should -BeNullOrEmpty
    }
    It 'log not found is reported separately' {
        Mock NIR-GetWinEventSafe { throw 'There is not an event log on the localhost computer that matches "Foo".' }
        (NIR-ReadEvents 'Foo' @{ Id = 1 } 7).Status | Should -Be 'not-found'
    }
    It 'access denied falls back to wevtutil epl and parses the exported copy' {
        $exported = Join-Path $TestDrive 'Security.evtx'; Set-Content $exported 'x'
        Mock NIR-WevtutilExport { $exported }
        Mock NIR-GetWinEventSafe {
            if ($Filter.ContainsKey('LogName')) { throw (New-Object UnauthorizedAccessException('Attempted to perform an unauthorized operation.')) }
            if ($Filter.Path -eq $exported) { return @(New-NirFakeEvent 4688 'x' 'Microsoft-Windows-Security-Auditing') }
        }
        $r = NIR-ReadEvents 'Security' @{ Id = 4688 } 7
        $r.Status | Should -Be 'ok'
        $r.Mode | Should -Be 'export'
        @($r.Events).Count | Should -Be 1
        Should -Invoke NIR-WevtutilExport -Times 1
        (@($script:NirArtifacts | Where-Object { $_.Path -eq 'eventlog:Security' })[0]).Access | Should -Be 'export'
    }
    It 'access denied and export denied stays access-denied with both reasons' {
        Mock NIR-IsAdmin { $false }
        Mock NIR-WevtutilExport { throw 'wevtutil epl failed (5): Access is denied.' }
        Mock NIR-GetWinEventSafe { throw (New-Object UnauthorizedAccessException('Attempted to perform an unauthorized operation.')) }
        $r = NIR-ReadEvents 'Security' @{ Id = 4688 } 7
        $r.Status | Should -Be 'access-denied'
        $r.Error | Should -Match 'needs elevation'
        $r.Error | Should -Match 'export fallback'
    }
    It 'offline -EvtxPath files are read with Path and never touch the live log' {
        $e1 = Join-Path $TestDrive 'Application.evtx'; Set-Content $e1 'x'
        Mock NIR-GetWinEventSafe { if ($Filter.ContainsKey('LogName')) { throw 'live log must not be read' }; return @(New-NirFakeEvent 1316 'viewstate') }
        $r = NIR-ReadEvents 'Application' @{ Id = 1316 } 7 @($e1)
        $r.Mode | Should -Be 'offline'
        $r.Status | Should -Be 'ok'
        Should -Invoke NIR-GetWinEventSafe -Times 1 -ParameterFilter { $Filter.Path -eq $e1 }
    }
    It 'Get-WinEvent itself can be mocked (Windows cmdlet)' {
        Mock Get-WinEvent { @(New-NirFakeEvent 1309 'boom') }
        @(NIR-GetWinEventSafe @{ LogName = 'Application' } 10).Count | Should -Be 1
    }
}
