$ErrorActionPreference = 'Stop'

& {
    . (Join-Path $PSScriptRoot '../checks/Invoke-HealthTask.ps1')
    $script:logLines = New-Object 'System.Collections.Generic.List[string]'
    function Write-HealthLog { param([string] $Message, [string] $Level = 'INFO') $script:logLines.Add("$Level $Message") }

    $root = Join-Path ([System.IO.Path]::GetTempPath()) ("health-task-{0}" -f [guid]::NewGuid())
    New-Item -ItemType Directory -Path $root | Out-Null
    try {
        $checkFile = Join-Path $root 'checks.ps1'
        Set-Content -LiteralPath $checkFile -Encoding UTF8 -Value @'
function Test-SlowCheck {
    param([string] $Name, [int] $Milliseconds)
    Start-Sleep -Milliseconds $Milliseconds
    Add-Result 'Slow' $Name 'OK' 'done'
    Add-Result 'Shared' '-' 'Error' 'same failure'
}
function Test-FailingCheck { throw 'boom' }
'@
        $tasks = @(
            New-HealthTask 'Slow' 'a' 'Test-SlowCheck' @{ Name = 'a'; Milliseconds = 1500 }
            New-HealthTask 'Slow' 'b' 'Test-SlowCheck' @{ Name = 'b'; Milliseconds = 100 }
            New-HealthTask 'Slow' 'c' 'Test-SlowCheck' @{ Name = 'c'; Milliseconds = 1500 }
            New-HealthTask 'Failing' 'd' 'Test-FailingCheck'
        )
        $timer = [System.Diagnostics.Stopwatch]::StartNew()
        $results = @(Invoke-HealthTaskQueue -Tasks $tasks -ScriptFiles $checkFile -ThrottleLimit 4 6>$null)
        if ($timer.Elapsed.TotalSeconds -ge 2.8) { throw "Tasks did not run in parallel: $($timer.Elapsed.TotalSeconds) s" }
        $targets = @($results | Where-Object Check -eq 'Slow' | ForEach-Object Target) -join ','
        if ($targets -ne 'a,b,c') { throw "Results must keep task order: $targets" }
        if (@($results | Where-Object Check -eq 'Shared').Count -ne 1) { throw 'Identical results must be reported once.' }
        $failure = @($results | Where-Object { $_.Check -eq 'Failing' -and $_.Target -eq 'd' -and $_.Status -eq 'Error' -and $_.Detail -match 'boom' })
        if ($failure.Count -ne 1) { throw 'A failed task must become an error result.' }
        if (@($script:logLines | Where-Object { $_ -like 'INFO Task completed:*' }).Count -ne 4) { throw 'Each task completion must be logged.' }
        if (-not ($script:logLines -match '^ERROR Failing \| d \| Error')) { throw 'Results must be logged.' }
        'Health task queue tests passed.'
    } finally {
        Remove-Item -LiteralPath $root -Recurse -Force
    }
}
