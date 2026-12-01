function New-HealthTask {
    param(
        [Parameter(Mandatory)] [string] $Name,
        [string] $Target = '-',
        [Parameter(Mandatory)] [string] $Command,
        [hashtable] $Parameters = @{}
    )
    [pscustomobject]@{ Name = $Name; Target = $Target; Command = $Command; Parameters = $Parameters }
}

function Invoke-HealthTaskQueue {
    <#
        Runs check functions in a runspace pool. Results, logging, console output
        and progress are handled on the calling thread in completion order;
        returned results keep task order and drop exact duplicates.
    #>
    param(
        [object[]] $Tasks,
        [string[]] $ScriptFiles,
        [ValidateRange(1, 64)] [int] $ThrottleLimit = 8,
        [string[]] $Modules = @()
    )

    $worker = {
        param([string[]] $ScriptFiles, [string] $Command, [hashtable] $Parameters)
        $ErrorActionPreference = 'Stop'
        $healthTaskResults = New-Object 'System.Collections.Generic.List[object]'
        function Add-Result {
            param([string] $Check, [string] $Target, [string] $Status,
                  [string] $Detail, [object[]] $Data = @())
            $healthTaskResults.Add([pscustomobject]@{
                Check = $Check; Target = $Target; Status = $Status; Detail = $Detail; Data = @($Data)
            })
        }
        foreach ($file in $ScriptFiles) { . $file }
        $timer = [System.Diagnostics.Stopwatch]::StartNew()
        $failure = $null
        try { $null = & $Command @Parameters } catch { $failure = $_.Exception.Message }
        [pscustomobject]@{ Results = $healthTaskResults.ToArray(); Error = $failure; Seconds = $timer.Elapsed.TotalSeconds }
    }.ToString()

    $total = @($Tasks).Count
    if ($total -eq 0) { return }
    $outcomes = New-Object 'object[]' $total
    $seen = New-Object 'System.Collections.Generic.HashSet[string]'
    $running = New-Object 'System.Collections.Generic.List[object]'
    $completed = 0
    $activity = 'Environment health checks'
    $overall = [System.Diagnostics.Stopwatch]::StartNew()

    $state = [System.Management.Automation.Runspaces.InitialSessionState]::CreateDefault()
    foreach ($module in $Modules) { [void]$state.ImportPSModule($module) }
    $pool = [runspacefactory]::CreateRunspacePool(1, $ThrottleLimit, $state, $Host)
    $pool.Open()
    Write-HealthLog "Running $total check task(s) with up to $ThrottleLimit in parallel."
    Write-Host "Running $total check task(s) with up to $ThrottleLimit in parallel..." -ForegroundColor Cyan
    try {
        for ($i = 0; $i -lt $total; $i++) {
            $task = $Tasks[$i]
            $shell = [powershell]::Create()
            $shell.RunspacePool = $pool
            [void]$shell.AddScript($worker).AddArgument($ScriptFiles).AddArgument($task.Command).AddArgument($task.Parameters)
            $running.Add([pscustomobject]@{ Index = $i; Task = $task; Shell = $shell; Handle = $shell.BeginInvoke() })
        }
        Write-Progress -Activity $activity -Status "0 of $total complete" -PercentComplete 0

        while ($running.Count -gt 0) {
            $done = @($running | Where-Object { $_.Handle.IsCompleted })
            if ($done.Count -eq 0) {
                Start-Sleep -Milliseconds 200
                continue
            }
            foreach ($item in $done) {
                [void]$running.Remove($item)
                $task = $item.Task
                $outcome = $null
                try {
                    $outcome = @($item.Shell.EndInvoke($item.Handle))[0]
                    if ($null -eq $outcome) { throw 'The check returned no output.' }
                } catch {
                    $outcome = [pscustomobject]@{ Results = @(); Error = $_.Exception.Message; Seconds = $overall.Elapsed.TotalSeconds }
                } finally {
                    $item.Shell.Dispose()
                }

                $taskResults = @($outcome.Results)
                if ($outcome.Error) {
                    $taskResults += [pscustomobject]@{ Check = $task.Name; Target = $task.Target; Status = 'Error'; Detail = "Check failed: $($outcome.Error)"; Data = @() }
                }
                $kept = @(foreach ($result in $taskResults) {
                    if ($seen.Add("$($result.Check)`n$($result.Target)`n$($result.Status)`n$($result.Detail)")) { $result }
                })
                $outcomes[$item.Index] = $kept
                $completed++

                foreach ($result in $kept) {
                    $level = switch ($result.Status) { 'Error' { 'ERROR' } 'OK' { 'INFO' } default { 'WARN' } }
                    Write-HealthLog -Level $level -Message "$($result.Check) | $($result.Target) | $($result.Status) | $($result.Detail)"
                }
                $statuses = @($kept | Group-Object Status | ForEach-Object { "$($_.Name)=$($_.Count)" }) -join ' '
                if (-not $statuses) { $statuses = 'no results' }
                $color = if ($kept.Status -contains 'Error') { 'Red' } elseif ($kept.Status -contains 'Warning' -or $kept.Status -contains 'Partial') { 'Yellow' } elseif ($kept.Status -contains 'OK') { 'Green' } else { 'DarkGray' }
                $message = '[{0}/{1}] {2} | {3} | {4} | {5:N1} s' -f $completed, $total, $task.Name, $task.Target, $statuses, $outcome.Seconds
                Write-Host $message -ForegroundColor $color
                Write-HealthLog "Task completed: $($task.Name) | $($task.Target) | $statuses | $('{0:N1}' -f $outcome.Seconds) s"
                Write-Progress -Activity $activity -Status "$completed of $total complete; last: $($task.Name) | $($task.Target)" -PercentComplete ([int](100 * $completed / $total))
            }
        }
    } finally {
        foreach ($item in $running) {
            try { $item.Shell.Stop() } catch { }
            $item.Shell.Dispose()
        }
        $pool.Close()
        $pool.Dispose()
        Write-Progress -Activity $activity -Completed
    }
    $summary = 'All {0} check task(s) finished in {1:N1} s.' -f $total, $overall.Elapsed.TotalSeconds
    Write-Host $summary -ForegroundColor Cyan
    Write-HealthLog $summary
    foreach ($taskResults in $outcomes) { foreach ($result in $taskResults) { $result } }
}
