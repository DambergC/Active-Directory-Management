$ErrorActionPreference = 'Stop'

& {
    . (Join-Path $PSScriptRoot '../checks/Format-HealthDate.ps1')
    . (Join-Path $PSScriptRoot '../checks/Get-BackupHealth.ps1')
    . (Join-Path $PSScriptRoot '../checks/Get-DiskSpaceHealth.ps1')

    $results = New-Object 'System.Collections.Generic.List[object]'
    function Add-Result {
        param($Check, $Target, $Status, $Detail, $Data = @())
        $results.Add([pscustomobject]@{ Check = $Check; Target = $Target; Status = $Status; Detail = $Detail; Data = @($Data) })
    }
    $successTime = [datetime]::Parse('2026-11-24T08:38:10Z').ToUniversalTime()
    $failureTime = $successTime.AddSeconds(20)
    function Invoke-Command {
        param($ComputerName, $ArgumentList, $ScriptBlock, $ErrorAction)
        [pscustomobject]@{ TimeCreated = $successTime; Id = 4; LevelDisplayName = 'Information'; Message = 'Success' }
        [pscustomobject]@{ TimeCreated = $failureTime; Id = 5; LevelDisplayName = 'Error'; Message = 'Failed' }
    }
    function Get-CimInstance {
        param($ComputerName, $ClassName, $Filter, $ErrorAction)
        [pscustomobject]@{ DeviceID = 'C:'; Size = 100GB; FreeSpace = 80GB }
    }
    $offset = [datetimeoffset]::Parse('2026-11-24T10:38:37.832+02:00')
    if ((Format-HealthDate $offset) -cne '2026-11-24 08:38') { throw 'Offset conversion failed.' }
    if ($null -ne (Format-HealthDate $null)) { throw 'Missing date must remain null.' }

    Get-BackupHealth -SccmProvider $null -SiteCode $null -BackupMaxAgeDays 2 -now $failureTime
    $backup = @($results | Where-Object Check -eq 'SCCM backup')
    if ($backup.Count -ne 1 -or $backup[0].Status -ne 'NotConfigured') { throw 'SCCM backup without provider and site must remain NotConfigured.' }
    $removed = @($results | Where-Object {
        $_.Check -in @('Windows Server Backup', 'Backup off-site and immutable copies', 'Backup restore tests')
    })
    if ($removed.Count -ne 0) { throw 'Removed backup placeholders must not be emitted.' }

    $historyPath = Join-Path ([System.IO.Path]::GetTempPath()) ("health-history-{0}.json" -f [guid]::NewGuid())
    try {
        $history = @([pscustomobject]@{
            Server = 'server'; DeviceID = 'C:'; SizeGB = 100; FreeGB = 95; FreePercent = 95
            ObservedAt = $successTime.AddDays(-8).ToString('o')
        })
        ConvertTo-Json -InputObject $history | Set-Content -LiteralPath $historyPath
        $results.Clear()
        Get-DiskSpaceHealth -Servers @('server') -DiskFreePercent 20 -CapacityHistoryPath $historyPath -CapacityTrendDays 7 -CapacityTrendDropPercent 10 -now $successTime
        $trend = @($results | Where-Object Check -eq 'Disk capacity trend' | Select-Object -First 1)
        if ($trend.Count -ne 1 -or $trend[0].Status -ne 'Warning') { throw 'Capacity trend comparison failed.' }
        if ($trend[0].Data[0].PreviousObservedAt -cne '2026-11-16 08:38' -or
            $trend[0].Data[0].CurrentObservedAt -cne '2026-11-24 08:38') { throw 'Capacity trend dates are not formatted in UTC.' }
        $saved = @(Get-Content -LiteralPath $historyPath -Raw | ConvertFrom-Json)
        if ($saved.Count -ne 2 -or ([datetime]$saved[1].ObservedAt).ToUniversalTime() -ne $successTime) {
            throw 'Capacity history must retain full timestamp precision.'
        }
    } finally {
        if (Test-Path -LiteralPath $historyPath) { Remove-Item -LiteralPath $historyPath -Force }
    }
    'Report date tests passed.'
}
