function Get-DiskSpaceHealth {
    param(
        [string[]] $Servers,
        [int] $DiskFreePercent,
        [string] $CapacityHistoryPath,
        [int] $CapacityTrendDays,
        [int] $CapacityTrendDropPercent,
        [datetime] $now,
        [ValidateSet('All', 'Server', 'Shared')] [string] $Scope = 'All'
    )
    # Shared history cannot be updated safely by parallel per-server calls.
    if ($Scope -eq 'Server') { $CapacityHistoryPath = $null }
    $history = @()
    if ($CapacityHistoryPath) {
        try {
            if (Test-Path -LiteralPath $CapacityHistoryPath) {
                $history = @(Get-Content -LiteralPath $CapacityHistoryPath -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop)
            }
        } catch {
            Add-Result 'Disk capacity trend' $CapacityHistoryPath 'Error' "Could not read capacity history: $($_.Exception.Message)"
            $CapacityHistoryPath = $null
        }
    } elseif ($Scope -ne 'Server') {
        Add-Result 'Disk capacity trend' '-' 'NotConfigured' 'Provide -CapacityHistoryPath to persist snapshots for trend comparisons.'
    }

    if ($Scope -eq 'Shared') { return }
    $samples = New-Object 'System.Collections.Generic.List[object]'
    if ($Servers.Count -eq 0) {
        Add-Result 'Disk space' '-' 'NotConfigured' 'Provide -Servers.'
    }
    foreach ($server in $Servers) {
        try {
            $disks = @(Get-CimInstance -ComputerName $server -ClassName Win32_LogicalDisk -Filter 'DriveType=3' -ErrorAction Stop |
                ForEach-Object {
                    if (-not $_.Size) { throw "Disk $($_.DeviceID) has no usable size." }
                    [pscustomobject]@{ DeviceID = $_.DeviceID; SizeGB = [math]::Round($_.Size / 1GB, 2); FreeGB = [math]::Round($_.FreeSpace / 1GB, 2); FreePercent = 100.0 * $_.FreeSpace / $_.Size }
                })
            if ($disks.Count -eq 0) { throw 'No fixed logical disks returned.' }
            $low = @($disks | Where-Object { $_.FreePercent -lt $DiskFreePercent })
            $status = if ($low.Count) { 'Warning' } else { 'OK' }
            Add-Result 'Disk space' $server $status "Warning below $DiskFreePercent% free on fixed logical disks." $disks

            foreach ($disk in $disks) {
                $samples.Add([pscustomobject]@{
                    Server = $server
                    DeviceID = $disk.DeviceID
                    SizeGB = $disk.SizeGB
                    FreeGB = $disk.FreeGB
                    FreePercent = $disk.FreePercent
                    ObservedAt = $now.ToString('o')
                })
            }
            if ($CapacityHistoryPath) {
                $trend = @(
                    foreach ($disk in $disks) {
                        $prior = @($history | Where-Object {
                            $_.Server -eq $server -and $_.DeviceID -eq $disk.DeviceID -and
                            ([datetime]$_.ObservedAt) -le $now.AddDays(-$CapacityTrendDays)
                        } | Sort-Object { [datetime]$_.ObservedAt } | Select-Object -Last 1)
                        if ($prior.Count -gt 0) {
                            $change = [double]$disk.FreePercent - [double]$prior[0].FreePercent
                            [pscustomobject]@{
                                DeviceID = $disk.DeviceID
                                PreviousObservedAt = Format-HealthDate ([datetimeoffset]$prior[0].ObservedAt)
                                CurrentObservedAt = Format-HealthDate $now
                                PreviousFreePercent = [double]$prior[0].FreePercent
                                CurrentFreePercent = [double]$disk.FreePercent
                                ChangePercentagePoints = [math]::Round($change, 2)
                            }
                        }
                    }
                )
                $drop = @($trend | Where-Object { $_.ChangePercentagePoints -le -$CapacityTrendDropPercent })
                $trendStatus = if ($drop.Count -gt 0) { 'Warning' } elseif ($trend.Count -gt 0) { 'OK' } else { 'NotConfigured' }
                $detail = if ($trend.Count -gt 0) {
                    "$($drop.Count) volume(s) lost at least $CapacityTrendDropPercent percentage points of free space over a sample interval of $CapacityTrendDays days or more."
                } else {
                    "No sample at least $CapacityTrendDays days old; trend baseline is not yet available."
                }
                Add-Result 'Disk capacity trend' $server $trendStatus $detail $trend
            }
        } catch {
            Add-Result 'Disk space' $server 'Error' $_.Exception.Message
        }
    }

    if ($CapacityHistoryPath) {
        try {
            $cutoff = $now.AddDays(-90)
            $retained = @($history | Where-Object { ([datetime]$_.ObservedAt) -ge $cutoff }) + @($samples.ToArray())
            $directory = Split-Path -Parent $CapacityHistoryPath
            if ($directory -and -not (Test-Path -LiteralPath $directory)) {
                New-Item -ItemType Directory -Path $directory -Force -ErrorAction Stop | Out-Null
            }
            $json = ConvertTo-Json -InputObject @($retained) -Depth 4
            [System.IO.File]::WriteAllText($CapacityHistoryPath, $json, (New-Object System.Text.UTF8Encoding($false)))
        } catch {
            Add-Result 'Disk capacity trend' $CapacityHistoryPath 'Error' "Could not update capacity history: $($_.Exception.Message)"
        }
    }
}
