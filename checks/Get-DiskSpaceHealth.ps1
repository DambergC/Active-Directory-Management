function Get-DiskSpaceHealth {
    param([string[]]$Servers, [int]$DiskFreePercent)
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
    } catch {
        Add-Result 'Disk space' $server 'Error' $_.Exception.Message
    }
    }
}
