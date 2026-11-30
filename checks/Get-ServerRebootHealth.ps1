function Get-ServerRebootHealth {
    param([string[]]$Servers)
    if ($Servers.Count -eq 0) {
        Add-Result 'Last reboot' '-' 'NotConfigured' 'Provide -Servers.'
    }
    foreach ($server in $Servers) {
    try {
        $os = Get-CimInstance -ComputerName $server -ClassName Win32_OperatingSystem -ErrorAction Stop
        if (-not $os.LastBootUpTime) { throw 'LastBootUpTime was not returned.' }
        Add-Result 'Last reboot' $server 'OK' 'Operating system last boot time.' @([pscustomobject]@{ LastBootUpTime = Format-HealthDate $os.LastBootUpTime })
    } catch {
        Add-Result 'Last reboot' $server 'Error' $_.Exception.Message
    }
    }
}
