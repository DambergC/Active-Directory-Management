function Get-ServerOperationsHealth {
    param(
        [string[]] $Servers,
        [string[]] $CriticalServices,
        [string[]] $EventCollectors,
        [int] $EventLogMaxPercent,
        [ValidateSet('All', 'Server', 'Shared')] [string] $Scope = 'All'
    )

    $serverList = if ($Scope -eq 'Shared') { @() } else { @($Servers) }
    if ($Scope -ne 'Shared' -and $Servers.Count -eq 0) {
        Add-Result 'Server operations' '-' 'NotConfigured' 'Provide -Servers.'
    }

    foreach ($server in $serverList) {
        try {
            $services = @(Get-CimInstance -ComputerName $server -ClassName Win32_Service -ErrorAction Stop |
                Where-Object { $_.Name -in $CriticalServices } |
                Select-Object Name, DisplayName, State, StartMode)
            $missing = @($CriticalServices | Where-Object { $_ -notin $services.Name })
            $stopped = @($services | Where-Object { $_.StartMode -eq 'Auto' -and $_.State -ne 'Running' })
            $status = if ($missing.Count -gt 0 -or $stopped.Count -gt 0) { 'Warning' } else { 'OK' }
            Add-Result 'Critical Windows services' $server $status "$($stopped.Count) automatic service(s) stopped; $($missing.Count) configured service(s) not found." $services
        } catch {
            Add-Result 'Critical Windows services' $server 'Error' $_.Exception.Message
        }

        try {
            $logs = @(Get-WinEvent -ComputerName $server -ListLog Application, System, Security -ErrorAction Stop)
            $logData = @(
                foreach ($log in $logs) {
                    $usedPercent = $null
                    $fileSizeError = $null
                    try {
                        $used = Invoke-Command -ComputerName $server -ArgumentList $log.LogFilePath -ErrorAction Stop -ScriptBlock {
                            param($path)
                            (Get-Item -LiteralPath $path -ErrorAction Stop).Length
                        }
                        if ($log.MaximumSizeInBytes -gt 0) { $usedPercent = [math]::Round(100.0 * $used / $log.MaximumSizeInBytes, 1) }
                    } catch {
                        $fileSizeError = $_.Exception.Message
                    }
                    [pscustomobject]@{
                        LogName = $log.LogName
                        IsEnabled = $log.IsEnabled
                        LogMode = $log.LogMode
                        RecordCount = $log.RecordCount
                        MaximumSizeInBytes = $log.MaximumSizeInBytes
                        UsedPercent = $usedPercent
                        FileSizeError = $fileSizeError
                    }
                }
            )
            $nearFull = @($logData | Where-Object { $null -ne $_.UsedPercent -and $_.UsedPercent -ge $EventLogMaxPercent })
            $disabled = @($logData | Where-Object { -not $_.IsEnabled })
            $unmeasured = @($logData | Where-Object { $_.FileSizeError })
            $status = if ($nearFull.Count -gt 0 -or $disabled.Count -gt 0) { 'Warning' } elseif ($unmeasured.Count -gt 0) { 'Partial' } else { 'OK' }
            Add-Result 'Event log capacity' $server $status "$($nearFull.Count) log(s) at or above $EventLogMaxPercent% of configured maximum; $($disabled.Count) monitored log(s) disabled; $($unmeasured.Count) log file size(s) unavailable." $logData
        } catch {
            Add-Result 'Event log capacity' $server 'Error' $_.Exception.Message
        }

        try {
            $updates = @(Invoke-Command -ComputerName $server -ErrorAction Stop -ScriptBlock {
                $session = New-Object -ComObject Microsoft.Update.Session
                $searcher = $session.CreateUpdateSearcher()
                $result = $searcher.Search('IsInstalled=0 and IsHidden=0')
                for ($i = 0; $i -lt $result.Updates.Count; $i++) {
                    $update = $result.Updates.Item($i)
                    [pscustomobject]@{
                        Title = $update.Title
                        KBArticleIDs = @($update.KBArticleIDs)
                        IsDownloaded = $update.IsDownloaded
                        Categories = @($update.Categories | ForEach-Object { $_.Name })
                        Deadline = $update.Deadline
                    }
                }
            } | Select-Object Title, KBArticleIDs, IsDownloaded, Categories, @{ Name = 'Deadline'; Expression = { Format-HealthDate $_.Deadline } })
            $status = if ($updates.Count -gt 0) { 'Warning' } else { 'OK' }
            Add-Result 'Pending Windows updates' $server $status "$($updates.Count) update(s) available from the server's configured Windows Update source. This inventory is not an approved compliance baseline." $updates
        } catch {
            Add-Result 'Pending Windows updates' $server 'Error' $_.Exception.Message
        }
    }

    if ($Scope -eq 'Server') { return }
    if ($EventCollectors.Count -eq 0) {
        Add-Result 'Windows Event Forwarding' '-' 'NotConfigured' 'Provide -EventCollectors to inventory their collector service and subscriptions.'
    }
    foreach ($collector in $EventCollectors) {
        try {
            $collectorState = Invoke-Command -ComputerName $collector -ErrorAction Stop -ScriptBlock {
                $service = Get-Service -Name Wecsvc -ErrorAction Stop
                if ($service.Status -ne 'Running') {
                    return [pscustomobject]@{ ServiceState = $service.Status.ToString(); Subscriptions = @() }
                }
                $subscriptions = @(& wecutil.exe es 2>&1)
                if ($LASTEXITCODE -ne 0) { throw "wecutil es failed: $($subscriptions -join ' ')" }
                [pscustomobject]@{ ServiceState = $service.Status.ToString(); Subscriptions = $subscriptions }
            }
            if ($collectorState.ServiceState -ne 'Running') {
                Add-Result 'Windows Event Forwarding' $collector 'NotConfigured' "Collector service is $($collectorState.ServiceState); subscriptions were not checked. If this server should collect events, investigate the service."
                continue
            }
            $subscriptionCount = @($collectorState.Subscriptions | Where-Object { $_ }).Count
            $status = if ($subscriptionCount -eq 0) { 'Warning' } else { 'OK' }
            Add-Result 'Windows Event Forwarding' $collector $status "Collector service: $($collectorState.ServiceState); configured subscription count: $subscriptionCount." @($collectorState.Subscriptions)
        } catch {
            Add-Result 'Windows Event Forwarding' $collector 'Error' $_.Exception.Message
        }
    }
}
