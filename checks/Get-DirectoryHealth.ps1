function Get-DirectoryHealth {
    param(
        $domain,
        [string[]] $DomainControllers = @(),
        [int] $ReplicationMaxAgeHours,
        [int] $TimeOffsetMinutes,
        [datetime] $now
    )

    $controllers = @()
    if ($DomainControllers.Count -gt 0) {
        foreach ($name in $DomainControllers) {
            try {
                $controller = Get-ADDomainController -Identity $name -Server $domain.DNSRoot -ErrorAction Stop
                if (-not $controller) { throw 'No domain controller was returned.' }
                $controllers += $controller
            } catch {
                Add-Result 'Domain controller inventory' $name 'Error' $_.Exception.Message
            }
        }
        if ($controllers.Count -eq 0) { return }
    } else {
        try {
            $controllers = @(Get-ADDomainController -Filter * -Server $domain.DNSRoot -ErrorAction Stop)
            if ($controllers.Count -eq 0) { throw 'No domain controllers were returned.' }
        } catch {
            Add-Result 'Domain controller inventory' $domain.DNSRoot 'Error' $_.Exception.Message
            return
        }
    }

    $srvQueryFailed = $false
    try {
        $dnsResponse = @(Resolve-DnsName -Name "_ldap._tcp.dc._msdcs.$($domain.DNSRoot)" -Type SRV -ErrorAction Stop)
        $srvRecords = @($dnsResponse | Where-Object { $_.Type -eq 'SRV' -and $_.Section -eq 'Answer' })
        $invalidSrvRecords = @($srvRecords | Where-Object { [string]::IsNullOrWhiteSpace($_.NameTarget) })
    } catch {
        $srvQueryFailed = $true
        $srvRecords = @()
        $invalidSrvRecords = @()
        Add-Result 'AD DNS registration' $domain.DNSRoot 'Error' $_.Exception.Message
    }

    foreach ($dc in $controllers) {
        $hostName = $dc.HostName
        if ([string]::IsNullOrWhiteSpace($hostName)) {
            Add-Result 'AD DNS registration' $dc.Name 'Error' 'Domain controller inventory returned an empty host name.'
            continue
        }
        try {
            Get-ADRootDSE -Server $hostName -ErrorAction Stop | Out-Null
            Add-Result 'Domain controller availability' $hostName 'OK' 'LDAP rootDSE query succeeded.'
        } catch {
            Add-Result 'Domain controller availability' $hostName 'Error' $_.Exception.Message
        }

        try {
            $failures = @(Get-ADReplicationFailure -Target $hostName -Scope Server -ErrorAction Stop)
            $partners = @(Get-ADReplicationPartnerMetadata -Target $hostName -Scope Server -ErrorAction Stop)
            $stale = @($partners | Where-Object {
                -not $_.LastReplicationSuccess -or
                $_.LastReplicationSuccess -lt $now.AddHours(-$ReplicationMaxAgeHours) -or
                $_.LastReplicationResult -ne 0
            })
            $status = if ($failures.Count -gt 0 -or $stale.Count -gt 0) { 'Warning' } else { 'OK' }
            $data = @(
                foreach ($failure in $failures) {
                    [pscustomobject]@{
                        Type = 'Failure'
                        Partner = $failure.Partner
                        FirstFailureTime = Format-HealthDate $failure.FirstFailureTime
                        FailureCount = $failure.FailureCount
                        ErrorCode = $failure.LastError
                    }
                }
                foreach ($partner in $partners) {
                    [pscustomobject]@{
                        Type = 'Replication partner'
                        Partner = $partner.Partner
                        Partition = $partner.Partition
                        LastReplicationSuccess = Format-HealthDate $partner.LastReplicationSuccess
                        LastReplicationResult = $partner.LastReplicationResult
                    }
                }
            )
            Add-Result 'AD replication' $hostName $status "$($failures.Count) replication failure(s); $($stale.Count) partner(s) failed or older than $ReplicationMaxAgeHours hours." $data
        } catch {
            Add-Result 'AD replication' $hostName 'Error' $_.Exception.Message
        }

        try {
            $address = @(Resolve-DnsName -Name $hostName -Type A -ErrorAction Stop |
                Where-Object { $_.Type -eq 'A' -and $_.IPAddress })
            $registered = @($srvRecords | Where-Object {
                -not [string]::IsNullOrWhiteSpace($_.NameTarget) -and $_.NameTarget.TrimEnd('.') -ieq $hostName.TrimEnd('.')
            })
            $status = if ($srvQueryFailed -or $invalidSrvRecords.Count -gt 0) { 'Partial' } elseif ($address.Count -eq 0 -or $registered.Count -eq 0) { 'Warning' } else { 'OK' }
            $detail = "A records: $($address.Count); LDAP SRV records for this controller: $($registered.Count)."
            if ($srvQueryFailed) { $detail += ' SRV query failed; see the domain DNS error.' }
            if ($invalidSrvRecords.Count -gt 0) { $detail += " $($invalidSrvRecords.Count) SRV answer(s) have no target; registration may be incomplete." }
            Add-Result 'AD DNS registration' $hostName $status $detail @($address | Select-Object Name, Type, IPAddress)
        } catch {
            Add-Result 'AD DNS registration' $hostName 'Error' $_.Exception.Message
        }

        foreach ($share in @('SYSVOL', 'NETLOGON')) {
            $path = "\\$hostName\$share"
            try {
                $available = Test-Path -LiteralPath $path -ErrorAction Stop
                $status = if ($available) { 'OK' } else { 'Warning' }
                Add-Result 'AD SYSVOL and NETLOGON' "$hostName/$share" $status "Share path accessible: $available."
            } catch {
                Add-Result 'AD SYSVOL and NETLOGON' "$hostName/$share" 'Error' $_.Exception.Message
            }
        }

        try {
            $replication = @(Get-WinEvent -ComputerName $hostName -FilterHashtable @{
                LogName = 'DFS Replication'
                StartTime = $now.AddDays(-7)
                Level = 1, 2
            } -ErrorAction Stop | Select-Object -First 100)
            $dfsr = @(Get-CimInstance -ComputerName $hostName -ClassName Win32_Service -Filter "Name='DFSR'" -ErrorAction Stop)
            if ($dfsr.Count -ne 1) { throw 'The DFS Replication service was not found.' }
            $status = if ($dfsr[0].State -ne 'Running' -or $replication.Count -gt 0) { 'Warning' } else { 'OK' }
            Add-Result 'SYSVOL DFS Replication' $hostName $status "DFSR state: $($dfsr[0].State); $($replication.Count) warning/error event(s) in the last 7 days. This does not measure replication backlog." @($replication | Select-Object @{ Name = 'TimeCreated'; Expression = { Format-HealthDate $_.TimeCreated } }, Id, LevelDisplayName, Message)
        } catch {
            if ($_.FullyQualifiedErrorId -match '^NoMatchingEventsFound') {
                try {
                    $dfsr = @(Get-CimInstance -ComputerName $hostName -ClassName Win32_Service -Filter "Name='DFSR'" -ErrorAction Stop)
                    if ($dfsr.Count -ne 1) { throw 'The DFS Replication service was not found.' }
                    $status = if ($dfsr[0].State -eq 'Running') { 'OK' } else { 'Warning' }
                    Add-Result 'SYSVOL DFS Replication' $hostName $status "DFSR state: $($dfsr[0].State); no warning/error events in the last 7 days."
                } catch {
                    Add-Result 'SYSVOL DFS Replication' $hostName 'Error' $_.Exception.Message
                }
            } else {
                Add-Result 'SYSVOL DFS Replication' $hostName 'Error' $_.Exception.Message
            }
        }

        try {
            $services = @(Get-CimInstance -ComputerName $hostName -ClassName Win32_Service -Filter "Name='W32Time'" -ErrorAction Stop)
            $remoteTime = Invoke-Command -ComputerName $hostName -ErrorAction Stop -ScriptBlock { [datetime]::UtcNow }
            if ($services.Count -ne 1 -or -not $remoteTime) { throw 'Could not read the Windows Time service and controller clock.' }
            $collectorTime = $now.ToUniversalTime()
            $offset = [math]::Abs(($remoteTime - $collectorTime).TotalMinutes)
            $status = if ($services[0].State -ne 'Running' -or $offset -gt $TimeOffsetMinutes) { 'Warning' } else { 'OK' }
            Add-Result 'Time synchronization' $hostName $status "W32Time state: $($services[0].State); UTC clock offset from collector: $([math]::Round($offset, 2)) minute(s), threshold $TimeOffsetMinutes." @(
                [pscustomobject]@{ ServiceState = $services[0].State; RemoteTimeUtc = Format-HealthDate $remoteTime; CollectorTimeUtc = Format-HealthDate $collectorTime; OffsetMinutes = [math]::Round($offset, 2) })
        } catch {
            Add-Result 'Time synchronization' $hostName 'Error' $_.Exception.Message
        }
    }
}
