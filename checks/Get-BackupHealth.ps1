function Get-BackupHealth {
    param(
        [string] $SccmProvider,
        [string] $SiteCode,
        [string[]] $BackupServers,
        [int] $BackupMaxAgeDays,
        [datetime] $now
    )
    if (-not $SccmProvider) {
        Add-Result 'SCCM backup' '-' 'NotConfigured' 'Provide -SccmProvider and -SiteCode.'
    } else {
        $namespace = "root/SMS/site_$SiteCode"
        try {
            $start = $now.AddDays(-$BackupMaxAgeDays).ToUniversalTime().ToString('yyyyMMddHHmmss.000000+000')
            $messages = @(Get-CimInstance -ComputerName $SccmProvider -Namespace $namespace -ClassName SMS_StatusMessage -Filter "Component='SMS_SITE_BACKUP' AND SiteCode='$SiteCode' AND Time >= '$start'" -ErrorAction Stop |
                Sort-Object Time -Descending)
            $success = @($messages | Where-Object { $_.MessageID -eq 5035 } | Select-Object -First 1)
            $problems = @($messages | Where-Object { $_.Severity -in @(2147483648, 3221225472) -and ($success.Count -eq 0 -or $_.Time -gt $success[0].Time) })
            $status = if ($success.Count -eq 0 -or $problems.Count -gt 0) { 'Warning' } else { 'OK' }
            Add-Result 'SCCM backup' $SiteCode $status "Status messages within $BackupMaxAgeDays days: $($success.Count) success (5035), $($problems.Count) subsequent warnings/errors. This does not verify the current run or recoverability." @($messages | Select-Object @{ Name = 'Time'; Expression = { Format-HealthDate $_.Time } }, MessageID, Severity, MachineName, Component)
        } catch {
            Add-Result 'SCCM backup' $SiteCode 'Error' $_.Exception.Message
        }
    }

    if ($BackupServers.Count -eq 0) {
        Add-Result 'Windows Server Backup' '-' 'NotConfigured' 'Provide -BackupServers to inspect the Windows Server Backup operational log.'
    }
    foreach ($server in $BackupServers) {
        try {
            $events = @(Invoke-Command -ComputerName $server -ArgumentList $now.AddDays(-$BackupMaxAgeDays) -ErrorAction Stop -ScriptBlock {
                param($Since)
                try {
                    Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Backup/Operational'; StartTime = $Since } -MaxEvents 500 -ErrorAction Stop |
                        Select-Object TimeCreated, Id, LevelDisplayName, Message
                } catch {
                    if ($_.FullyQualifiedErrorId -notmatch '^NoMatchingEventsFound') { throw }
                }
            } | Sort-Object TimeCreated -Descending)
            $success = @($events | Where-Object { $_.Id -eq 4 } | Select-Object -First 1)
            $issues = @($events | Where-Object {
                $_.LevelDisplayName -in @('Warning', 'Error', 'Critical') -and
                ($success.Count -eq 0 -or $_.TimeCreated -gt $success[0].TimeCreated)
            })
            $status = if ($success.Count -eq 0 -or $issues.Count -gt 0) { 'Warning' } else { 'OK' }
            Add-Result 'Windows Server Backup' $server $status "Within $BackupMaxAgeDays days: $($success.Count) success event(s), $($issues.Count) later warning/error event(s). Job success does not prove recoverability." @($events | Select-Object @{ Name = 'TimeCreated'; Expression = { Format-HealthDate $_.TimeCreated } }, Id, LevelDisplayName, Message)
        } catch {
            Add-Result 'Windows Server Backup' $server 'Error' $_.Exception.Message
        }
    }

    Add-Result 'Backup off-site and immutable copies' '-' 'NotConfigured' 'No provider-neutral interface exists for off-site or immutable-copy verification; configure a backup-product integration before treating these controls as checked.'
    Add-Result 'Backup restore tests' '-' 'NotConfigured' 'No provider-neutral interface exists for scheduled restore-test evidence; backup job success is not a recoverability test.'
}
