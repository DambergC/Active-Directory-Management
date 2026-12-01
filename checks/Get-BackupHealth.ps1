function Get-BackupHealth {
    param(
        [string] $SccmProvider,
        [string] $SiteCode,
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

}
