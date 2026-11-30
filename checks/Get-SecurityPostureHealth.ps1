function Get-SecurityPostureHealth {
    param(
        $domain,
        [int] $StaleDays = 90,
        [int] $KrbtgtMaxAgeDays = 180,
        [int] $MinPasswordLength = 12,
        $now
    )

    $server = $domain.DNSRoot
    $cutoff = $now.AddDays(-$StaleDays)

    function Add-FindingResult {
        param([string] $Name, [object[]] $Found, [string] $Problem)
        $Found = @($Found)
        if ($Found.Count -gt 0) {
            Add-Result $Name $server 'Warning' "$($Found.Count) $Problem" $Found
        } else {
            Add-Result $Name $server 'OK' "No $Problem"
        }
    }

    try {
        $krbtgt = Get-ADUser -Identity "$($domain.DomainSID.Value)-502" -Server $server -Properties PasswordLastSet -ErrorAction Stop
        $age = [int]($now - $krbtgt.PasswordLastSet).TotalDays
        $status = if ($age -gt $KrbtgtMaxAgeDays) { 'Warning' } else { 'OK' }
        Add-Result 'krbtgt password age' $server $status "krbtgt password last set $age days ago (threshold $KrbtgtMaxAgeDays)." @(
            [pscustomobject]@{ PasswordLastSet = if ($krbtgt.PasswordLastSet) { $krbtgt.PasswordLastSet.ToUniversalTime().ToString('o') } else { $null }; AgeDays = $age })
    } catch { Add-Result 'krbtgt password age' $server 'Error' $_.Exception.Message }

    try {
        $admin = Get-ADUser -Identity "$($domain.DomainSID.Value)-500" -Server $server -Properties LastLogonDate -ErrorAction Stop
        $status = if ($admin.Enabled) { 'Warning' } else { 'OK' }
        Add-Result 'Built-in Administrator' $server $status "RID-500 account '$($admin.SamAccountName)' enabled: $($admin.Enabled). Prefer disabling it or monitoring its use." @(
            [pscustomobject]@{ SamAccountName = $admin.SamAccountName; Enabled = $admin.Enabled; LastLogonDate = if ($admin.LastLogonDate) { $admin.LastLogonDate.ToUniversalTime().ToString('o') } else { $null } })
    } catch { Add-Result 'Built-in Administrator' $server 'Error' $_.Exception.Message }

    try {
        $users = @(Get-ADUser -Filter 'Enabled -eq $true' -Server $server -Properties LastLogonDate, whenCreated -ErrorAction Stop |
            Where-Object { $_.whenCreated -lt $cutoff -and (-not $_.LastLogonDate -or $_.LastLogonDate -lt $cutoff) })
        $computers = @(Get-ADComputer -Filter 'Enabled -eq $true' -Server $server -Properties LastLogonDate, whenCreated -ErrorAction Stop |
            Where-Object { $_.whenCreated -lt $cutoff -and (-not $_.LastLogonDate -or $_.LastLogonDate -lt $cutoff) })
        $data = @(
            $users | ForEach-Object { [pscustomobject]@{ Type = 'User'; Name = $_.SamAccountName; LastLogonDate = if ($_.LastLogonDate) { $_.LastLogonDate.ToUniversalTime().ToString('o') } else { $null } } }
            $computers | ForEach-Object { [pscustomobject]@{ Type = 'Computer'; Name = $_.SamAccountName; LastLogonDate = if ($_.LastLogonDate) { $_.LastLogonDate.ToUniversalTime().ToString('o') } else { $null } } }
        )
        $status = if ($data.Count -gt 0) { 'Warning' } else { 'OK' }
        Add-Result 'Stale enabled accounts' $server $status "$($users.Count) users and $($computers.Count) computers enabled with no logon for $StaleDays days (LastLogonDate is replicated approximately)." $data
    } catch { Add-Result 'Stale enabled accounts' $server 'Error' $_.Exception.Message }

    $userChecks = @(
        @{ Name = 'Password never expires'; Filter = 'Enabled -eq $true -and PasswordNeverExpires -eq $true'; Problem = 'enabled users with PasswordNeverExpires set.' }
        @{ Name = 'Password not required'; Filter = 'Enabled -eq $true -and PasswordNotRequired -eq $true'; Problem = 'enabled users with PasswordNotRequired set.' }
        @{ Name = 'Kerberos pre-auth disabled'; Filter = 'Enabled -eq $true -and DoesNotRequirePreAuth -eq $true'; Problem = 'enabled users without Kerberos pre-authentication (AS-REP roastable).' }
        @{ Name = 'Kerberoastable users'; Filter = 'Enabled -eq $true -and ServicePrincipalName -like "*"'; Problem = 'enabled user accounts with an SPN (Kerberoastable).' }
    )
    foreach ($c in $userChecks) {
        try {
            $found = @(Get-ADUser -Filter $c.Filter -Server $server -ErrorAction Stop | Select-Object SamAccountName, Name)
            Add-FindingResult $c.Name $found $c.Problem
        } catch { Add-Result $c.Name $server 'Error' $_.Exception.Message }
    }

    try {
        $dcOu = "OU=Domain Controllers,$($domain.DistinguishedName)"
        $found = @(
            Get-ADUser -Filter 'TrustedForDelegation -eq $true' -Server $server -ErrorAction Stop | Select-Object SamAccountName, @{ n = 'Type'; e = { 'User' } }
            Get-ADComputer -Filter 'TrustedForDelegation -eq $true' -Server $server -ErrorAction Stop |
                Where-Object { $_.DistinguishedName -notlike "*,$dcOu" } | Select-Object SamAccountName, @{ n = 'Type'; e = { 'Computer' } }
        )
        Add-FindingResult 'Unconstrained delegation' $found 'non-domain-controller accounts trusted for unconstrained delegation.'
    } catch { Add-Result 'Unconstrained delegation' $server 'Error' $_.Exception.Message }

    try {
        $policy = Get-ADDefaultDomainPasswordPolicy -Identity $server -ErrorAction Stop
        $issues = @()
        if ($policy.MinPasswordLength -lt $MinPasswordLength) { $issues += "MinPasswordLength $($policy.MinPasswordLength) < $MinPasswordLength" }
        if (-not $policy.ComplexityEnabled) { $issues += 'Complexity disabled' }
        if ($policy.ReversibleEncryptionEnabled) { $issues += 'Reversible encryption enabled' }
        if ($policy.LockoutThreshold -eq 0) { $issues += 'No account lockout threshold' }
        $status = if ($issues.Count -gt 0) { 'Warning' } else { 'OK' }
        $detail = if ($issues) { $issues -join '; ' } else { 'Default domain password policy meets the baseline. Fine-grained policies are not evaluated.' }
        Add-Result 'Password policy' $server $status $detail @($policy | Select-Object MinPasswordLength, ComplexityEnabled, LockoutThreshold, ReversibleEncryptionEnabled)
    } catch { Add-Result 'Password policy' $server 'Error' $_.Exception.Message }

    try {
        $feature = Get-ADOptionalFeature -Filter 'Name -eq "Recycle Bin Feature"' -Server $server -ErrorAction Stop
        $enabled = [bool]($feature -and $feature.EnabledScopes.Count -gt 0)
        $status = if ($enabled) { 'OK' } else { 'Warning' }
        Add-Result 'AD Recycle Bin' $server $status "AD Recycle Bin enabled: $enabled."
    } catch { Add-Result 'AD Recycle Bin' $server 'Error' $_.Exception.Message }
}
