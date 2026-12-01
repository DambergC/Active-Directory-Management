function Get-PrivilegedExposureHealth {
    param(
        $domain,
        $rootDomain,
        [string[]] $AdditionalPrivilegedGroups,
        [string[]] $Servers,
        [int] $StaleDays,
        [datetime] $now,
        [ValidateSet('All', 'Server', 'Shared')] [string] $Scope = 'All'
    )

    $groups = @(
        [pscustomobject]@{ Name = 'Domain Admins'; Identity = "$($domain.DomainSID.Value)-512"; Server = $domain.DNSRoot }
        [pscustomobject]@{ Name = 'Enterprise Admins'; Identity = "$($rootDomain.DomainSID.Value)-519"; Server = $rootDomain.DNSRoot }
        [pscustomobject]@{ Name = 'Backup Operators'; Identity = 'S-1-5-32-551'; Server = $domain.DNSRoot }
    )
    foreach ($name in $AdditionalPrivilegedGroups) {
        $groups += [pscustomobject]@{ Name = $name; Identity = $name; Server = $domain.DNSRoot }
    }

    if ($Scope -eq 'Server') { $groups = @() }
    $cutoff = $now.AddDays(-$StaleDays)
    foreach ($group in $groups) {
        try {
            $members = @(Get-ADGroupMember -Identity $group.Identity -Server $group.Server -Recursive -ErrorAction Stop)
            $data = @(
                foreach ($member in $members) {
                    if ($member.objectClass -eq 'user') {
                        try {
                            $user = Get-ADUser -Identity $member.DistinguishedName -Server $group.Server -Properties Enabled, LastLogonDate, PasswordLastSet, ServicePrincipalName -ErrorAction Stop
                            $stale = -not $user.LastLogonDate -or $user.LastLogonDate -lt $cutoff
                            $serviceAccount = @($user.ServicePrincipalName).Count -gt 0
                            $reviews = @(
                                if (-not $user.Enabled) { 'Privileged account is disabled but remains a group member' }
                                if ($stale) { "No logon within $StaleDays days or no replicated logon timestamp" }
                                if ($serviceAccount) { 'Privileged account has a service principal name' }
                            )
                            [pscustomobject]@{
                                Name = $user.Name
                                SamAccountName = $user.SamAccountName
                                ObjectClass = $member.objectClass
                                Enabled = $user.Enabled
                                LastLogonDate = Format-HealthDate $user.LastLogonDate
                                PasswordLastSet = Format-HealthDate $user.PasswordLastSet
                                HasServicePrincipalName = $serviceAccount
                                Review = $reviews -join '; '
                            }
                        } catch {
                            [pscustomobject]@{ Name = $member.Name; SamAccountName = $member.SamAccountName; ObjectClass = $member.objectClass; Review = "Account detail query failed: $($_.Exception.Message)" }
                        }
                    } else {
                        $serviceAccount = $member.objectClass -in @('msDS-GroupManagedServiceAccount', 'msDS-ManagedServiceAccount')
                        [pscustomobject]@{
                            Name = $member.Name
                            SamAccountName = $member.SamAccountName
                            ObjectClass = $member.objectClass
                            Review = if ($serviceAccount) { 'Managed service account is a privileged group member' } else { '' }
                        }
                    }
                }
            )
            $review = @($data | Where-Object { $_.Review })
            $incomplete = @($review | Where-Object { $_.Review -like 'Account detail query failed:*' })
            $status = if ($incomplete.Count -gt 0) { 'Partial' } elseif ($review.Count -gt 0) { 'Warning' } else { 'OK' }
            Add-Result 'Privileged account exposure' $group.Name $status "$($members.Count) effective member(s); $($review.Count) account(s) require role-model review; $($incomplete.Count) account detail query(s) incomplete." $data
        } catch {
            Add-Result 'Privileged account exposure' $group.Name 'Error' $_.Exception.Message
        }
    }

    if ($Scope -eq 'Shared') { return }
    if ($Servers.Count -eq 0) {
        Add-Result 'Local Administrators membership' '-' 'NotConfigured' 'Provide -Servers with critical servers to inventory their local Administrators groups.'
    }
    $domainControllers = @()
    if ($Servers.Count -gt 0) {
        try {
            $domainControllers = @(Get-ADDomainController -Filter * -Server $domain.DNSRoot -ErrorAction Stop)
        } catch {
            Add-Result 'Local Administrators membership' $domain.DNSRoot 'Error' "Could not identify domain controllers before checking local group membership: $($_.Exception.Message)"
        }
    }
    foreach ($server in $Servers) {
        try {
            $dc = @($domainControllers | Where-Object { $_.HostName -ieq $server -or $_.Name -ieq $server })
            if ($dc.Count -gt 0) {
                $members = @(Get-ADGroupMember -Identity 'S-1-5-32-544' -Server $dc[0].HostName -ErrorAction Stop |
                    Select-Object Name, SamAccountName, objectClass, SID)
                $source = 'Active Directory Builtin Administrators group'
            } else {
                $members = @(Invoke-Command -ComputerName $server -ErrorAction Stop -ScriptBlock {
                    $sid = [System.Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
                    $group = Get-LocalGroup -SID $sid -ErrorAction Stop
                    Get-LocalGroupMember -Group $group.Name -ErrorAction Stop |
                        Select-Object Name, ObjectClass, PrincipalSource, SID
                })
                $source = 'Local Administrators group'
            }
            Add-Result 'Local Administrators membership' $server 'OK' "$source inventory only; compare $($members.Count) member(s) with the approved role model." $members
        } catch {
            Add-Result 'Local Administrators membership' $server 'Error' $_.Exception.Message
        }
    }
}
