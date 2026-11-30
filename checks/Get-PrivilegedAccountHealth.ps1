function Get-PrivilegedAccountMembership {
    param($domain, $rootDomain)
    $privilegedSids = @{}
    $membershipComplete = $true

$groups = @(
    @{ Name = 'Domain Admins'; Sid = "$($domain.DomainSID.Value)-512"; Server = $domain.DNSRoot }
    @{ Name = 'Enterprise Admins'; Sid = "$($rootDomain.DomainSID.Value)-519"; Server = $rootDomain.DNSRoot }
    @{ Name = 'Backup Operators'; Sid = 'S-1-5-32-551'; Server = $domain.DNSRoot }
)
foreach ($group in $groups) {
    try {
        $adGroup = Get-ADGroup -Identity $group.Sid -Server $group.Server -ErrorAction Stop
        $direct = @(Get-ADGroupMember -Identity $adGroup -Server $group.Server -ErrorAction Stop)
        $effective = @(Get-ADGroupMember -Identity $adGroup -Server $group.Server -Recursive -ErrorAction Stop)
        foreach ($member in $effective) {
            if ($member.SID) { $privilegedSids[$member.SID.Value] = $true }
        }
        $data = @(
            foreach ($member in $direct) {
                [pscustomobject]@{ Membership = 'Direct'; Name = $member.Name; SamAccountName = $member.SamAccountName; ObjectClass = $member.objectClass; SID = [string]$member.SID }
            }
            foreach ($member in $effective) {
                [pscustomobject]@{ Membership = 'Effective'; Name = $member.Name; SamAccountName = $member.SamAccountName; ObjectClass = $member.objectClass; SID = [string]$member.SID }
            }
        )
        Add-Result $group.Name $group.Server 'OK' "$($direct.Count) direct, $($effective.Count) recursively resolved members." $data
    } catch {
        $membershipComplete = $false
        Add-Result $group.Name $group.Server 'Error' $_.Exception.Message
    }
}
    [pscustomobject]@{ Sids = $privilegedSids; MembershipComplete = $membershipComplete }
}

function Get-PrivilegedLogonHealth {
    param([string[]]$LogServers, [int]$LogonDays, [datetime]$now,
          [hashtable]$PrivilegedSids, [bool]$MembershipComplete)

if ($LogServers.Count -eq 0) {
    Add-Result 'Privileged logons' '-' 'NotConfigured' 'Provide -LogServers; security events are local to each queried computer.'
}
foreach ($server in $LogServers) {
    try {
        $events = @()
        try {
            $events = @(Get-WinEvent -ComputerName $server -FilterHashtable @{ LogName = 'Security'; Id = 4624, 4672; StartTime = $now.AddDays(-$LogonDays) } -ErrorAction Stop)
        } catch {
            if ($_.FullyQualifiedErrorId -notmatch '^NoMatchingEventsFound') { throw }
        }
        $matches = @(
            foreach ($event in $events) {
                $xml = [xml]$event.ToXml()
                $fields = @{}
                foreach ($field in $xml.Event.EventData.Data) { $fields[$field.Name] = $field.'#text' }
                $sid = if ($event.Id -eq 4624) { $fields['TargetUserSid'] } else { $fields['SubjectUserSid'] }
                if ($event.Id -eq 4672 -or ($sid -and $PrivilegedSids.ContainsKey($sid))) {
                    [pscustomobject]@{
                        TimeCreated = Format-HealthDate $event.TimeCreated; EventId = $event.Id; SID = $sid
                        Account = if ($event.Id -eq 4624) { "$($fields['TargetDomainName'])\$($fields['TargetUserName'])" } else { "$($fields['SubjectDomainName'])\$($fields['SubjectUserName'])" }
                        LogonId = if ($event.Id -eq 4624) { $fields['TargetLogonId'] } else { $fields['SubjectLogonId'] }
                        LogonType = $fields['LogonType']; IpAddress = $fields['IpAddress']; Privileges = $fields['PrivilegeList']
                    }
                }
            }
        )
        $status = if ($MembershipComplete) { 'OK' } else { 'Partial' }
        Add-Result 'Privileged logons' $server $status "Events since $(Format-HealthDate $now.AddDays(-$LogonDays)) UTC: 4624 for resolved group members and all 4672 events. Audit policy, retention and current membership limit coverage." $matches
    } catch {
        Add-Result 'Privileged logons' $server 'Error' $_.Exception.Message
    }
}
}
