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
    # Domain controller computer accounts generate most 4672 events on DCs; they are excluded from logon queries.
    $excludedSids = @('S-1-5-18', 'S-1-5-19', 'S-1-5-20')
    try {
        $excludedSids += @(Get-ADGroupMember -Identity "$($domain.DomainSID.Value)-516" -Server $domain.DNSRoot -ErrorAction Stop |
            Where-Object { $_.SID } | ForEach-Object { $_.SID.Value })
    } catch {
        Write-HealthLog -Level WARN -Message "Could not resolve domain controller accounts to exclude from logon queries: $($_.Exception.Message)"
    }
    [pscustomobject]@{ Sids = $privilegedSids; MembershipComplete = $membershipComplete; ExcludedSids = $excludedSids }
}

function Get-PrivilegedLogonQuery {
    param([int] $EventId, [string] $SidField, [string[]] $Sids, [string] $Operator, [datetime] $Since)
    $time = $Since.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ', [Globalization.CultureInfo]::InvariantCulture)
    $join = if ($Operator -eq '=') { ' or ' } else { ' and ' }
    $sidFilter = (@($Sids) | ForEach-Object { "Data[@Name='$SidField']$Operator'$_'" }) -join $join
    $query = "*[System[EventID=$EventId and TimeCreated[@SystemTime>='$time']]]"
    if ($sidFilter) { $query += " and *[EventData[$sidFilter]]" }
    $query
}

function Get-PrivilegedLogonHealth {
    param([string[]]$LogServers, [int]$LogonDays, [datetime]$now,
          [hashtable]$PrivilegedSids, [bool]$MembershipComplete,
          [string[]]$ExcludedSids = @('S-1-5-18', 'S-1-5-19', 'S-1-5-20'),
          [int]$MaxEvents = 5000)

if ($LogServers.Count -eq 0) {
    Add-Result 'Privileged logons' '-' 'NotConfigured' 'Provide -LogServers; security events are local to each queried computer.'
}
# Event log XPath queries reject long expressions, so SID filters are split into small batches.
$batchSize = 20
$since = $now.AddDays(-$LogonDays)
$queries = @()
$sids = @($PrivilegedSids.Keys | Sort-Object)
for ($i = 0; $i -lt $sids.Count; $i += $batchSize) {
    $queries += Get-PrivilegedLogonQuery -EventId 4624 -SidField 'TargetUserSid' -Sids $sids[$i..([math]::Min($i + $batchSize, $sids.Count) - 1)] -Operator '=' -Since $since
}
$excluded = @($ExcludedSids | Where-Object { $_ } | Select-Object -Unique -First $batchSize)
$queries += Get-PrivilegedLogonQuery -EventId 4672 -SidField 'SubjectUserSid' -Sids $excluded -Operator '!=' -Since $since

foreach ($server in $LogServers) {
    try {
        $events = @()
        $truncated = $false
        foreach ($query in $queries) {
            try {
                $found = @(Get-WinEvent -ComputerName $server -LogName Security -FilterXPath $query -MaxEvents $MaxEvents -ErrorAction Stop)
                if ($found.Count -ge $MaxEvents) { $truncated = $true }
                $events += $found
            } catch {
                if ($_.FullyQualifiedErrorId -notmatch '^NoMatchingEventsFound') { throw }
            }
        }
        $matches = @(
            foreach ($event in ($events | Sort-Object TimeCreated -Descending)) {
                $xml = [xml]$event.ToXml()
                $fields = @{}
                foreach ($field in $xml.Event.EventData.Data) { $fields[$field.Name] = $field.'#text' }
                $sid = if ($event.Id -eq 4624) { $fields['TargetUserSid'] } else { $fields['SubjectUserSid'] }
                [pscustomobject]@{
                    TimeCreated = Format-HealthDate $event.TimeCreated; EventId = $event.Id; SID = $sid
                    Account = if ($event.Id -eq 4624) { "$($fields['TargetDomainName'])\$($fields['TargetUserName'])" } else { "$($fields['SubjectDomainName'])\$($fields['SubjectUserName'])" }
                    LogonId = if ($event.Id -eq 4624) { $fields['TargetLogonId'] } else { $fields['SubjectLogonId'] }
                    LogonType = $fields['LogonType']; IpAddress = $fields['IpAddress']; Privileges = $fields['PrivilegeList']
                }
            }
        )
        $status = if (-not $MembershipComplete -or $truncated) { 'Partial' } else { 'OK' }
        $detail = "Events since $(Format-HealthDate $since) UTC: 4624 for resolved group members and 4672 except $($excluded.Count) excluded system/domain controller account(s). Audit policy, retention and current membership limit coverage."
        if ($truncated) { $detail += " A query reached the $MaxEvents-event limit; older matching events are omitted." }
        Add-Result 'Privileged logons' $server $status $detail $matches
    } catch {
        Add-Result 'Privileged logons' $server 'Error' $_.Exception.Message
    }
}
}
