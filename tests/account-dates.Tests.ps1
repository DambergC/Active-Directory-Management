$ErrorActionPreference = 'Stop'

& {
    . (Join-Path $PSScriptRoot '../checks/Format-HealthDate.ps1')
    . (Join-Path $PSScriptRoot '../checks/Get-PrivilegedExposureHealth.ps1')
    . (Join-Path $PSScriptRoot '../checks/Get-SecurityPostureHealth.ps1')

    $results = New-Object 'System.Collections.Generic.List[object]'
    $domain = [pscustomobject]@{
        DNSRoot = 'example.test'
        DomainSID = [pscustomobject]@{ Value = 'S-1-5-21-1-2-3' }
        DistinguishedName = 'DC=example,DC=test'
    }
    $account = [pscustomobject]@{
        Name = 'Account with dates'; SamAccountName = 'dated'
        DistinguishedName = 'CN=dated,DC=example,DC=test'; objectClass = 'user'
        Enabled = $true; ServicePrincipalName = @()
        LastLogonDate = [datetime]::Parse('2026-11-24T08:38:37.832Z').ToUniversalTime()
        PasswordLastSet = [datetime]::Parse('2026-06-02T04:43:02.853Z').ToUniversalTime()
        whenCreated = [datetime]'2025-01-01'
    }
    $missingDates = [pscustomobject]@{
        Name = 'Account without dates'; SamAccountName = 'missing'
        DistinguishedName = 'CN=missing,DC=example,DC=test'; objectClass = 'user'
        Enabled = $true; ServicePrincipalName = @()
        LastLogonDate = $null; PasswordLastSet = $null
        whenCreated = [datetime]'2025-01-01'
    }

    function Add-Result {
        param($Check, $Target, $Status, $Detail, $Data = @())
        $results.Add([pscustomobject]@{
            Check = $Check; Target = $Target; Status = $Status; Detail = $Detail; Data = @($Data)
        })
    }
    function Get-ADGroupMember {
        param($Identity, $Server, [switch]$Recursive, $ErrorAction)
        $account
        $missingDates
    }
    function Get-ADUser {
        param($Identity, $Server, $Properties, $Filter, $ErrorAction)
        if ($Identity -eq $missingDates.DistinguishedName) { return $missingDates }
        if ($Identity) { return $account }
        if ($Filter -eq 'Enabled -eq $true') { $account; $missingDates }
    }
    function Get-ADComputer {
        param($Filter, $Server, $Properties, $ErrorAction)
        if ($Filter -eq 'Enabled -eq $true') { $account }
    }
    function Get-ADDefaultDomainPasswordPolicy {
        param($Identity, $ErrorAction)
        [pscustomobject]@{ MinPasswordLength = 14; ComplexityEnabled = $true; ReversibleEncryptionEnabled = $false; LockoutThreshold = 5 }
    }
    function Get-ADOptionalFeature {
        param($Identity, $Server, $ErrorAction)
        if ($Identity -ne 'Recycle Bin Feature' -or $Server -ne $domain.DNSRoot) {
            throw 'Recycle Bin feature must be retrieved directly from the domain.'
        }
        [pscustomobject]@{ EnabledScopes = @($domain.DistinguishedName) }
    }

    $now = [datetime]'2027-03-01'
    Get-PrivilegedExposureHealth -domain $domain -rootDomain $domain -Servers @() -StaleDays 90 -now $now
    Get-SecurityPostureHealth -domain $domain -now $now

    $errors = @($results | Where-Object Status -eq 'Error')
    if ($errors.Count) { throw ($errors.Detail -join '; ') }
    $rows = @($results | ForEach-Object { $_.Data })
    $logons = @($rows | Where-Object { $null -ne $_.LastLogonDate })
    $passwords = @($rows | Where-Object { $null -ne $_.PasswordLastSet })
    if ($logons.Count -ne 6 -or $passwords.Count -ne 4) { throw 'Expected date rows are missing.' }
    foreach ($row in $logons) {
        if ($row.LastLogonDate -isnot [string] -or $row.LastLogonDate -cne '2026-11-24 08:38') {
            throw 'LastLogonDate must use yyyy-MM-dd HH:mm in UTC.'
        }
    }
    foreach ($row in $passwords) {
        if ($row.PasswordLastSet -isnot [string] -or $row.PasswordLastSet -cne '2026-06-02 04:43') {
            throw 'PasswordLastSet must use yyyy-MM-dd HH:mm in UTC.'
        }
    }
    $missing = @($rows | Where-Object SamAccountName -eq 'missing')
    if ($missing.Count -ne 3) { throw 'Expected privileged accounts without dates.' }
    foreach ($row in $missing) {
        if ($null -ne $row.LastLogonDate -or $null -ne $row.PasswordLastSet) { throw 'Missing dates must stay null.' }
    }
    $exposure = @($results | Where-Object Check -eq 'Privileged account exposure')
    if (@($exposure | Where-Object Status -ne 'Warning').Count) { throw 'Stale-account classification changed.' }
    $json = $results.ToArray() | ConvertTo-Json -Depth 10
    if ($json -match '/Date\(') { throw 'Legacy JSON dates must not appear in account results.' }
    'Account date export tests passed.'
}
