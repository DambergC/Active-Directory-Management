<#
.SYNOPSIS
    Collects read-only AD, server and Configuration Manager health information.
.DESCRIPTION
    Returns one object per check and target. Status is OK, Warning, Error,
    Partial or NotConfigured. Data contains the underlying observations.
    See README.md for scope, prerequisites and limitations.
.EXAMPLE
    .\Get-EnvironmentHealth.ps1 -Servers 'srv01','srv02' -SccmProvider 'sccm01' -SiteCode 'ABC'
#>
[CmdletBinding()]
param(
    [string[]] $Servers = @(),
    [string[]] $LogServers = @(),
    [hashtable] $GmsaTests = @{},
    [string] $SccmProvider,
    [ValidatePattern('^[A-Za-z0-9]{3}$')]
    [string] $SiteCode,
    [ValidateRange(1, 3650)]
    [int] $NewServerDays = 30,
    [ValidateRange(1, 3650)]
    [int] $CertificateDays = 60,
    [ValidateRange(1, 3650)]
    [int] $LogonDays = 1,
    [ValidateRange(1, 3650)]
    [int] $BackupMaxAgeDays = 2,
    [ValidateRange(1, 99)]
    [int] $DiskFreePercent = 20
)

$ErrorActionPreference = 'Stop'
$now = Get-Date
$results = New-Object 'System.Collections.Generic.List[object]'

function Add-Result {
    param([string] $Check, [string] $Target, [string] $Status,
          [string] $Detail, [object[]] $Data = @())
    $script:results.Add([pscustomobject]@{
        Check = $Check
        Target = $Target
        Status = $Status
        Detail = $Detail
        Data = @($Data)
    })
}

if (($SccmProvider -and -not $SiteCode) -or ($SiteCode -and -not $SccmProvider)) {
    throw 'Specify both -SccmProvider and -SiteCode, or neither.'
}

try {
    Import-Module ActiveDirectory -ErrorAction Stop
    $domain = Get-ADDomain -ErrorAction Stop
    $forest = Get-ADForest -ErrorAction Stop
    $rootDomain = Get-ADDomain -Identity $forest.RootDomain -ErrorAction Stop
} catch {
    throw "Active Directory initialization failed: $($_.Exception.Message)"
}

$checkFiles = @(
    'Get-PrivilegedAccountHealth.ps1',
    'Get-ServerInventoryHealth.ps1',
    'Get-GmsaHealth.ps1',
    'Get-CertificateHealth.ps1',
    'Get-DiskSpaceHealth.ps1',
    'Get-ServerRebootHealth.ps1',
    'Get-SccmHealth.ps1',
    'Get-BackupHealth.ps1'
)
foreach ($file in $checkFiles) {
    . (Join-Path (Join-Path $PSScriptRoot 'checks') $file)
}

$privilegedMembership = Get-PrivilegedAccountMembership -domain $domain -rootDomain $rootDomain
Get-ServerInventoryHealth -domain $domain -NewServerDays $NewServerDays -now $now
Get-GmsaHealth -domain $domain -GmsaTests $GmsaTests
Get-CertificateHealth -Servers $Servers -CertificateDays $CertificateDays -now $now
Get-DiskSpaceHealth -Servers $Servers -DiskFreePercent $DiskFreePercent
Get-ServerRebootHealth -Servers $Servers
Get-SccmHealth -SccmProvider $SccmProvider -SiteCode $SiteCode
Get-BackupHealth -SccmProvider $SccmProvider -SiteCode $SiteCode -BackupMaxAgeDays $BackupMaxAgeDays -now $now
Get-PrivilegedLogonHealth -LogServers $LogServers -LogonDays $LogonDays -now $now `
    -PrivilegedSids $privilegedMembership.Sids -MembershipComplete $privilegedMembership.MembershipComplete

$results.ToArray()
