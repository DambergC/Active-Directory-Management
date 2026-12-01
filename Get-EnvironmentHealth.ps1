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
    [string] $ConfigPath,
    [string[]] $DomainControllers = @(),
    [string[]] $Servers = @(),
    [string[]] $LogServers = @(),
    [string[]] $EventCollectors = @(),
    [string[]] $AdditionalPrivilegedGroups = @(),
    [string[]] $CertificateAuthorities = @(),
    [string[]] $ExpectedCertificateTemplates = @(),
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
    [ValidateRange(1, 8760)]
    [int] $ReplicationMaxAgeHours = 24,
    [ValidateRange(1, 1440)]
    [int] $TimeOffsetMinutes = 5,
    [ValidateRange(1, 99)]
    [int] $DiskFreePercent = 20,
    [ValidateRange(1, 100)]
    [int] $EventLogMaxPercent = 90,
    [string[]] $CriticalServices = @('EventLog', 'LanmanServer', 'W32Time', 'Winmgmt', 'WinRM'),
    [string] $CapacityHistoryPath,
    [ValidateRange(1, 3650)]
    [int] $CapacityTrendDays = 7,
    [ValidateRange(1, 99)]
    [int] $CapacityTrendDropPercent = 10,
    [ValidateRange(1, 3650)]
    [int] $StaleDays = 90,
    [ValidateRange(1, 3650)]
    [int] $KrbtgtMaxAgeDays = 180,
    [ValidateRange(1, 128)]
    [int] $MinPasswordLength = 12,
    [string] $LogPath = (Join-Path $PSScriptRoot 'Logs'),
    [ValidateRange(1, 3650)]
    [int] $LogRetentionDays = 30
)

$ErrorActionPreference = 'Stop'
if ($ConfigPath) {
    . (Join-Path (Join-Path $PSScriptRoot 'checks') 'Read-HealthConfig.ps1')
    $config = Read-HealthConfig -Path $ConfigPath
    $parameters = Get-HealthReportSettings -Config $config
    foreach ($key in $PSBoundParameters.Keys) {
        if ($key -ne 'ConfigPath') { $parameters[$key] = $PSBoundParameters[$key] }
    }
    & $PSCommandPath @parameters
    return
}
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
    $level = switch ($Status) { 'Error' { 'ERROR' } 'OK' { 'INFO' } default { 'WARN' } }
    Write-HealthLog -Level $level -Message "$Check | $Target | $Status | $Detail"
}

. (Join-Path (Join-Path $PSScriptRoot 'checks') 'Write-HealthLog.ps1')
. (Join-Path (Join-Path $PSScriptRoot 'checks') 'Format-HealthDate.ps1')
try {
    Initialize-HealthLog -LogPath $LogPath -RetentionDays $LogRetentionDays
} catch {
    Write-Warning "Logging disabled: $($_.Exception.Message)"
    $script:HealthLogFile = $null
}
Write-HealthLog "Run started. Servers=$($Servers.Count) LogServers=$($LogServers.Count) Sccm=$([bool]$SccmProvider)"

if (($SccmProvider -and -not $SiteCode) -or ($SiteCode -and -not $SccmProvider)) {
    throw 'Specify both -SccmProvider and -SiteCode, or neither.'
}

try {
    Import-Module ActiveDirectory -ErrorAction Stop
    $domain = Get-ADDomain -ErrorAction Stop
    $forest = Get-ADForest -ErrorAction Stop
    $rootDomain = Get-ADDomain -Identity $forest.RootDomain -ErrorAction Stop
} catch {
    Write-HealthLog -Level ERROR -Message "Active Directory initialization failed: $($_.Exception.Message)"
    throw "Active Directory initialization failed: $($_.Exception.Message)"
}

$checkFiles = @(
    'Get-PrivilegedAccountHealth.ps1',
    'Get-ServerInventoryHealth.ps1',
    'Get-GmsaHealth.ps1',
    'Get-CertificateHealth.ps1',
    'Get-DiskSpaceHealth.ps1',
    'Get-ServerRebootHealth.ps1',
    'Get-DirectoryHealth.ps1',
    'Get-PrivilegedExposureHealth.ps1',
    'Get-ServerOperationsHealth.ps1',
    'Get-SccmHealth.ps1',
    'Get-BackupHealth.ps1',
    'Get-SecurityPostureHealth.ps1'
)
foreach ($file in $checkFiles) {
    . (Join-Path (Join-Path $PSScriptRoot 'checks') $file)
}

$privilegedMembership = Get-PrivilegedAccountMembership -domain $domain -rootDomain $rootDomain
Get-ServerInventoryHealth -domain $domain -NewServerDays $NewServerDays -now $now
Get-DirectoryHealth -domain $domain -DomainControllers $DomainControllers -ReplicationMaxAgeHours $ReplicationMaxAgeHours -TimeOffsetMinutes $TimeOffsetMinutes -now $now
Get-GmsaHealth -domain $domain -GmsaTests $GmsaTests
Get-SecurityPostureHealth -domain $domain -StaleDays $StaleDays -KrbtgtMaxAgeDays $KrbtgtMaxAgeDays -MinPasswordLength $MinPasswordLength -now $now
Get-CertificateHealth -Servers $Servers -CertificateAuthorities $CertificateAuthorities -ExpectedCertificateTemplates $ExpectedCertificateTemplates -domain $domain -CertificateDays $CertificateDays -now $now
Get-DiskSpaceHealth -Servers $Servers -DiskFreePercent $DiskFreePercent -CapacityHistoryPath $CapacityHistoryPath -CapacityTrendDays $CapacityTrendDays -CapacityTrendDropPercent $CapacityTrendDropPercent -now $now
Get-ServerRebootHealth -Servers $Servers
Get-ServerOperationsHealth -Servers $Servers -CriticalServices $CriticalServices -EventCollectors $EventCollectors -EventLogMaxPercent $EventLogMaxPercent
Get-SccmHealth -SccmProvider $SccmProvider -SiteCode $SiteCode
Get-BackupHealth -SccmProvider $SccmProvider -SiteCode $SiteCode -BackupMaxAgeDays $BackupMaxAgeDays -now $now
Get-PrivilegedExposureHealth -domain $domain -rootDomain $rootDomain -AdditionalPrivilegedGroups $AdditionalPrivilegedGroups -Servers $Servers -StaleDays $StaleDays -now $now
Get-PrivilegedLogonHealth -LogServers $LogServers -LogonDays $LogonDays -now $now `
    -PrivilegedSids $privilegedMembership.Sids -MembershipComplete $privilegedMembership.MembershipComplete

$summary = $results | Group-Object Status | ForEach-Object { "$($_.Name)=$($_.Count)" }
Write-HealthLog "Run finished. $($summary -join ' ')"
$results.ToArray()
