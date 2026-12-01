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
    [ValidateRange(100, 1000000)]
    [int] $PrivilegedLogonMaxEvents = 5000,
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
    [int] $LogRetentionDays = 30,
    [ValidateRange(1, 64)]
    [int] $ThrottleLimit = 8,
    [ValidateSet('Online', 'Offline', 'NoCheck')]
    [string] $CertificateRevocationMode = 'Online',
    [switch] $ServerSecurityChecks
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
    'Format-HealthDate.ps1',
    'Get-PrivilegedAccountHealth.ps1',
    'Get-ServerInventoryHealth.ps1',
    'Get-GmsaHealth.ps1',
    'Get-CertificateHealth.ps1',
    'Get-DiskSpaceHealth.ps1',
    'Get-ServerRebootHealth.ps1',
    'Get-DirectoryHealth.ps1',
    'Get-PrivilegedExposureHealth.ps1',
    'Get-ServerOperationsHealth.ps1',
    'Get-ServerSecurityHealth.ps1',
    'Get-SccmHealth.ps1',
    'Get-BackupHealth.ps1',
    'Get-SecurityPostureHealth.ps1'
)
$checkPaths = @($checkFiles | ForEach-Object { Join-Path (Join-Path $PSScriptRoot 'checks') $_ })
foreach ($path in $checkPaths) { . $path }
. (Join-Path (Join-Path $PSScriptRoot 'checks') 'Invoke-HealthTask.ps1')

# Privileged logon checks need the resolved membership, so it runs first.
Write-Host 'Resolving privileged group membership...' -ForegroundColor Cyan
$timer = [System.Diagnostics.Stopwatch]::StartNew()
$privilegedMembership = Get-PrivilegedAccountMembership -domain $domain -rootDomain $rootDomain
Write-Host ('Privileged group membership | {0} | {1:N1} s' -f $domain.DNSRoot, $timer.Elapsed.TotalSeconds) -ForegroundColor Cyan

# Returns each target, or one empty name so unconfigured checks still report NotConfigured.
function Get-TaskTargets {
    param([string[]] $Values)
    if (@($Values).Count -eq 0) { '' } else { $Values }
}

$controllerTargets = @($DomainControllers)
if ($controllerTargets.Count -eq 0) {
    try {
        $controllerTargets = @(Get-ADDomainController -Filter * -Server $domain.DNSRoot -ErrorAction Stop | ForEach-Object { $_.HostName })
    } catch {
        # Get-DirectoryHealth reports the discovery failure.
        $controllerTargets = @()
    }
}

$tasks = New-Object 'System.Collections.Generic.List[object]'
$tasks.Add((New-HealthTask 'Server inventory' $domain.DNSRoot 'Get-ServerInventoryHealth' @{ domain = $domain; NewServerDays = $NewServerDays; now = $now }))
foreach ($name in (Get-TaskTargets $controllerTargets)) {
    $dc = [string[]]@($name | Where-Object { $_ })
    $tasks.Add((New-HealthTask 'Directory health' $(if ($name) { $name } else { $domain.DNSRoot }) 'Get-DirectoryHealth' @{ domain = $domain; DomainControllers = $dc; ReplicationMaxAgeHours = $ReplicationMaxAgeHours; TimeOffsetMinutes = $TimeOffsetMinutes; now = $now }))
}
$tasks.Add((New-HealthTask 'gMSA' $domain.DNSRoot 'Get-GmsaHealth' @{ domain = $domain; GmsaTests = $GmsaTests }))
$tasks.Add((New-HealthTask 'Security posture' $domain.DNSRoot 'Get-SecurityPostureHealth' @{ domain = $domain; StaleDays = $StaleDays; KrbtgtMaxAgeDays = $KrbtgtMaxAgeDays; MinPasswordLength = $MinPasswordLength; now = $now }))
$tasks.Add((New-HealthTask 'Certificate authorities and templates' $domain.DNSRoot 'Get-CertificateHealth' @{ Servers = @(); CertificateAuthorities = $CertificateAuthorities; ExpectedCertificateTemplates = $ExpectedCertificateTemplates; domain = $domain; CertificateDays = $CertificateDays; now = $now; Scope = 'Shared' }))
$tasks.Add((New-HealthTask 'Privileged account exposure' $domain.DNSRoot 'Get-PrivilegedExposureHealth' @{ domain = $domain; rootDomain = $rootDomain; AdditionalPrivilegedGroups = $AdditionalPrivilegedGroups; Servers = @(); StaleDays = $StaleDays; now = $now; Scope = 'Shared' }))
foreach ($name in (Get-TaskTargets $Servers)) {
    $server = [string[]]@($name | Where-Object { $_ })
    $target = if ($name) { $name } else { '-' }
    $tasks.Add((New-HealthTask 'Certificates' $target 'Get-CertificateHealth' @{ Servers = $server; domain = $domain; CertificateDays = $CertificateDays; now = $now; RevocationMode = $CertificateRevocationMode; Scope = 'Server' }))
    $tasks.Add((New-HealthTask 'Last reboot' $target 'Get-ServerRebootHealth' @{ Servers = $server }))
    $tasks.Add((New-HealthTask 'Server operations' $target 'Get-ServerOperationsHealth' @{ Servers = $server; CriticalServices = $CriticalServices; EventCollectors = @(); EventLogMaxPercent = $EventLogMaxPercent; Scope = 'Server' }))
    if ($ServerSecurityChecks) {
        $tasks.Add((New-HealthTask 'Server security' $target 'Get-ServerSecurityHealth' @{ Servers = $server }))
    }
    $tasks.Add((New-HealthTask 'Local Administrators' $target 'Get-PrivilegedExposureHealth' @{ domain = $domain; rootDomain = $rootDomain; Servers = $server; StaleDays = $StaleDays; now = $now; Scope = 'Server' }))
    if (-not $CapacityHistoryPath) {
        $tasks.Add((New-HealthTask 'Disk space' $target 'Get-DiskSpaceHealth' @{ Servers = $server; DiskFreePercent = $DiskFreePercent; now = $now; Scope = 'Server' }))
    }
}
if ($CapacityHistoryPath) {
    # One task keeps reads and writes of the shared history file consistent.
    $tasks.Add((New-HealthTask 'Disk space and trends' 'all servers' 'Get-DiskSpaceHealth' @{ Servers = $Servers; DiskFreePercent = $DiskFreePercent; CapacityHistoryPath = $CapacityHistoryPath; CapacityTrendDays = $CapacityTrendDays; CapacityTrendDropPercent = $CapacityTrendDropPercent; now = $now }))
} else {
    $tasks.Add((New-HealthTask 'Disk capacity trend' '-' 'Get-DiskSpaceHealth' @{ Servers = @(); now = $now; Scope = 'Shared' }))
}
foreach ($name in (Get-TaskTargets $EventCollectors)) {
    $collector = [string[]]@($name | Where-Object { $_ })
    $tasks.Add((New-HealthTask 'Windows Event Forwarding' $(if ($name) { $name } else { '-' }) 'Get-ServerOperationsHealth' @{ Servers = @(); CriticalServices = @(); EventCollectors = $collector; EventLogMaxPercent = $EventLogMaxPercent; Scope = 'Shared' }))
}
$tasks.Add((New-HealthTask 'SCCM version' $(if ($SccmProvider) { $SccmProvider } else { '-' }) 'Get-SccmHealth' @{ SccmProvider = $SccmProvider; SiteCode = $SiteCode }))
$tasks.Add((New-HealthTask 'SCCM backup' $(if ($SccmProvider) { $SccmProvider } else { '-' }) 'Get-BackupHealth' @{ SccmProvider = $SccmProvider; SiteCode = $SiteCode; BackupMaxAgeDays = $BackupMaxAgeDays; now = $now }))
foreach ($name in (Get-TaskTargets $LogServers)) {
    $server = [string[]]@($name | Where-Object { $_ })
    $tasks.Add((New-HealthTask 'Privileged logons' $(if ($name) { $name } else { '-' }) 'Get-PrivilegedLogonHealth' @{ LogServers = $server; LogonDays = $LogonDays; now = $now; PrivilegedSids = $privilegedMembership.Sids; MembershipComplete = $privilegedMembership.MembershipComplete; ExcludedSids = $privilegedMembership.ExcludedSids; MaxEvents = $PrivilegedLogonMaxEvents }))
}

$modules = @(if (Get-Module ActiveDirectory) { 'ActiveDirectory' })
foreach ($result in (Invoke-HealthTaskQueue -Tasks $tasks.ToArray() -ScriptFiles $checkPaths -ThrottleLimit $ThrottleLimit -Modules $modules)) {
    $results.Add($result)
}

$summary = $results | Group-Object Status | ForEach-Object { "$($_.Name)=$($_.Count)" }
Write-HealthLog "Run finished. $($summary -join ' ')"
$results.ToArray()
