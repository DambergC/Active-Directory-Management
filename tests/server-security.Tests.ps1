$ErrorActionPreference = 'Stop'

& {
    . (Join-Path $PSScriptRoot '../checks/Get-ServerSecurityHealth.ps1')
    . (Join-Path $PSScriptRoot '../checks/Read-HealthConfig.ps1')
    $script:results = New-Object 'System.Collections.Generic.List[object]'
    $script:scenario = 'healthy'
    function Add-Result {
        param($Check, $Target, $Status, $Detail, $Data = @())
        $script:results.Add([pscustomobject]@{ Check = $Check; Target = $Target; Status = $Status; Detail = $Detail; Data = @($Data) })
    }
    function Invoke-Command {
        param($ComputerName, $ErrorAction, $ScriptBlock)
        if ($script:scenario -eq 'remote-error') { throw 'WinRM unavailable' }
        if ($script:scenario -eq 'remote-empty') { return }
        & $ScriptBlock
    }
    function Get-NetFirewallProfile {
        param($PolicyStore, $ErrorAction)
        if ($PolicyStore -ne 'ActiveStore') { throw 'Effective firewall policy required.' }
        foreach ($name in @('Domain', 'Private', 'Public')) {
            [pscustomobject]@{ Name = $name; Enabled = -not ($script:scenario -eq 'warning' -and $name -eq 'Domain'); LogBlocked = -not ($script:scenario -eq 'logging' -and $name -eq 'Domain') }
        }
    }
    function Get-Command { param($Name, $ErrorAction) if ($script:scenario -ne 'missing-defender') { 'present' } }
    function Get-MpComputerStatus {
        param($ErrorAction)
        [pscustomobject]@{
            AMRunningMode = if ($script:scenario -eq 'passive') { 'Passive Mode' } else { 'Normal' }
            AntivirusEnabled = $true
            RealTimeProtectionEnabled = ($script:scenario -ne 'warning')
            AntivirusSignatureLastUpdated = (Get-Date).AddDays($(if ($script:scenario -eq 'stale') { -8 } else { -1 }))
        }
    }
    function Get-SmbServerConfiguration {
        param($ErrorAction)
        if ($script:scenario -eq 'smb-error') { throw 'SMB query failed' }
        [pscustomobject]@{ EnableSMB1Protocol = ($script:scenario -eq 'warning') }
    }
    function Get-ItemProperty {
        param($LiteralPath, $ErrorAction)
        if ($LiteralPath -like '*WinStations*') { return [pscustomobject]@{ UserAuthentication = if ($script:scenario -eq 'warning') { 0 } else { 1 } } }
        if ($LiteralPath -like '*Terminal Server') { return [pscustomobject]@{ fDenyTSConnections = 0 } }
        if ($LiteralPath -like '*Policies\LAPS') { return [pscustomobject]@{ BackupDirectory = 2 } }
        if ($LiteralPath -like '*AdmPwd') { return [pscustomobject]@{ AdmPwdEnabled = 1 } }
        throw "Unexpected registry path $LiteralPath"
    }
    function Test-Path {
        param($LiteralPath, $ErrorAction)
        if ($LiteralPath -like '*Policies\LAPS') { return $script:scenario -in @('healthy', 'warning') }
        return $false
    }
    function Get-CimInstance {
        param($ClassName, $ErrorAction)
        [pscustomobject]@{ DomainRole = if ($script:scenario -eq 'dc') { 5 } else { 3 } }
    }
    function Assert-Status($name, $status) {
        $row = @($script:results | Where-Object Check -eq "Server security - $name")
        if ($row.Count -ne 1 -or $row[0].Status -ne $status) { throw "Expected $name = $status, got $($row | ConvertTo-Json -Compress -Depth 4)" }
    }
    foreach ($case in @(
        @{ Scenario = 'healthy'; Expected = @('OK', 'OK', 'OK', 'OK', 'Partial') }
        @{ Scenario = 'warning'; Expected = @('Warning', 'Warning', 'Warning', 'Warning', 'Partial') }
        @{ Scenario = 'logging'; Expected = @('Warning', 'OK', 'OK', 'OK', 'NotConfigured') }
        @{ Scenario = 'stale'; Expected = @('OK', 'Warning', 'OK', 'OK', 'NotConfigured') }
        @{ Scenario = 'missing-defender'; Expected = @('OK', 'NotConfigured', 'OK', 'OK', 'NotConfigured') }
        @{ Scenario = 'passive'; Expected = @('OK', 'Partial', 'OK', 'OK', 'NotConfigured') }
        @{ Scenario = 'dc'; Expected = @('OK', 'OK', 'OK', 'OK', 'NotConfigured') }
        @{ Scenario = 'smb-error'; Expected = @('OK', 'OK', 'Error', 'OK', 'NotConfigured') }
        @{ Scenario = 'remote-error'; Expected = @('Error', 'Error', 'Error', 'Error', 'Error') }
        @{ Scenario = 'remote-empty'; Expected = @('Error', 'Error', 'Error', 'Error', 'Error') }
    )) {
        $script:results.Clear(); $script:scenario = $case.Scenario
        Get-ServerSecurityHealth -Servers @('srv01')
        $names = @('Firewall', 'Microsoft Defender', 'SMBv1', 'RDP and NLA', 'LAPS')
        for ($i = 0; $i -lt $names.Count; $i++) { Assert-Status $names[$i] $case.Expected[$i] }
    }
    $script:results.Clear()
    Get-ServerSecurityHealth -Servers @()
    if ($script:results.Count -ne 5 -or @($script:results | Where-Object Status -ne 'NotConfigured').Count) { throw 'Missing server must be NotConfigured for every check.' }

    foreach ($value in @('true', 'false')) {
        $settings = Get-HealthReportSettings ([xml]"<EnvironmentHealth><Report><ServerSecurityChecks>$value</ServerSecurityChecks></Report></EnvironmentHealth>")
        if ($settings.ServerSecurityChecks -isnot [bool] -or $settings.ServerSecurityChecks -ne [bool]::Parse($value)) { throw "Invalid parsed value for $value." }
    }
    foreach ($value in @('', 'yes', '<Value>true</Value>')) {
        $failed = $false
        try { Get-HealthReportSettings ([xml]"<EnvironmentHealth><Report><ServerSecurityChecks>$value</ServerSecurityChecks></Report></EnvironmentHealth>") | Out-Null } catch { $failed = $true }
        if (-not $failed) { throw "Invalid value accepted: $value" }
    }
    'Server security tests passed.'
}
