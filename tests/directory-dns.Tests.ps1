$ErrorActionPreference = 'Stop'

& {
    . (Join-Path $PSScriptRoot '../checks/Format-HealthDate.ps1')
    . (Join-Path $PSScriptRoot '../checks/Get-DirectoryHealth.ps1')

    $script:results = New-Object 'System.Collections.Generic.List[object]'
    $script:scenario = 'additional'
    $domain = [pscustomobject]@{ DNSRoot = 'example.test' }
    function Add-Result {
        param($Check, $Target, $Status, $Detail, $Data = @())
        $script:results.Add([pscustomobject]@{
            Check = $Check; Target = $Target; Status = $Status; Detail = $Detail; Data = @($Data)
        })
    }
    function Get-ADDomainController {
        param($Filter, $Identity, $Server, $ErrorAction)
        if ($Identity -eq 'missing') { throw 'DC lookup failed' }
        if ($Identity -eq 'dc02') { return [pscustomobject]@{ HostName = 'dc02.example.test'; Name = 'dc02' } }
        [pscustomobject]@{ HostName = 'dc01.example.test'; Name = 'dc01' }
    }
    function Resolve-DnsName {
        param($Name, $Type, $ErrorAction)
        if ($Type -eq 'SRV') {
            if ($script:scenario -eq 'failure') { throw 'SRV lookup failed' }
            if ($script:scenario -eq 'missing') {
                [pscustomobject]@{ Type = 'SRV'; Section = 'Answer'; NameTarget = 'dc02.example.test.' }
            } elseif ($script:scenario -eq 'invalid') {
                [pscustomobject]@{ Type = 'SRV'; Section = 'Answer'; NameTarget = $null }
            } else {
                [pscustomobject]@{ Type = 'SRV'; Section = 'Answer'; NameTarget = 'DC01.example.test.' }
            }
            [pscustomobject]@{ Type = 'A'; Section = 'Additional'; IPAddress = '192.0.2.1' }
            [pscustomobject]@{ Type = 'AAAA'; Section = 'Additional'; IPAddress = '2001:db8::1' }
        } elseif ($script:scenario -eq 'noaddress') {
            [pscustomobject]@{ Type = 'CNAME'; Section = 'Answer'; NameTarget = 'alias.example.test.' }
        } else {
            [pscustomobject]@{ Type = 'A'; Section = 'Answer'; IPAddress = '192.0.2.1'; Name = $Name }
        }
    }
    function Get-ADRootDSE { param($Server, $ErrorAction) [pscustomobject]@{} }
    function Get-ADReplicationFailure { param($Target, $Scope, $ErrorAction) }
    function Get-ADReplicationPartnerMetadata { param($Target, $Scope, $ErrorAction) }
    function Test-Path { param($LiteralPath, $ErrorAction) $true }
    function Get-WinEvent { param($ComputerName, $FilterHashtable, $ErrorAction) }
    function Get-CimInstance { param($ComputerName, $ClassName, $Filter, $ErrorAction) [pscustomobject]@{ State = 'Running' } }
    function Invoke-Command { param($ComputerName, $ScriptBlock, $ErrorAction) [datetime]::UtcNow }

    foreach ($case in @(
        @{ Scenario = 'additional'; Status = 'OK'; Detail = 'A records: 1; LDAP SRV records for this controller: 1.' }
        @{ Scenario = 'missing'; Status = 'Warning'; Detail = 'LDAP SRV records for this controller: 0.' }
        @{ Scenario = 'noaddress'; Status = 'Warning'; Detail = 'A records: 0;' }
        @{ Scenario = 'invalid'; Status = 'Partial'; Detail = 'SRV answer(s) have no target' }
        @{ Scenario = 'failure'; Status = 'Partial'; Detail = 'SRV query failed' }
    )) {
        $script:results.Clear()
        $script:scenario = $case.Scenario
        Get-DirectoryHealth -domain $domain -ReplicationMaxAgeHours 24 -TimeOffsetMinutes 5 -now (Get-Date)
        $dcResult = @($script:results | Where-Object { $_.Check -eq 'AD DNS registration' -and $_.Target -eq 'dc01.example.test' })
        if ($dcResult.Count -ne 1 -or $dcResult[0].Status -ne $case.Status -or -not $dcResult[0].Detail.Contains($case.Detail)) {
            throw "Unexpected DNS result for $($case.Scenario): $($dcResult | ConvertTo-Json -Compress)"
        }
        if ($case.Scenario -eq 'failure') {
            $domainError = @($script:results | Where-Object { $_.Check -eq 'AD DNS registration' -and $_.Target -eq $domain.DNSRoot -and $_.Status -eq 'Error' })
            if ($domainError.Count -ne 1 -or $domainError[0].Detail -notmatch 'SRV lookup failed') {
                throw 'SRV query failure must retain the original domain error.'
            }
        }
    }
    $script:results.Clear()
    $script:scenario = 'additional'
    Get-DirectoryHealth -domain $domain -DomainControllers @('dc01', 'missing', 'dc02') -ReplicationMaxAgeHours 24 -TimeOffsetMinutes 5 -now (Get-Date)
    foreach ($hostName in @('dc01.example.test', 'dc02.example.test')) {
        if (@($script:results | Where-Object { $_.Check -eq 'Domain controller availability' -and $_.Target -eq $hostName }).Count -ne 1) { throw "Missing DC result for $hostName." }
    }
    if (@($script:results | Where-Object { $_.Check -eq 'Domain controller inventory' -and $_.Target -eq 'missing' -and $_.Status -eq 'Error' -and $_.Detail -match 'DC lookup failed' }).Count -ne 1) { throw 'DC lookup errors must be reported without skipping other DCs.' }
    'Directory DNS registration tests passed.'
}
