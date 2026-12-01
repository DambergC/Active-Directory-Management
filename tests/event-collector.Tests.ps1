$ErrorActionPreference = 'Stop'

& {
    . (Join-Path $PSScriptRoot '../checks/Get-ServerOperationsHealth.ps1')
    $script:results = New-Object 'System.Collections.Generic.List[object]'
    $script:scenario = ''
    $script:wecCalls = 0

    function Add-Result {
        param($Check, $Target, $Status, $Detail, $Data = @())
        $script:results.Add([pscustomobject]@{
            Check = $Check; Target = $Target; Status = $Status; Detail = $Detail; Data = @($Data)
        })
    }
    function Invoke-Command {
        param($ComputerName, $ScriptBlock, $ErrorAction)
        if ($script:scenario -eq 'unreachable') { throw 'WinRM unavailable' }
        & $ScriptBlock
    }
    function Get-Service {
        param($Name, $ErrorAction)
        if ($script:scenario -eq 'missing') { throw 'Service query failed' }
        [pscustomobject]@{ Status = if ($script:scenario -eq 'stopped') { 'Stopped' } else { 'Running' } }
    }
    function wecutil.exe {
        param($Action)
        $script:wecCalls++
        if ($script:scenario -eq 'failed') {
            $global:LASTEXITCODE = 1722
            'RPC unavailable'
        } elseif ($script:scenario -eq 'empty') {
            $global:LASTEXITCODE = 0
        } else {
            $global:LASTEXITCODE = 0
            'Subscription 1'
        }
    }

    foreach ($case in @(
        @{ Scenario = 'stopped'; Status = 'NotConfigured'; Calls = 0; Detail = 'Stopped' }
        @{ Scenario = 'running'; Status = 'OK'; Calls = 1; Detail = 'configured subscription count: 1' }
        @{ Scenario = 'empty'; Status = 'Warning'; Calls = 1; Detail = 'configured subscription count: 0' }
        @{ Scenario = 'failed'; Status = 'Error'; Calls = 1; Detail = 'RPC unavailable' }
        @{ Scenario = 'missing'; Status = 'Error'; Calls = 0; Detail = 'Service query failed' }
        @{ Scenario = 'unreachable'; Status = 'Error'; Calls = 0; Detail = 'WinRM unavailable' }
    )) {
        $script:results.Clear()
        $script:scenario = $case.Scenario
        $script:wecCalls = 0
        Get-ServerOperationsHealth -Servers @() -CriticalServices @() -EventCollectors @('dc01') -EventLogMaxPercent 90
        $result = @($script:results | Where-Object { $_.Check -eq 'Windows Event Forwarding' })
        if ($result.Count -ne 1 -or $result[0].Target -ne 'dc01' -or
            $result[0].Status -ne $case.Status -or -not $result[0].Detail.Contains($case.Detail) -or
            $script:wecCalls -ne $case.Calls) {
            throw "Unexpected collector result for $($case.Scenario): $($result | ConvertTo-Json -Compress); wecutil calls: $script:wecCalls"
        }
    }
    'Event collector status tests passed.'
}
