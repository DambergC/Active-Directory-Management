$ErrorActionPreference = 'Stop'

& {
    . (Join-Path $PSScriptRoot '../checks/Format-HealthDate.ps1')
    . (Join-Path $PSScriptRoot '../checks/Get-PrivilegedAccountHealth.ps1')
    $script:results = New-Object 'System.Collections.Generic.List[object]'
    $script:queries = New-Object 'System.Collections.Generic.List[string]'
    $script:scenario = 'ok'
    function Add-Result {
        param($Check, $Target, $Status, $Detail, $Data = @())
        $script:results.Add([pscustomobject]@{ Check = $Check; Target = $Target; Status = $Status; Detail = $Detail; Data = @($Data) })
    }
    function New-Event([int] $Id, [string] $Field, [string] $Sid) {
        $event = [pscustomobject]@{ Id = $Id; TimeCreated = [datetime]'2026-12-01T10:00:00Z'; Xml = "<Event><EventData><Data Name=`"$Field`">$Sid</Data><Data Name=`"LogonType`">3</Data></EventData></Event>" }
        $event | Add-Member ScriptMethod ToXml { $this.Xml } -PassThru
    }
    function Get-WinEvent {
        param($ComputerName, $LogName, $FilterXPath, $MaxEvents, $ErrorAction)
        if ($LogName -ne 'Security' -or $MaxEvents -ne 2) { throw 'Unexpected Get-WinEvent arguments.' }
        $script:queries.Add($FilterXPath)
        if ($script:scenario -eq 'failure') { throw 'The RPC server is unavailable' }
        if ($FilterXPath -match 'EventID=4624') {
            if ($script:scenario -eq 'empty') {
                $err = [System.Management.Automation.ErrorRecord]::new([Exception]::new('none'), 'NoMatchingEventsFound,Microsoft.PowerShell.Commands.GetWinEventCommand', 'ObjectNotFound', $null)
                throw $err
            }
            New-Event 4624 'TargetUserSid' 'S-1-5-21-1-500'
        } elseif ($script:scenario -eq 'truncated') {
            New-Event 4672 'SubjectUserSid' 'S-1-5-21-1-1100'
            New-Event 4672 'SubjectUserSid' 'S-1-5-21-1-1101'
        }
    }

    $sids = @{}
    1..25 | ForEach-Object { $sids["S-1-5-21-1-$($_ + 999)"] = $true }
    $sids['S-1-5-21-1-500'] = $true
    $now = [datetime]'2026-12-01T12:00:00Z'
    $common = @{ LogServers = @('dc01'); LogonDays = 1; now = $now; PrivilegedSids = $sids; MembershipComplete = $true; ExcludedSids = @('S-1-5-18', 'S-1-5-21-1-1000'); MaxEvents = 2 }

    Get-PrivilegedLogonHealth @common
    $result = $script:results[0]
    if ($script:queries.Count -ne 3) { throw "Expected two 4624 batches and one 4672 query, got $($script:queries.Count)." }
    if (@($script:queries | Where-Object { $_ -match 'EventID=4624' }).Count -ne 2) { throw '26 SIDs must be split into two 4624 queries.' }
    $query4672 = @($script:queries | Where-Object { $_ -match 'EventID=4672' })[0]
    if ($query4672 -notmatch "Data\[@Name='SubjectUserSid'\]!='S-1-5-18' and Data\[@Name='SubjectUserSid'\]!='S-1-5-21-1-1000'") { throw "Exclusions missing: $query4672" }
    if ($script:queries[0] -notmatch "@SystemTime>='2026-11-30T12:00:00.000Z'") { throw "Wrong time filter: $($script:queries[0])" }
    if ($result.Status -ne 'OK' -or @($result.Data | Where-Object { $_.EventId -eq 4624 -and $_.SID -eq 'S-1-5-21-1-500' }).Count -ne 2) { throw "Unexpected result: $($result | ConvertTo-Json -Depth 4 -Compress)" }

    foreach ($case in @(
        @{ Scenario = 'empty'; Status = 'OK'; Count = 0; Detail = 'excluded' }
        @{ Scenario = 'truncated'; Status = 'Partial'; Count = 4; Detail = '2-event limit' }
        @{ Scenario = 'failure'; Status = 'Error'; Count = 0; Detail = 'RPC server is unavailable' }
    )) {
        $script:results.Clear(); $script:queries.Clear(); $script:scenario = $case.Scenario
        Get-PrivilegedLogonHealth @common
        $result = $script:results[0]
        if ($script:results.Count -ne 1 -or $result.Status -ne $case.Status -or @($result.Data).Count -ne $case.Count -or $result.Detail -notmatch $case.Detail) {
            throw "Unexpected $($case.Scenario) result: $($result | ConvertTo-Json -Depth 4 -Compress)"
        }
    }
    'Privileged logon query tests passed.'
}
