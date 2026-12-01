$ErrorActionPreference = 'Stop'

& {
    . (Join-Path $PSScriptRoot '../checks/Format-HealthDate.ps1')
    . (Join-Path $PSScriptRoot '../checks/Get-CertificateHealth.ps1')
    $script:results = New-Object 'System.Collections.Generic.List[object]'
    $script:visited = New-Object 'System.Collections.Generic.List[string]'
    $script:failStore = $false

    function Add-Result {
        param($Check, $Target, $Status, $Detail, $Data = @())
        $script:results.Add([pscustomobject]@{
            Check = $Check; Target = $Target; Status = $Status; Detail = $Detail; Data = @($Data)
        })
    }
    function Invoke-Command {
        param($ComputerName, $ScriptBlock, $ArgumentList, $ErrorAction)
        & $ScriptBlock @ArgumentList
    }
    function Get-ChildItem {
        param($Path, $LiteralPath, $ErrorAction)
        if ($Path -eq 'Cert:\LocalMachine') {
            foreach ($name in @('TestSignRoot', 'Remote Desktop', 'My')) {
                [pscustomobject]@{
                    Name = $name
                    PSPath = "Microsoft.PowerShell.Security\Certificate::$name"
                }
            }
        } elseif ($Path -eq 'Cert:\LocalMachine\My') {
            # The expiry query has no certificates in this fixture.
        } elseif ($LiteralPath -in @('Cert:\LocalMachine\TestSignRoot', 'Cert:\LocalMachine\Remote Desktop', 'Cert:\LocalMachine\My')) {
            $script:visited.Add($LiteralPath)
            if ($script:failStore) { throw 'Certificate store access denied' }
        } else {
            throw "Cannot find path '$LiteralPath' because it does not exist."
        }
    }

    Get-CertificateHealth -Servers @('dc01') -domain ([pscustomobject]@{ DNSRoot = 'example.test' }) -CertificateDays 60 -now (Get-Date)
    $trust = @($script:results | Where-Object Check -eq 'Certificate trust and revocation')
    if ($trust.Count -ne 1 -or $trust[0].Status -ne 'OK' -or $script:visited.Count -ne 3) {
        throw "Store enumeration failed: $($trust | ConvertTo-Json -Compress)"
    }
    foreach ($name in @('TestSignRoot', 'Remote Desktop', 'My')) {
        if (-not $script:visited.Contains("Cert:\LocalMachine\$name")) { throw "Store '$name' was not enumerated." }
    }

    $script:results.Clear()
    $script:failStore = $true
    Get-CertificateHealth -Servers @('dc01') -domain ([pscustomobject]@{ DNSRoot = 'example.test' }) -CertificateDays 60 -now (Get-Date)
    $trust = @($script:results | Where-Object Check -eq 'Certificate trust and revocation')
    if ($trust.Count -ne 1 -or $trust[0].Status -ne 'Error' -or $trust[0].Detail -notmatch 'Certificate store access denied') {
        throw 'Genuine certificate store failures must remain visible.'
    }
    'Certificate store path tests passed.'
}
