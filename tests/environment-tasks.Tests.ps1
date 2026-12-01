$ErrorActionPreference = 'Stop'

& {
    function Import-Module { param($Name, $ErrorAction) }
    function Get-Module { param($Name) }
    function Get-ADDomain { param($Identity, $ErrorAction) [pscustomobject]@{ DNSRoot = 'example.test'; DomainSID = [pscustomobject]@{ Value = 'S-1-5-21-1' } } }
    function Get-ADForest { param($ErrorAction) [pscustomobject]@{ RootDomain = 'example.test' } }
    function Get-ADGroup { param($Identity, $Server, $ErrorAction) [pscustomobject]@{ Name = 'group' } }
    function Get-ADGroupMember { param($Identity, $Server, [switch] $Recursive, $ErrorAction) }
    function Get-ADDomainController { param($Filter, $Server, $ErrorAction) [pscustomobject]@{ HostName = 'dc01.example.test' }, [pscustomobject]@{ HostName = 'dc02.example.test' } }

    $root = Join-Path ([System.IO.Path]::GetTempPath()) ("health-plan-{0}" -f [guid]::NewGuid())
    try {
        # Remote cmdlets are absent or mocked out here; this verifies task planning, not remote checks.
        $results = @(& (Join-Path $PSScriptRoot '../Get-EnvironmentHealth.ps1') -Servers srv01, srv02 -LogServers dc01 -ThrottleLimit 4 -LogPath $root 6>$null)
        $duplicates = @($results | Group-Object Check, Target | Where-Object Count -gt 1)
        if ($duplicates.Count) { throw "Duplicate check results: $($duplicates.Name -join '; ')" }
        foreach ($check in @('Certificates', 'Certificate trust and revocation', 'Last reboot', 'Disk space', 'Pending Windows updates', 'Local Administrators membership')) {
            foreach ($server in @('srv01', 'srv02')) {
                if (@($results | Where-Object { $_.Check -eq $check -and $_.Target -eq $server }).Count -ne 1) { throw "Missing $check for $server." }
            }
        }
        foreach ($dc in @('dc01.example.test', 'dc02.example.test')) {
            if (-not ($results | Where-Object { $_.Check -eq 'Domain controller inventory' -and $_.Target -eq $dc })) { throw "Missing directory task for $dc." }
        }
        foreach ($check in @('Windows Event Forwarding', 'Disk capacity trend', 'Certificate template publication')) {
            if (@($results | Where-Object Check -eq $check).Count -ne 1) { throw "$check must be reported once." }
        }
        $log = Get-Content -Raw -LiteralPath (Get-ChildItem -LiteralPath $root -Filter 'EnvironmentHealth_*.log').FullName
        if ($log -notmatch 'Task completed: Certificates \| srv02') { throw 'Per-server task completion must be logged.' }
        'Environment task planning tests passed.'
    } finally {
        if (Test-Path -LiteralPath $root) { Remove-Item -LiteralPath $root -Recurse -Force }
    }
}
