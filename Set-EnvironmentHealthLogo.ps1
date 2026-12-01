<#
.SYNOPSIS
    Encrypts a PNG into an existing environment health XML configuration.
.DESCRIPTION
    Uses Windows DPAPI CurrentUser. Run as the same Windows account on the
    same computer that will generate the dashboard. The HTML embeds the logo
    as a normal, unencrypted image.
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory)][string] $ConfigPath,
    [Parameter(Mandatory)][string] $LogoPath
)

$ErrorActionPreference = 'Stop'
. (Join-Path (Join-Path $PSScriptRoot 'checks') 'Read-HealthConfig.ps1')
$config = Read-HealthConfig -Path $ConfigPath
$bytes = [System.IO.File]::ReadAllBytes((Resolve-Path -LiteralPath $LogoPath).ProviderPath)
$signature = [byte[]](137, 80, 78, 71, 13, 10, 26, 10)
if ($bytes.Length -lt $signature.Length) { throw 'Logo is not a PNG file.' }
for ($i = 0; $i -lt $signature.Length; $i++) {
    if ($bytes[$i] -ne $signature[$i]) { throw 'Logo is not a PNG file.' }
}
if ($PSCmdlet.ShouldProcess($ConfigPath, 'Encrypt and store logo in XML configuration')) {
    Add-Type -AssemblyName System.Security
    $protected = [System.Security.Cryptography.ProtectedData]::Protect($bytes, $null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)
    $dashboard = $config.DocumentElement.SelectSingleNode('Dashboard')
    if (-not $dashboard) {
        $dashboard = $config.CreateElement('Dashboard')
        [void]$config.DocumentElement.AppendChild($dashboard)
    }
    $nodes = $dashboard.SelectNodes('EncryptedLogo')
    if ($nodes.Count -gt 1) { throw 'Duplicate EncryptedLogo elements.' }
    if ($nodes.Count -eq 1) { $logo = $nodes[0] } else {
        $logo = $config.CreateElement('EncryptedLogo')
        [void]$dashboard.AppendChild($logo)
    }
    $logo.InnerText = [Convert]::ToBase64String($protected)
    $config.Save((Resolve-Path -LiteralPath $ConfigPath).ProviderPath)
}
