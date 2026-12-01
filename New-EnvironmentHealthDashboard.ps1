<#
.SYNOPSIS
    Renders Get-EnvironmentHealth.ps1 results as a self-contained HTML dashboard.
.DESCRIPTION
    Accepts report objects (pipeline or -Report) or a JSON file produced with
    ConvertTo-Json, and writes one offline HTML file with the same dark look as
    windows-security-health-dashboard: status cards, attention items, tabs per
    check group, sortable tables, find-in-page and a row detail dialog. The
    If logo.png exists beside this script, it is embedded in the header.
    The script is read-only towards AD and servers and only writes -OutputPath.
    Reports can contain sensitive membership and host data; protect the output.
.EXAMPLE
    .\Get-EnvironmentHealth.ps1 -Servers srv01 | .\New-EnvironmentHealthDashboard.ps1 -OutputPath C:\Reports\health.html
.EXAMPLE
    .\New-EnvironmentHealthDashboard.ps1 -InputPath C:\Reports\environment-health.json -OutputPath C:\Reports\health.html
#>
[CmdletBinding(DefaultParameterSetName = 'Pipeline')]
param(
    [Parameter(ParameterSetName = 'Pipeline', ValueFromPipeline = $true)]
    [Alias('Report')]
    [object[]] $InputObject,

    [Parameter(Mandatory, ParameterSetName = 'File')]
    [string] $InputPath,

    [string] $OutputPath = (Join-Path (Get-Location).Path 'EnvironmentHealthDashboard.html'),
    [string] $Title = 'Environment Health Report'
)

begin {
    $collected = New-Object 'System.Collections.Generic.List[object]'
}
process {
    foreach ($item in @($InputObject)) { if ($null -ne $item) { $collected.Add($item) } }
}
end {
    $ErrorActionPreference = 'Stop'
    if ($PSCmdlet.ParameterSetName -eq 'File') {
        $parsed = Get-Content -LiteralPath $InputPath -Raw -Encoding UTF8 | ConvertFrom-Json
        foreach ($item in @($parsed)) { $collected.Add($item) }
    }
    if ($collected.Count -eq 0) { throw 'No report results supplied.' }

    $templatePath = Join-Path (Join-Path $PSScriptRoot 'templates') 'EnvironmentHealthDashboard.html'
    $template = Get-Content -LiteralPath $templatePath -Raw -Encoding UTF8

    $logoPath = Join-Path $PSScriptRoot 'logo.png'
    $logoHtml = ''
    if (Test-Path -LiteralPath $logoPath) {
        $logoBytes = [System.IO.File]::ReadAllBytes($logoPath)
        $signature = [byte[]](137, 80, 78, 71, 13, 10, 26, 10)
        if ($logoBytes.Length -lt $signature.Length) { throw "Logo is not a PNG file: $logoPath" }
        for ($i = 0; $i -lt $signature.Length; $i++) {
            if ($logoBytes[$i] -ne $signature[$i]) { throw "Logo is not a PNG file: $logoPath" }
        }
        $logoHtml = '<img class="hdr-logo" src="data:image/png;base64,' + [Convert]::ToBase64String($logoBytes) + '" alt="Organization logo">'
    }

    $domain = $null
    try { $domain = (Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop).Domain } catch { $domain = $env:USERDNSDOMAIN }
    $payload = [ordered]@{
        title       = $Title
        domain      = $domain
        generated   = [datetime]::UtcNow.ToString('yyyy-MM-dd HH:mm', [Globalization.CultureInfo]::InvariantCulture)
        collectedBy = "$env:USERDOMAIN\$env:USERNAME from $env:COMPUTERNAME"
        results     = @($collected | Select-Object Check, Target, Status, Detail, Data)
    }
    $json = $payload | ConvertTo-Json -Depth 8 -Compress
    # Keep data inert inside the script element and out of the HTML parser.
    $json = $json.Replace('<', '\u003c').Replace('>', '\u003e').Replace('&', '\u0026').Replace([string][char]0x2028, '\u2028').Replace([string][char]0x2029, '\u2029')
    $safeTitle = [System.Net.WebUtility]::HtmlEncode($Title)

    $html = $template.Replace('__LOGO__', $logoHtml).Replace('__TITLE__', $safeTitle).Replace('__DATA__', $json)
    $dir = Split-Path -Parent $OutputPath
    if ($dir -and -not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    [System.IO.File]::WriteAllText($OutputPath, $html, (New-Object System.Text.UTF8Encoding($false)))
    Write-Verbose "Dashboard written to $OutputPath"
    Get-Item -LiteralPath $OutputPath
}
