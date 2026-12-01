$ErrorActionPreference = 'Stop'

& {
    $root = Join-Path ([System.IO.Path]::GetTempPath()) ("health-logo-test-{0}" -f [guid]::NewGuid())
    New-Item -ItemType Directory -Path $root -ErrorAction Stop | Out-Null
    try {
        $templateDir = Join-Path $root 'templates'
        New-Item -ItemType Directory -Path $templateDir -ErrorAction Stop | Out-Null
        $script = Join-Path $root 'New-EnvironmentHealthDashboard.ps1'
        Copy-Item -LiteralPath (Join-Path $PSScriptRoot '../New-EnvironmentHealthDashboard.ps1') -Destination $script
        Copy-Item -LiteralPath (Join-Path $PSScriptRoot '../templates/EnvironmentHealthDashboard.html') -Destination $templateDir
        $checksDir = Join-Path $root 'checks'
        New-Item -ItemType Directory -Path $checksDir -ErrorAction Stop | Out-Null
        Copy-Item -LiteralPath (Join-Path $PSScriptRoot '../checks/Read-HealthConfig.ps1') -Destination $checksDir

        $report = [pscustomobject]@{ Check = 'Test'; Target = 'host'; Status = 'OK'; Detail = 'Example'; Data = @() }
        $output = Join-Path $root 'report.html'
        $logo = Join-Path $root 'logo.png'
        $report | & $script -OutputPath $output | Out-Null
        $html = [System.IO.File]::ReadAllText($output)
        if ($html -match '<img class="hdr-logo"' -or $html.Contains('__LOGO__')) {
            throw 'The dashboard without a logo must contain no logo image or placeholder.'
        }

        $png = [Convert]::FromBase64String('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+/aXcAAAAASUVORK5CYII=')
        [System.IO.File]::WriteAllBytes($logo, $png)
        $inputPath = Join-Path $root 'input.json'
        ConvertTo-Json -InputObject @($report) -Depth 4 | Set-Content -LiteralPath $inputPath -Encoding UTF8
        & $script -InputPath $inputPath -OutputPath $output | Out-Null
        $html = [System.IO.File]::ReadAllText($output)
        $expected = '<img class="hdr-logo" src="data:image/png;base64,' + [Convert]::ToBase64String($png) + '"'
        if (-not $html.Contains($expected) -or $html.Contains('__LOGO__')) {
            throw 'The dashboard must embed the exact logo bytes.'
        }
        if ($html.IndexOf('<img class="hdr-logo"') -ge $html.IndexOf('<h1 id="h1">')) { throw 'Logo must appear before the headline.' }

        [System.IO.File]::WriteAllText($logo, 'not a PNG')
        $failed = $false
        try {
            & $script -InputObject $report -OutputPath $output | Out-Null
        } catch {
            if ($_.Exception.Message -notmatch 'Logo is not a PNG file') { throw }
            $failed = $true
        }
        if (-not $failed) { throw 'An invalid logo must fail explicitly.' }
        if ([System.IO.File]::ReadAllText($output) -ne $html) { throw 'Failed generation must not overwrite the previous dashboard.' }
        'Dashboard logo tests passed.'
    } finally {
        Remove-Item -LiteralPath $root -Recurse -Force
    }
}
