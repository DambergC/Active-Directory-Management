$ErrorActionPreference = 'Stop'

& {
    . (Join-Path $PSScriptRoot '../checks/Read-HealthConfig.ps1')
    $root = Join-Path ([System.IO.Path]::GetTempPath()) ("health-config-{0}" -f [guid]::NewGuid())
    New-Item -ItemType Directory -Path $root | Out-Null
    try {
        $example = Read-HealthConfig -Path (Join-Path $PSScriptRoot '../EnvironmentHealth.example.xml')
        $settings = Get-HealthReportSettings -Config $example
        if ($settings.DomainControllers.Count -ne 2 -or $settings.Servers.Count -ne 2 -or $settings.EventCollectors.Count -ne 2) { throw 'Multiple targets were not loaded.' }
        if ($settings.SiteCode -ne 'ABC' -or $settings.SccmProvider -ne 'sccm01.corp.example.com') { throw 'SCCM settings were not loaded.' }
        if ($settings.GmsaTests['srv01.corp.example.com'][0] -ne 'svcApp') { throw 'gMSA mapping was not loaded.' }
        $empty = Get-HealthReportSettings ([xml]'<EnvironmentHealth><Report><CriticalServices/></Report></EnvironmentHealth>')
        if (-not $empty.ContainsKey('CriticalServices') -or $empty.CriticalServices.Count -ne 0) { throw 'Empty optional lists must remain empty.' }

        $badPath = Join-Path $root 'bad.xml'
        foreach ($text in @(
            '<EnvironmentHealth><Report><SiteCode>A</SiteCode><SiteCode>B</SiteCode></Report></EnvironmentHealth>',
            '<EnvironmentHealth><Report><SccmProvider><Value>a</Value><Value>b</Value></SccmProvider></Report></EnvironmentHealth>',
            '<EnvironmentHealth><Report/><Report/></EnvironmentHealth>',
            '<EnvironmentHealth><Dashboard><Title>One</Title><Title>Two</Title></Dashboard></EnvironmentHealth>',
            '<EnvironmentHealth><Dashboard><Title><Value>Nested</Value></Title></Dashboard></EnvironmentHealth>',
            '<EnvironmentHealth><Other/></EnvironmentHealth>',
            '<EnvironmentHealth><Report><Servers><Value><Bad/></Value></Servers></Report></EnvironmentHealth>',
            '<EnvironmentHealth><Report><GmsaTests><Host name="host"><Account/></Host></GmsaTests></Report></EnvironmentHealth>',
            '<EnvironmentHealth><Report><SiteCode> </SiteCode></Report></EnvironmentHealth>',
            '<!DOCTYPE EnvironmentHealth [<!ENTITY x SYSTEM "file:///etc/passwd">]><EnvironmentHealth>&x;</EnvironmentHealth>'
        )) {
            [IO.File]::WriteAllText($badPath, $text)
            $failed = $false
            try { $parsed = Read-HealthConfig $badPath; Get-HealthReportSettings $parsed | Out-Null } catch { $failed = $true }
            if (-not $failed) { throw 'Invalid or unsafe configuration was accepted.' }
        }

        $script = Join-Path $root 'New-EnvironmentHealthDashboard.ps1'
        $checks = Join-Path $root 'checks'
        $templates = Join-Path $root 'templates'
        New-Item -ItemType Directory -Path $checks, $templates | Out-Null
        Copy-Item (Join-Path $PSScriptRoot '../New-EnvironmentHealthDashboard.ps1') $script
        Copy-Item (Join-Path $PSScriptRoot '../checks/Read-HealthConfig.ps1') $checks
        Copy-Item (Join-Path $PSScriptRoot '../templates/EnvironmentHealthDashboard.html') $templates
        $output = Join-Path $root 'from-config.html'
        $xml = Join-Path $root 'config.xml'
        $doc = [xml]'<EnvironmentHealth><Dashboard><Title>Configured title</Title><OutputPath /></Dashboard></EnvironmentHealth>'
        $doc.EnvironmentHealth.Dashboard.OutputPath = $output
        $doc.Save($xml)
        $report = [pscustomobject]@{ Check = 'Test'; Target = 'host'; Status = 'OK'; Detail = 'Example'; Data = @() }
        $report | & $script -ConfigPath $xml | Out-Null
        $html = [IO.File]::ReadAllText($output)
        if (-not $html.Contains('<title>Configured title</title>')) { throw 'Dashboard config title or output was not applied.' }
        $override = Join-Path $root 'override.html'
        $report | & $script -ConfigPath $xml -Title 'Override' -OutputPath $override | Out-Null
        if (-not [IO.File]::ReadAllText($override).Contains('<title>Override</title>')) { throw 'Explicit dashboard settings must override XML.' }
        $inputPath = Join-Path $root 'input.json'
        ConvertTo-Json -InputObject @($report) -Depth 4 | Set-Content -LiteralPath $inputPath -Encoding UTF8
        & $script -ConfigPath $xml -InputPath $inputPath | Out-Null
        if (-not [IO.File]::ReadAllText($output).Contains('<title>Configured title</title>')) { throw 'Dashboard config must also apply to file input.' }

        $png = [Convert]::FromBase64String('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+/aXcAAAAASUVORK5CYII=')
        $logo = Join-Path $root 'logo.png'
        [IO.File]::WriteAllBytes($logo, $png)
        $report | & $script -ConfigPath $xml | Out-Null
        if (-not [IO.File]::ReadAllText($output).Contains([Convert]::ToBase64String($png))) { throw 'Plaintext logo fallback was not used with XML.' }
        $setter = Join-Path $PSScriptRoot '../Set-EnvironmentHealthLogo.ps1'
        $before = [IO.File]::ReadAllText($xml)
        & $setter -ConfigPath $xml -LogoPath $logo -WhatIf
        if ([IO.File]::ReadAllText($xml) -ne $before) { throw 'WhatIf must not modify XML.' }
        if ($env:OS -eq 'Windows_NT') {
            & $setter -ConfigPath $xml -LogoPath $logo
            $encryptedXml = [IO.File]::ReadAllText($xml)
            if ($encryptedXml.Contains([Convert]::ToBase64String($png))) { throw 'XML must not contain the plaintext PNG.' }
            Remove-Item -LiteralPath $logo
            $report | & $script -ConfigPath $xml | Out-Null
            if (-not [IO.File]::ReadAllText($output).Contains([Convert]::ToBase64String($png))) { throw 'Encrypted logo did not round-trip.' }
        } else {
            $failed = $false
            try { & $setter -ConfigPath $xml -LogoPath $logo } catch { $failed = $true }
            if (-not $failed -or [IO.File]::ReadAllText($xml) -ne $before) { throw 'DPAPI must fail without modifying XML when unavailable.' }
        }
        $doc = [xml][IO.File]::ReadAllText($xml)
        $encrypted = $doc.CreateElement('EncryptedLogo')
        $encrypted.InnerText = 'invalid base64!'
        $existing = $doc.DocumentElement.SelectSingleNode('Dashboard/EncryptedLogo')
        if ($existing) { [void]$existing.ParentNode.ReplaceChild($encrypted, $existing) } else { [void]$doc.DocumentElement.SelectSingleNode('Dashboard').AppendChild($encrypted) }
        $doc.Save($xml)
        $failed = $false
        try { $report | & $script -ConfigPath $xml | Out-Null } catch {
            if ($_.Exception.Message -notmatch 'Could not decrypt configuration logo') { throw }
            $failed = $true
        }
        if (-not $failed) { throw 'Invalid encrypted logo must fail rather than using a fallback.' }

        $reportScript = Join-Path $PSScriptRoot '../Get-EnvironmentHealth.ps1'
        [IO.File]::WriteAllText($xml, '<EnvironmentHealth><Report><DiskFreePercent>100</DiskFreePercent></Report></EnvironmentHealth>')
        $failed = $false
        try { & $reportScript -ConfigPath $xml -LogPath $root | Out-Null } catch {
            if ($_.Exception.Message -notmatch 'DiskFreePercent') { throw }
            $failed = $true
        }
        if (-not $failed) { throw 'XML parameters must pass script validation.' }
        function Import-Module { param($Name, $ErrorAction) throw 'Mock AD initialization' }
        $failed = $false
        try { & $reportScript -ConfigPath $xml -DiskFreePercent 25 -LogPath $root | Out-Null } catch {
            if ($_.Exception.Message -notmatch 'Mock AD initialization') { throw }
            $failed = $true
        }
        if (-not $failed) { throw 'Explicit report parameter did not override XML.' }
        'XML configuration tests passed.'
    } finally {
        Remove-Item -LiteralPath $root -Recurse -Force
    }
}
