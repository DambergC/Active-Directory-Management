function Read-HealthConfig {
    param([Parameter(Mandatory)][string] $Path)

    $settings = New-Object System.Xml.XmlReaderSettings
    $settings.DtdProcessing = [System.Xml.DtdProcessing]::Prohibit
    $settings.XmlResolver = $null
    $reader = [System.Xml.XmlReader]::Create((Resolve-Path -LiteralPath $Path).ProviderPath, $settings)
    try {
        $document = New-Object System.Xml.XmlDocument
        $document.XmlResolver = $null
        $document.Load($reader)
    } finally {
        $reader.Dispose()
    }
    if ($document.DocumentElement.Name -ne 'EnvironmentHealth') { throw 'Configuration root must be EnvironmentHealth.' }
    foreach ($element in $document.SelectNodes('//*')) {
        if ($element.NamespaceURI) { throw 'XML namespaces are not supported in health configuration.' }
        foreach ($attribute in $element.Attributes) {
            if ($element.LocalName -ne 'Host' -or $attribute.Name -ne 'name') { throw "Unexpected attribute on $($element.LocalName): $($attribute.Name)" }
        }
    }
    foreach ($child in $document.DocumentElement.ChildNodes) {
        if ($child.NodeType -eq 'Element' -and $child.LocalName -notin @('Report', 'Dashboard')) { throw "Unknown configuration section: $($child.LocalName)" }
    }
    foreach ($name in @('Report', 'Dashboard')) {
        if ($document.DocumentElement.SelectNodes($name).Count -gt 1) { throw "Duplicate configuration section: $name" }
    }
    $dashboard = $document.DocumentElement.SelectSingleNode('Dashboard')
    if ($dashboard) {
        $seen = @{}
        foreach ($node in $dashboard.ChildNodes) {
            if ($node.NodeType -ne 'Element') { continue }
            $name = $node.Name
            if ($name -notin @('Title', 'OutputPath', 'EncryptedLogo')) { throw "Unknown dashboard configuration element: $name" }
            if ($seen.ContainsKey($name)) { throw "Duplicate dashboard configuration element: $name" }
            if ($node.SelectNodes('*').Count -or [string]::IsNullOrWhiteSpace($node.InnerText)) { throw "Dashboard $name must have a nonempty value." }
            $seen[$name] = $true
        }
    }
    return $document
}

function Get-HealthReportSettings {
    param([xml] $Config)

    $arrayNames = @('DomainControllers', 'Servers', 'LogServers', 'EventCollectors', 'AdditionalPrivilegedGroups', 'CertificateAuthorities', 'ExpectedCertificateTemplates', 'CriticalServices')
    $scalarNames = @('SccmProvider', 'SiteCode', 'NewServerDays', 'CertificateDays', 'LogonDays', 'PrivilegedLogonMaxEvents', 'BackupMaxAgeDays', 'ReplicationMaxAgeHours', 'TimeOffsetMinutes', 'DiskFreePercent', 'EventLogMaxPercent', 'CapacityHistoryPath', 'CapacityTrendDays', 'CapacityTrendDropPercent', 'StaleDays', 'KrbtgtMaxAgeDays', 'MinPasswordLength', 'LogPath', 'LogRetentionDays', 'ThrottleLimit', 'CertificateRevocationMode')
    $result = @{}
    $report = $Config.DocumentElement.SelectSingleNode('Report')
    if (-not $report) { return $result }
    foreach ($node in $report.ChildNodes) {
        if ($node.NodeType -ne [System.Xml.XmlNodeType]::Element) { continue }
        $name = $node.LocalName
        if ($result.ContainsKey($name)) { throw "Duplicate report configuration element: $name" }
        if ($name -in $arrayNames) {
            $values = @($node.SelectNodes('Value') | ForEach-Object { $_.InnerText.Trim() })
            if (@($node.ChildNodes | Where-Object { $_.NodeType -eq 'Element' -and ($_.LocalName -ne 'Value' -or $_.SelectNodes('*').Count -gt 0) }).Count -gt 0 -or @($values | Where-Object { -not $_ }).Count -gt 0 -or @($node.ChildNodes | Where-Object { $_.NodeType -eq 'Text' -and -not [string]::IsNullOrWhiteSpace($_.Value) }).Count -gt 0) { throw "Invalid values in $name." }
            $result[$name] = $values
        } elseif ($name -in $scalarNames) {
            if ($node.SelectNodes('*').Count -gt 0 -or [string]::IsNullOrWhiteSpace($node.InnerText)) { throw "Expected a nonempty single value for $name." }
            $result[$name] = $node.InnerText.Trim()
        } elseif ($name -eq 'ServerSecurityChecks') {
            $value = $false
            if ($node.SelectNodes('*').Count -gt 0 -or -not [bool]::TryParse($node.InnerText.Trim(), [ref]$value)) {
                throw 'ServerSecurityChecks must be true or false.'
            }
            $result[$name] = $value
        } elseif ($name -eq 'GmsaTests') {
            $tests = @{}
            foreach ($hostNode in $node.SelectNodes('Host')) {
                $hostName = $hostNode.GetAttribute('name').Trim()
                if (-not $hostName -or $tests.ContainsKey($hostName)) { throw 'gMSA host names must be nonempty and unique.' }
                $accounts = @($hostNode.SelectNodes('Account') | ForEach-Object { $_.InnerText.Trim() })
                if (@($hostNode.ChildNodes | Where-Object { $_.NodeType -eq 'Element' -and ($_.LocalName -ne 'Account' -or $_.SelectNodes('*').Count -gt 0) }).Count -gt 0) { throw "Unexpected gMSA element for $hostName." }
                if ($accounts.Count -eq 0 -or @($accounts | Where-Object { -not $_ }).Count -gt 0) { throw "gMSA host $hostName must have nonempty Account values." }
                $tests[$hostName] = $accounts
            }
            if (@($node.ChildNodes | Where-Object { $_.NodeType -eq 'Element' -and $_.LocalName -ne 'Host' }).Count -gt 0) { throw 'Unexpected GmsaTests element.' }
            $result[$name] = $tests
        } else {
            throw "Unknown report configuration element: $name"
        }
    }
    return $result
}
