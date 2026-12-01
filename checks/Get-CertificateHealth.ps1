function Get-CertificateHealth {
    param(
        [string[]] $Servers,
        [string[]] $CertificateAuthorities,
        [string[]] $ExpectedCertificateTemplates,
        $domain,
        [int] $CertificateDays,
        [datetime] $now,
        [ValidateSet('Online', 'Offline', 'NoCheck')] [string] $RevocationMode = 'Online',
        [ValidateSet('All', 'Server', 'Shared')] [string] $Scope = 'All'
    )
    $serverList = if ($Scope -eq 'Shared') { @() } else { @($Servers) }
    if ($Scope -ne 'Shared' -and $Servers.Count -eq 0) {
        Add-Result 'Certificates' '-' 'NotConfigured' 'Provide -Servers.'
    }
    foreach ($server in $serverList) {
        try {
            $certs = @(Invoke-Command -ComputerName $server -ArgumentList $now.AddDays($CertificateDays) -ErrorAction Stop -ScriptBlock {
                param($Until)
                Get-ChildItem Cert:\LocalMachine\My -ErrorAction Stop |
                    Where-Object { $_.NotAfter -lt $Until } |
                    Select-Object Subject, Thumbprint, NotBefore, NotAfter, Issuer
            } | Select-Object Subject, Thumbprint, @{ Name = 'NotBefore'; Expression = { Format-HealthDate $_.NotBefore } }, @{ Name = 'NotAfter'; Expression = { Format-HealthDate $_.NotAfter } }, Issuer)
            $status = if ($certs.Count) { 'Warning' } else { 'OK' }
            Add-Result 'Certificates' $server $status "LocalMachine\My certificates expiring before $(Format-HealthDate $now.AddDays($CertificateDays)) UTC; includes expired certificates." $certs
        } catch {
            Add-Result 'Certificates' $server 'Error' $_.Exception.Message
        }

        try {
            $trust = @(Invoke-Command -ComputerName $server -ArgumentList $RevocationMode -ErrorAction Stop -ScriptBlock {
                param($Mode)
                $findings = @()
                foreach ($store in Get-ChildItem Cert:\LocalMachine -ErrorAction Stop) {
                    $storePath = "Cert:\LocalMachine\$($store.Name)"
                    foreach ($cert in Get-ChildItem -LiteralPath $storePath -ErrorAction Stop) {
                        $chain = [System.Security.Cryptography.X509Certificates.X509Chain]::new()
                        try {
                            $chain.ChainPolicy.RevocationMode = [System.Security.Cryptography.X509Certificates.X509RevocationMode]::$Mode
                            $chain.ChainPolicy.RevocationFlag = [System.Security.Cryptography.X509Certificates.X509RevocationFlag]::ExcludeRoot
                            $chain.ChainPolicy.UrlRetrievalTimeout = [timespan]::FromSeconds(5)
                            $valid = $chain.Build($cert)
                            $chainStatus = @($chain.ChainStatus | ForEach-Object { "$($_.Status): $($_.StatusInformation.Trim())" })
                            $findings += [pscustomobject]@{
                                Store = $store.Name
                                Subject = $cert.Subject
                                Thumbprint = $cert.Thumbprint
                                NotAfter = $cert.NotAfter
                                ChainValid = $valid
                                ChainStatus = $chainStatus
                            }
                        } finally {
                            $chain.Dispose()
                        }
                    }
                }
                $findings
            } | Select-Object Store, Subject, Thumbprint, @{ Name = 'NotAfter'; Expression = { Format-HealthDate $_.NotAfter } }, ChainValid, ChainStatus)
            $invalid = @($trust | Where-Object { -not $_.ChainValid })
            $status = if ($invalid.Count) { 'Warning' } else { 'OK' }
            Add-Result 'Certificate trust and revocation' $server $status "$($trust.Count) LocalMachine certificates checked across certificate stores; $($invalid.Count) chain or revocation issue(s). Revocation mode: $RevocationMode." $trust
        } catch {
            Add-Result 'Certificate trust and revocation' $server 'Error' $_.Exception.Message
        }
    }

    if ($Scope -eq 'Server') { return }

    if ($ExpectedCertificateTemplates.Count -gt 0) {
        try {
            $rootDse = Get-ADRootDSE -Server $domain.DNSRoot -ErrorAction Stop
            $searchBase = "CN=Enrollment Services,CN=Public Key Services,CN=Services,$($rootDse.ConfigurationNamingContext)"
            $cas = @(Get-ADObject -Server $domain.DNSRoot -SearchBase $searchBase -LDAPFilter '(objectClass=pKIEnrollmentService)' -Properties dNSHostName, certificateTemplates -ErrorAction Stop)
            $published = @($cas | ForEach-Object { $_.certificateTemplates } | Sort-Object -Unique)
            $missing = @($ExpectedCertificateTemplates | Where-Object { $_ -notin $published })
            $status = if ($missing.Count) { 'Warning' } else { 'OK' }
            Add-Result 'Certificate template publication' $domain.DNSRoot $status "$($ExpectedCertificateTemplates.Count - $missing.Count) of $($ExpectedCertificateTemplates.Count) expected templates are published by an enterprise CA." @(
                [pscustomobject]@{ Expected = $ExpectedCertificateTemplates; Published = $published; Missing = $missing; CertificateAuthorities = @($cas | Select-Object Name, dNSHostName) })
        } catch {
            Add-Result 'Certificate template publication' $domain.DNSRoot 'Error' $_.Exception.Message
        }
    } else {
        Add-Result 'Certificate template publication' $domain.DNSRoot 'NotConfigured' 'Provide -ExpectedCertificateTemplates to compare publication against the approved template baseline.'
    }

    if ($CertificateAuthorities.Count -eq 0) {
        Add-Result 'Certificate authority service' '-' 'NotConfigured' 'Provide -CertificateAuthorities to check enterprise CA service availability.'
    }
    foreach ($authority in $CertificateAuthorities) {
        try {
            $service = Get-CimInstance -ComputerName $authority -ClassName Win32_Service -Filter "Name='CertSvc'" -ErrorAction Stop
            if (-not $service) { throw 'The Certificate Services (CertSvc) service was not found.' }
            $status = if ($service.State -eq 'Running') { 'OK' } else { 'Warning' }
            Add-Result 'Certificate authority service' $authority $status "CertSvc state: $($service.State)."
        } catch {
            Add-Result 'Certificate authority service' $authority 'Error' $_.Exception.Message
        }
    }
}
