function Get-CertificateHealth {
    param([string[]]$Servers, [int]$CertificateDays, [datetime]$now)
    if ($Servers.Count -eq 0) {
        Add-Result 'Certificates' '-' 'NotConfigured' 'Provide -Servers.'
    }
    foreach ($server in $Servers) {
    try {
        $certs = @(Invoke-Command -ComputerName $server -ArgumentList $now.AddDays($CertificateDays) -ErrorAction Stop -ScriptBlock {
            param($Until)
            Get-ChildItem Cert:\LocalMachine\My -ErrorAction Stop |
                Where-Object { $_.NotAfter -lt $Until } |
                Select-Object Subject, Thumbprint, NotBefore, NotAfter, Issuer
        })
        $status = if ($certs.Count) { 'Warning' } else { 'OK' }
        Add-Result 'Certificates' $server $status "LocalMachine\My certificates expiring before $($now.AddDays($CertificateDays)); includes expired certificates." $certs
    } catch {
        Add-Result 'Certificates' $server 'Error' $_.Exception.Message
    }
    }
}
