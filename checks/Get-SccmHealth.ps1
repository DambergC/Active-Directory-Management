function Get-SccmHealth {
    param([string]$SccmProvider, [string]$SiteCode)
    if (-not $SccmProvider) {
        Add-Result 'SCCM version' '-' 'NotConfigured' 'Provide -SccmProvider and -SiteCode.'
        return
    }
    $namespace = "root/SMS/site_$SiteCode"
    try {
        $site = @(Get-CimInstance -ComputerName $SccmProvider -Namespace $namespace -ClassName SMS_Site -Filter "SiteCode='$SiteCode'" -ErrorAction Stop)
        if ($site.Count -ne 1) { throw "Expected one site; received $($site.Count)." }
        Add-Result 'SCCM version' $SiteCode 'OK' 'Version and build reported by SMS_Site.' @($site | Select-Object SiteCode, SiteName, Version, BuildNumber)
    } catch {
        Add-Result 'SCCM version' $SiteCode 'Error' $_.Exception.Message
    }
}
