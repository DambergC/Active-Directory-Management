function Get-ServerInventoryHealth {
    param($domain, [int]$NewServerDays, [datetime]$now)

try {
    $cutoff = $now.AddDays(-$NewServerDays)
    $serversFound = @(Get-ADComputer -Filter { OperatingSystem -like '*Server*' -and whenCreated -ge $cutoff } -Properties OperatingSystem, whenCreated, DNSHostName -ErrorAction Stop |
        Select-Object Name, DNSHostName, OperatingSystem, whenCreated, DistinguishedName)
    Add-Result 'New AD servers' $domain.DNSRoot 'OK' "Computer objects created since $cutoff; based on the AD operatingSystem attribute." $serversFound
} catch {
    Add-Result 'New AD servers' $domain.DNSRoot 'Error' $_.Exception.Message
}
}
