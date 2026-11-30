function Get-GmsaHealth {
    param($domain, [hashtable]$GmsaTests)

try {
    $accounts = @(Get-ADServiceAccount -Filter * -Properties Enabled, DNSHostName, PrincipalsAllowedToRetrieveManagedPassword -ErrorAction Stop |
        Where-Object { $_.ObjectClass -eq 'msDS-GroupManagedServiceAccount' } |
        Select-Object Name, SamAccountName, Enabled, DNSHostName, PrincipalsAllowedToRetrieveManagedPassword)
    Add-Result 'gMSA inventory' $domain.DNSRoot 'OK' 'AD inventory only; this does not verify passwords on hosts.' $accounts
} catch {
    Add-Result 'gMSA inventory' $domain.DNSRoot 'Error' $_.Exception.Message
}
if ($GmsaTests.Count -eq 0) {
    Add-Result 'gMSA test' '-' 'NotConfigured' 'Provide -GmsaTests with host-to-account mappings to test installed accounts.'
}
foreach ($hostName in $GmsaTests.Keys) {
    foreach ($accountName in @($GmsaTests[$hostName])) {
        try {
            if ([string]::IsNullOrWhiteSpace([string]$accountName)) { throw 'gMSA account name must not be empty.' }
            $test = Invoke-Command -ComputerName $hostName -ArgumentList ([string]$accountName) -ErrorAction Stop -ScriptBlock {
                param($Name)
                Import-Module ActiveDirectory -ErrorAction Stop
                Test-ADServiceAccount -Identity $Name -ErrorAction Stop
            }
            if ($test -isnot [bool]) { throw 'Test-ADServiceAccount did not return a Boolean result.' }
            $status = if ($test) { 'OK' } else { 'Warning' }
            Add-Result 'gMSA test' "$hostName/$accountName" $status "Test-ADServiceAccount returned $test."
        } catch {
            Add-Result 'gMSA test' "$hostName/$accountName" 'Error' $_.Exception.Message
        }
    }
}
}
