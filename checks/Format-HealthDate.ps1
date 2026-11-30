function Format-HealthDate {
    param([object] $Value)

    if ($null -eq $Value) { return $null }
    if ($Value -is [datetimeoffset]) {
        return $Value.UtcDateTime.ToString('yyyy-MM-dd HH:mm', [Globalization.CultureInfo]::InvariantCulture)
    }
    if ($Value -is [datetime]) {
        return $Value.ToUniversalTime().ToString('yyyy-MM-dd HH:mm', [Globalization.CultureInfo]::InvariantCulture)
    }
    throw "Expected a date/time value, received $($Value.GetType().FullName)."
}
