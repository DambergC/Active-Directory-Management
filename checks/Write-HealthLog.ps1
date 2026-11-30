function Initialize-HealthLog {
    param([string] $LogPath, [int] $RetentionDays)
    $script:HealthLogFile = $null
    if ([string]::IsNullOrWhiteSpace($LogPath)) { return }
    New-Item -ItemType Directory -Path $LogPath -Force -ErrorAction Stop | Out-Null
    $script:HealthLogFile = Join-Path $LogPath ('EnvironmentHealth_{0:yyyyMMdd_HHmmss}.log' -f (Get-Date))
    Get-ChildItem -Path $LogPath -Filter 'EnvironmentHealth_*.log' -File -ErrorAction SilentlyContinue |
        Where-Object { $_.LastWriteTime -lt (Get-Date).AddDays(-$RetentionDays) } |
        Remove-Item -Force -ErrorAction SilentlyContinue
}

function Write-HealthLog {
    param(
        [Parameter(Mandatory)] [string] $Message,
        [ValidateSet('INFO', 'WARN', 'ERROR')] [string] $Level = 'INFO'
    )
    if (-not $script:HealthLogFile) { return }
    $stamp = [datetime]::UtcNow.ToString('yyyy-MM-dd HH:mm', [Globalization.CultureInfo]::InvariantCulture)
    $line = '{0} [{1}] [{2}\{3}] {4}' -f $stamp, $Level, $env:USERDOMAIN, $env:USERNAME, $Message
    try {
        Add-Content -Path $script:HealthLogFile -Value $line -Encoding UTF8 -ErrorAction Stop
    } catch {
        Write-Warning "Could not write to log file: $($_.Exception.Message)"
    }
}
