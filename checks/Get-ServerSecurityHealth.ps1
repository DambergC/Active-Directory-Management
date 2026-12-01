function Get-ServerSecurityHealth {
    param([string[]] $Servers)

    $checks = @('Server security - Firewall', 'Server security - Microsoft Defender',
        'Server security - SMBv1', 'Server security - RDP and NLA', 'Server security - LAPS')
    if (@($Servers).Count -eq 0) {
        foreach ($check in $checks) { Add-Result $check '-' 'NotConfigured' 'Provide -Servers for optional server security checks.' }
        return
    }
    foreach ($server in $Servers) {
        try {
            $observations = @(Invoke-Command -ComputerName $server -ErrorAction Stop -ScriptBlock {
                try {
                    $profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop)
                    foreach ($name in @('Domain', 'Private', 'Public')) {
                        if (@($profiles | Where-Object { $_.Name -eq $name }).Count -ne 1) { throw "Could not retrieve firewall profile: $name." }
                    }
                    if (@($profiles | Where-Object { $null -eq $_.Enabled -or $null -eq $_.LogBlocked }).Count) { throw 'Firewall profile state or logging is unavailable.' }
                    $disabled = @($profiles | Where-Object { $_.Enabled.ToString() -ne 'True' })
                    $unlogged = @($profiles | Where-Object { $_.LogBlocked.ToString() -ne 'True' })
                    $status = if ($disabled.Count -or $unlogged.Count) { 'Warning' } else { 'OK' }
                    [pscustomobject]@{ Check = 'Server security - Firewall'; Status = $status; Detail = "$($disabled.Count) profile(s) disabled; $($unlogged.Count) profile(s) do not log blocked packets."; Data = @($profiles | Select-Object Name, Enabled, LogBlocked) }
                } catch {
                    [pscustomobject]@{ Check = 'Server security - Firewall'; Status = 'Error'; Detail = $_.Exception.Message; Data = @() }
                }

                try {
                    if (-not (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue)) {
                        [pscustomobject]@{ Check = 'Server security - Microsoft Defender'; Status = 'NotConfigured'; Detail = 'Microsoft Defender status is unavailable; assess any other endpoint protection separately.'; Data = @() }
                    } else {
                        $defender = Get-MpComputerStatus -ErrorAction Stop
                        if (-not $defender -or $null -eq $defender.AMRunningMode) { throw 'Microsoft Defender did not return its running mode.' }
                        $status = 'Partial'
                        $detail = "Defender mode: $($defender.AMRunningMode). Other endpoint protection is not assessed."
                        if ($defender.AMRunningMode -eq 'Normal') {
                            if ($null -eq $defender.AntivirusEnabled -or $null -eq $defender.RealTimeProtectionEnabled -or -not $defender.AntivirusSignatureLastUpdated) { throw 'Defender protection or signature timestamp is unavailable.' }
                            $age = ((Get-Date) - $defender.AntivirusSignatureLastUpdated).TotalDays
                            $status = if (-not $defender.AntivirusEnabled -or -not $defender.RealTimeProtectionEnabled -or $age -gt 7) { 'Warning' } else { 'OK' }
                            $detail = "Antivirus enabled: $($defender.AntivirusEnabled); real-time protection: $($defender.RealTimeProtectionEnabled); signature age: $([math]::Round($age, 1)) days (threshold 7). Other endpoint protection is not assessed."
                        }
                        $updated = if ($defender.AntivirusSignatureLastUpdated) { $defender.AntivirusSignatureLastUpdated.ToUniversalTime().ToString('yyyy-MM-dd HH:mm') } else { $null }
                        [pscustomobject]@{ Check = 'Server security - Microsoft Defender'; Status = $status; Detail = $detail; Data = @([pscustomobject]@{ AMRunningMode = $defender.AMRunningMode; AntivirusEnabled = $defender.AntivirusEnabled; RealTimeProtectionEnabled = $defender.RealTimeProtectionEnabled; AntivirusSignatureLastUpdated = $updated }) }
                    }
                } catch {
                    [pscustomobject]@{ Check = 'Server security - Microsoft Defender'; Status = 'Error'; Detail = $_.Exception.Message; Data = @() }
                }

                try {
                    $smb = Get-SmbServerConfiguration -ErrorAction Stop
                    if ($null -eq $smb.EnableSMB1Protocol) { throw 'SMBv1 server configuration is unavailable.' }
                    $status = if ($smb.EnableSMB1Protocol) { 'Warning' } else { 'OK' }
                    [pscustomobject]@{ Check = 'Server security - SMBv1'; Status = $status; Detail = "SMBv1 server protocol enabled: $($smb.EnableSMB1Protocol). SMB client configuration is not checked."; Data = @($smb | Select-Object EnableSMB1Protocol) }
                } catch {
                    [pscustomobject]@{ Check = 'Server security - SMBv1'; Status = 'Error'; Detail = $_.Exception.Message; Data = @() }
                }

                try {
                    $rdp = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -ErrorAction Stop
                    if ($null -eq $rdp.fDenyTSConnections) { throw 'RDP configuration is unavailable.' }
                    if ($rdp.fDenyTSConnections -eq 1) {
                        $status = 'OK'; $detail = 'RDP is disabled.'
                        $nla = $null
                    } elseif ($rdp.fDenyTSConnections -eq 0) {
                        $nla = (Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -ErrorAction Stop).UserAuthentication
                        if ($null -eq $nla) { throw 'RDP Network Level Authentication configuration is unavailable.' }
                        $status = if ($nla -eq 1) { 'OK' } else { 'Warning' }
                        $detail = "RDP enabled; Network Level Authentication required: $($nla -eq 1)."
                    } else { throw 'Unexpected RDP configuration value.' }
                    [pscustomobject]@{ Check = 'Server security - RDP and NLA'; Status = $status; Detail = $detail; Data = @([pscustomobject]@{ DenyConnections = $rdp.fDenyTSConnections; UserAuthentication = $nla }) }
                } catch {
                    [pscustomobject]@{ Check = 'Server security - RDP and NLA'; Status = 'Error'; Detail = $_.Exception.Message; Data = @() }
                }

                try {
                    $system = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
                    if ($null -eq $system.DomainRole) { throw 'Server domain role is unavailable.' }
                    if ($system.DomainRole -in @(4, 5)) {
                        [pscustomobject]@{ Check = 'Server security - LAPS'; Status = 'NotConfigured'; Detail = 'Local administrator password policy is not assessed on domain controllers.'; Data = @() }
                    } else {
                        $modernPath = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS'
                        $legacyPath = 'HKLM:\SOFTWARE\Policies\Microsoft Services\AdmPwd'
                        $modern = if (Test-Path -LiteralPath $modernPath -ErrorAction Stop) { Get-ItemProperty -LiteralPath $modernPath -ErrorAction Stop }
                        $legacy = if (Test-Path -LiteralPath $legacyPath -ErrorAction Stop) { Get-ItemProperty -LiteralPath $legacyPath -ErrorAction Stop }
                        $data = [pscustomobject]@{ WindowsLapsBackupDirectory = $modern.BackupDirectory; LegacyLapsEnabled = $legacy.AdmPwdEnabled }
                        if (($modern -and $modern.BackupDirectory -in @(1, 2)) -or (-not $modern -and $legacy -and $legacy.AdmPwdEnabled -eq 1)) {
                            $status = 'Partial'; $detail = 'LAPS policy detected; password rotation, backup and recovery permissions were not verified.'
                        } else {
                            $status = 'NotConfigured'; $detail = 'No enabled Windows or legacy LAPS policy detected in the checked registry locations; verify effective policy and other password management separately.'
                        }
                        [pscustomobject]@{ Check = 'Server security - LAPS'; Status = $status; Detail = $detail; Data = @($data) }
                    }
                } catch {
                    [pscustomobject]@{ Check = 'Server security - LAPS'; Status = 'Error'; Detail = $_.Exception.Message; Data = @() }
                }
            })
            foreach ($check in $checks) {
                if (@($observations | Where-Object { $_.Check -eq $check }).Count -ne 1) { throw "Remote check did not return exactly one result: $check." }
            }
            foreach ($observation in $observations) {
                Add-Result $observation.Check $server $observation.Status $observation.Detail @($observation.Data)
            }
        } catch {
            foreach ($check in $checks) { Add-Result $check $server 'Error' "Remote security checks failed: $($_.Exception.Message)" }
        }
    }
}
