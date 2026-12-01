# Active-Directory-Management

Collection of scripts for Active Directory and Windows administration.

## Table of contents

| Script | Instructions | Purpose |
|---|---|---|
| [`Create-ADgroupAndGPO.ps1`](Create-ADgroupAndGPO.ps1) | [Create AD groups and GPOs](#create-adgroupandgpops1) | Create per-computer security groups and GPOs. |
| [`FolderSettings.ps1`](FolderSettings.ps1) | [Back up and restore folder settings](#foldersettingsps1) | Backup and restore NTFS security and SMB shares. |
| [`Get-EnvironmentHealth.ps1`](Get-EnvironmentHealth.ps1) | [Collect an environment health report](#get-environmenthealthps1) | Orchestrates focused, read-only AD, server and Configuration Manager checks. |
| [`New-EnvironmentHealthDashboard.ps1`](New-EnvironmentHealthDashboard.ps1) | [Render the health report as an HTML dashboard](#new-environmenthealthdashboardps1) | Turns `Get-EnvironmentHealth.ps1` results into an offline, dark-themed dashboard. |
| [`Set-EnvironmentHealthLogo.ps1`](Set-EnvironmentHealthLogo.ps1) | [XML configuration and logo](#xml-configuration-and-logo) | Encrypt a PNG into the optional XML configuration. |

## Scripts

### Get-EnvironmentHealth.ps1

Collects a read-only report containing AD replication, DNS, domain-controller, SYSVOL/NETLOGON and time checks; privileged group and local Administrators inventories; stale or service-enabled privileged account findings; certificate expiry, trust and revocation; Configuration Manager backup events; Windows Update, critical service and event-log checks; disk-capacity snapshots and optional trends; gMSA inventory and optional host tests; and privileged logon events.

The entry point loads its checks from the adjacent `checks` directory. Keep that directory with the entry-point script when copying or deploying it. Run `Get-EnvironmentHealth.ps1` to collect the combined report; the component files define the individual checks:

| Component | Check |
|---|---|
| `checks/Get-SccmHealth.ps1` | Configuration Manager site version |
| `checks/Get-BackupHealth.ps1` | Configuration Manager backup status |
| `checks/Get-CertificateHealth.ps1` | Certificate expiry, chain/revocation, CA service and expected template publication |
| `checks/Get-DirectoryHealth.ps1` | Domain-controller availability, replication, DNS registration, SYSVOL/NETLOGON and time |
| `checks/Get-DiskSpaceHealth.ps1` | Fixed-disk capacity and optional capacity trends |
| `checks/Get-GmsaHealth.ps1` | gMSA inventory and optional host tests |
| `checks/Get-PrivilegedAccountHealth.ps1` | Privileged-group membership and logons |
| `checks/Get-PrivilegedExposureHealth.ps1` | Stale/service-enabled privileged accounts, additional groups and local Administrators inventory |
| `checks/Get-ServerInventoryHealth.ps1` | Recently created server accounts |
| `checks/Get-ServerRebootHealth.ps1` | Server last-boot time |
| `checks/Get-ServerOperationsHealth.ps1` | Pending Windows updates, critical services, event-log capacity and event collectors |
| `checks/Get-SecurityPostureHealth.ps1` | Quick security-hygiene checks: krbtgt age, built-in Administrator, stale accounts, weak account flags, Kerberoasting/AS-REP exposure, unconstrained delegation, password policy, AD Recycle Bin |
| `checks/Format-HealthDate.ps1` | Report timestamp formatting |
| `checks/Write-HealthLog.ps1` | Run log helpers (file logging and retention) |

#### Prerequisites

- Windows PowerShell 5.1 or later on a domain-connected Windows computer with the ActiveDirectory RSAT module and read access to AD. The script runs in the current user's security context and makes no configuration changes.
- WinRM/PowerShell remoting and permission to read the LocalMachine certificate store on each server. gMSA tests also require the ActiveDirectory module on each specified host and permission to run `Test-ADServiceAccount` there.
- Remote CIM/WMI access to each server and the Configuration Manager SMS Provider, including permission to read the site namespace and status messages.
- For the expanded checks, remote PowerShell/CIM access to the named servers and CA hosts, DNS resolution, the AD replication cmdlets, and permission to read local group membership, Windows Update status and event logs. Online certificate revocation checks require the target to reach the relevant CRL/OCSP endpoints.
- Permission to read the Security event log on every explicitly specified log server. Relevant audit policies must be enabled and events must still be retained.

#### Firewall requirements: sources and destinations

These requirements apply to **`Get-EnvironmentHealth.ps1`**, not to the unrelated provisioning scripts. The HTML dashboard renderer needs no remote access to display a saved report. The collector is the computer running the report, whether it is a workstation, member server or DC. A monitored member server does not initiate connections back to the collector.

All ports below are **destination ports**. Source ports are normally ephemeral; allow stateful return traffic rather than opening matching inbound ports on the collector. Apply equivalent collector-outbound, destination-inbound and intervening network-firewall rules if those layers restrict traffic. Restrict management rules to the collector's actual source IP (or approved collector addresses), specific destination IPs, and the Domain profile. If NAT is involved, use the source address seen by the destination.

| Source | Destination | Protocol / destination port | Used for / when required |
|---|---|---|---|
| Collector | Member servers in `Servers` | TCP 5985 | WinRM: remote CIM disk, boot and service queries; certificate, local Administrators, Windows Update and log-file-size queries. |
| Collector | Member servers in `Servers` or `LogServers` | TCP 135 **and** dynamic RPC TCP 49152-65535 by default | Remote Event Log: Application/System/Security log metadata and privileged logon events. Enable the service-specific Remote Event Log rules, not a blanket host rule for this entire range. |
| Collector | DCs discovered in the current domain | TCP 5985 | WinRM: DFSR/W32Time service state and the remote UTC clock. Also needed if a DC is listed in `Servers`. |
| Collector | DCs discovered in the current domain or listed in `LogServers` | TCP 135 **and** dynamic RPC TCP 49152-65535 by default | Remote Event Log: DFS Replication events and, when selected, privileged logons and log metadata. TCP 135 alone is insufficient. |
| Collector | DCs serving the current domain, forest root, or other domains whose membership must be resolved | TCP 9389 | Active Directory Web Services (ADWS), used by the ActiveDirectory PowerShell cmdlets, including replication metadata queries. Allow access to the DCs that discovery can select, not just one hard-coded DC. |
| Collector | Each discovered DC | TCP 445 | SMB access to `\\DC\SYSVOL` and `\\DC\NETLOGON`. |
| Collector and remote check hosts | Their configured DNS resolvers (often DCs) | UDP and TCP 53 | DC/service discovery, A/SRV lookups and name resolution. The DNS destination need not be the monitored server. |
| Collector and remote check hosts | Their authentication/DC infrastructure | UDP and TCP 88; UDP/TCP 389 as needed for DC locator/LDAP | Existing domain authentication and discovery prerequisites. Preserve the environment's normal domain-member rules; ADWS on 9389 does not replace them. |
| Collector | Hosts in `GmsaTests`, `CertificateAuthorities`, `EventCollectors`, or `SccmProvider` | TCP 5985 | Optional remote PowerShell/CIM checks. The current SCCM calls use `Get-CimInstance -ComputerName` over WSMan, **not DCOM WMI**. These options alone do not require enabling generic WMI/DCOM firewall rules. |
| Hosts in `GmsaTests` | Appropriate DCs and DNS resolvers | ADWS TCP 9389 plus normal domain/DNS access above | The remote `Test-ADServiceAccount` check runs on the named host. Firewall access alone does not grant password retrieval rights or solve remoting credential delegation. |
| Servers being checked for certificate trust | CRL, OCSP and issuer/AIA locations referenced by their certificates | Usually TCP 80/443; TCP 389 for LDAP or TCP 445 for file-share locations if referenced | Outbound chain/revocation retrieval happens **on the target server**, not the collector. Allow only the actual PKI endpoints and ports, including any proxy requirements. |
| Servers being checked for updates | Their configured WSUS or Microsoft Update endpoints | Usually TCP 8530/8531 for WSUS, or TCP 80/443; use the configured endpoint ports | Windows Update searches run on each target. Preserve the update infrastructure's approved endpoint/proxy rules. |
| Collector | A file server used for an explicitly configured UNC report, log or capacity-history path | TCP 445 | Only if output/history is stored on a network share instead of a local path. |

The script uses the default WinRM HTTP transport on TCP 5985. Merely opening HTTPS TCP 5986 is **not** sufficient: HTTPS-only environments need an HTTPS listener and corresponding script changes (`Invoke-Command -UseSSL` and SSL CIM sessions). Domain Kerberos authentication protects WinRM message content over HTTP; do not enable Basic authentication, unencrypted messages or broad TrustedHosts entries as a firewall workaround.

Dynamic RPC ranges can be customized; use the destination's actual configured range on intervening firewalls. The built-in host rules constrain RPC to the Event Log service and endpoint mapper. Named-pipe RPC over SMB is not needed for the report's normal TCP Remote Event Log path, so `RemoteEventLogSvc-NP-In-TCP` need not be enabled just for these checks.

This is not a replacement for the domain's existing networking baseline. Kerberos password changes (TCP/UDP 464), domain time synchronization (UDP 123), Global Catalog/LDAPS (TCP 3268/3269/636) and domain-member secure-channel RPC may be required by your environment, but are not extra direct probes made by this report. DC-to-DC AD/DFSR replication rules must already exist; do not open those ports between all member servers to collect replication metadata. The report's time check reads the clock over WinRM, not NTP. Event-forwarding inventory uses WinRM to the collector host; it does not configure event-source-to-collector subscriptions or their firewall rules.

##### Scoped Windows Defender Firewall examples

Run these examples **locally in an elevated PowerShell on the destination server**, or deploy equivalent rules through your approved GPO. They do not configure listeners, start services or grant report permissions. Replace the documentation-only addresses before running:

| Role | Example address | Firewall role |
|---|---|---|
| Reporting computer / collector | `192.0.2.10` | Source of management connections |
| Monitored member server | `192.0.2.20` | Destination for member-server checks |
| Domain controller | `192.0.2.30` | Destination for DC/AD checks |

**On each monitored member server or DC:** allow WinRM from the collector; enable the two Event Log TCP rules only where the matrix requires remote event access. For a DC use its own IP for `$DestinationIP`, not the member-server example.

```powershell
$CollectorIP = '192.0.2.10'
$DestinationIP = '192.0.2.20' # On a DC, replace with that DC's IP, e.g. 192.0.2.30

New-NetFirewallRule -Name 'EnvironmentHealth-WinRM-In' `
    -DisplayName 'Environment health - WinRM from collector' `
    -Direction Inbound -Action Allow -Profile Domain `
    -Protocol TCP -LocalPort 5985 -Service WinRM `
    -LocalAddress $DestinationIP -RemoteAddress $CollectorIP

Set-NetFirewallRule -Name 'RemoteEventLogSvc-In-TCP', `
    'RemoteEventLogSvc-RPCSS-In-TCP' `
    -Enabled True -Profile Domain `
    -LocalAddress $DestinationIP -RemoteAddress $CollectorIP
```

**Additionally on each DC:** allow ADWS and SMB from the collector if existing approved rules do not already permit them. DNS, Kerberos and other existing domain rules still apply. Add a gMSA test host as an approved ADWS source if needed; do not allow every member server by default.

```powershell
$CollectorIP = '192.0.2.10'
$DestinationIP = '192.0.2.30'

New-NetFirewallRule -Name 'EnvironmentHealth-ADWS-In' `
    -DisplayName 'Environment health - ADWS from collector' `
    -Direction Inbound -Action Allow -Profile Domain `
    -Protocol TCP -LocalPort 9389 -Service ADWS `
    -LocalAddress $DestinationIP -RemoteAddress $CollectorIP

New-NetFirewallRule -Name 'EnvironmentHealth-SMB-In' `
    -DisplayName 'Environment health - SYSVOL and NETLOGON from collector' `
    -Direction Inbound -Action Allow -Profile Domain `
    -Protocol TCP -LocalPort 445 `
    -LocalAddress $DestinationIP -RemoteAddress $CollectorIP
```

The custom `New-NetFirewallRule` examples are one-time setup; inspect existing rules before rerunning. `Set-NetFirewallRule` changes the existing Event Log rules and their scopes, so preserve any other approved monitoring sources when adapting the example. Broader existing allow rules are not narrowed by adding a scoped rule. GPO policy can override local changes; inspect the effective policy and use separate member-server/DC GPO scopes where appropriate. Never disable the firewall or expose management services to public networks.

##### Verify from the reporting computer

Use the **same host and account** that runs the report; replace the names with your member server and DC.

```powershell
# Member server: WinRM/CIM and RPC Event Log access are independent.
Test-WSMan srv01
Get-CimInstance -ComputerName srv01 -ClassName Win32_OperatingSystem -ErrorAction Stop
Get-WinEvent -ComputerName srv01 -LogName System -MaxEvents 1 -ErrorAction Stop

# DC: test the actual transports used by the report.
Test-WSMan dc01
Test-NetConnection dc01 -Port 9389
Get-ADRootDSE -Server dc01 -ErrorAction Stop
Test-Path '\\dc01\SYSVOL'
Test-Path '\\dc01\NETLOGON'
Get-WinEvent -ComputerName dc01 -LogName 'DFS Replication' -MaxEvents 1 -ErrorAction Stop

# These show the effective Event Log rule scopes on the destination.
Invoke-Command -ComputerName dc01 -ScriptBlock {
    Get-Service EventLog, WinRM, ADWS
    Get-NetFirewallRule -PolicyStore ActiveStore -Name 'RemoteEventLogSvc*' |
        Select-Object Name, Enabled, Profile, Direction, Action
    Get-NetFirewallRule -PolicyStore ActiveStore -Name 'RemoteEventLogSvc*' |
        Get-NetFirewallAddressFilter |
        Select-Object LocalAddress, RemoteAddress
}
```

`Test-NetConnection dc01 -Port 135` succeeding proves only that the RPC endpoint mapper is reachable. If remote `Get-WinEvent` fails with "The RPC server is unavailable" while the following works, inspect the Event Log firewall rules and the negotiated dynamic RPC path:

```powershell
Invoke-Command -ComputerName dc01 -ScriptBlock {
    Get-WinEvent -LogName System -MaxEvents 1 -ErrorAction Stop
}
```

That command uses WinRM and reads the log locally; it does **not** test or repair the report's direct RPC event queries. An "Access is denied" error instead needs a permissions/authentication investigation. A reachable port alone never proves permissions, listener configuration, audit coverage or report health.

Microsoft references: [AD/domain firewall ports](https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/config-firewall-for-ad-domains-and-trusts) and [WinRM installation and configuration](https://learn.microsoft.com/en-us/windows/win32/winrm/installation-and-configuration-for-windows-remote-management).

#### How to run

```powershell
$report = .\Get-EnvironmentHealth.ps1 `
    -Servers 'srv01.corp.example.com', 'srv02.corp.example.com' `
    -LogServers 'dc01.corp.example.com', 'dc02.corp.example.com', 'srv01.corp.example.com' `
    -EventCollectors 'wec01.corp.example.com' `
    -AdditionalPrivilegedGroups 'Server Admins','PKI Admins' `
    -CertificateAuthorities 'ca01.corp.example.com' `
    -ExpectedCertificateTemplates 'Corp-Workstation','Corp-Server' `
    -CapacityHistoryPath 'C:\ProgramData\EnvironmentHealth\capacity.json' `
    -GmsaTests @{ 'srv01.corp.example.com' = @('svcApp') } `
    -SccmProvider 'sccm01.corp.example.com' -SiteCode 'ABC'

$report | Select-Object Check, Target, Status, Detail | Format-Table -Wrap
$report | Where-Object { $_.Status -ne 'OK' } | Format-List
$report | Where-Object { $_.Check -eq 'Privileged logons' } | Select-Object -ExpandProperty Data
$report | ConvertTo-Json -Depth 10 | Set-Content -Encoding UTF8 'C:\Reports\environment-health.json'
```

#### XML configuration and logo

The optional XML configuration holds report targets, thresholds and dashboard settings. Copy `EnvironmentHealth.example.xml` to a protected location, edit the example values for your environment and remove settings you do not use. XML can contain sensitive server and account names: restrict file access; only the logo is encrypted.

```powershell
New-Item -ItemType Directory -Path C:\Reports -Force | Out-Null
Copy-Item .\EnvironmentHealth.example.xml C:\Reports\EnvironmentHealth.xml
# Edit C:\Reports\EnvironmentHealth.xml before running.
$report = .\Get-EnvironmentHealth.ps1 -ConfigPath C:\Reports\EnvironmentHealth.xml
$report | .\New-EnvironmentHealthDashboard.ps1 -ConfigPath C:\Reports\EnvironmentHealth.xml
```

In `<Report>`, arrays use repeated `<Value>` elements. `DomainControllers` selects DCs in the current domain for directory health; omit it to discover all DCs, and explicitly list DCs in `LogServers` for security-log checks. `Servers` lists member servers, `LogServers` lists log sources and `EventCollectors` lists Windows Event Collector hosts; each can contain multiple values. `GmsaTests` maps each `<Host name="...">` to one or more `<Account>` elements. Use one scalar `SccmProvider` and one three-character `SiteCode`, or omit both. Other collector parameters in the table below can be supplied as scalar elements; `AdditionalPrivilegedGroups`, `CertificateAuthorities`, `ExpectedCertificateTemplates` and `CriticalServices` use repeated `<Value>` elements. Omitted values retain their script defaults. Explicit command-line parameters override the corresponding XML values.

For an encrypted logo, run on the Windows computer and under the Windows account that will generate the dashboard:

```powershell
.\Set-EnvironmentHealthLogo.ps1 -ConfigPath C:\Reports\EnvironmentHealth.xml -LogoPath C:\Images\logo.png
```

The helper encrypts the PNG with Windows DPAPI `CurrentUser` and stores ciphertext as `Dashboard/EncryptedLogo` in the XML. It cannot normally be decrypted by another account or computer; for a scheduled gMSA task encrypt it using that same gMSA context on that host. Back up the original PNG securely and re-encrypt after moving the configuration. The generated HTML contains the **unencrypted** embedded logo and report data; protect it accordingly. When no encrypted logo is configured, an optional `logo.png` beside the dashboard script is used as before; if neither exists, no logo is shown. A decryption error stops generation rather than silently dropping the logo.

#### Run time, progress and parallel checks

Checks run as separate tasks per check and target (each DC, server, log server and event collector) in a runspace pool, up to `ThrottleLimit` at a time. This works in Windows PowerShell 5.1; PowerShell 7 is not required. After privileged group membership is resolved, the console shows a progress bar and one line per completed task with status counts and duration, for example `[7/22] Certificates | srv01 | OK=1 Warning=1 | 41.3 s`. The same lines are written to the log. Console lines use `Write-Host`, so they are not added to the returned report objects. Results are returned in task order; identical repeated results are returned once. With `CapacityHistoryPath`, disk checks for all servers run as one task so the shared history file is updated consistently.

Use the per-task durations to find slow checks. Typical causes:

- **Certificate trust and revocation:** every LocalMachine certificate is chain-built; with `Online`, unreachable CRL/OCSP endpoints can each wait for the URL timeout. On networks without access to those endpoints, use `-CertificateRevocationMode Offline` (cached data only) or `NoCheck`. Offline or disabled checking can miss revoked certificates; the result detail shows the mode used.
- **Pending Windows updates:** the Windows Update search runs on each server and can take minutes. It now runs in parallel with other checks.
- **Unreachable hosts or blocked ports:** WinRM, CIM and RPC requests can wait for timeouts. Fix firewall or name-resolution failures, or remove the host from the configuration.

Higher `ThrottleLimit` values can increase load on DCs, servers and the collector; the default is suitable for small environments.

Create the report directory first and restrict access to the resulting file: membership, hostnames and security events can be sensitive. Omit optional targets to skip those checks; skipped checks are reported as `NotConfigured`, not as healthy. Each result has `Check`, `Target`, `Status`, `Detail` and a `Data` array. Report date fields and log timestamps use **UTC** in `yyyy-MM-dd HH:mm` (24-hour clock); seconds are omitted, not rounded. Calculations and capacity-history files retain their original precision. Timestamps embedded in externally supplied event messages are not reformatted. `Warning` means an observed threshold or backup condition needs review, `Error` means collection failed, and `Partial` means collection may be incomplete. An AD initialization failure stops the script; individual check failures are returned as results. Empty `Data` is not proof of health if the status is not `OK`.

| Parameter | Default | Description |
|---|---|---|
| `Servers` | None | Explicit critical servers for certificates, disks, boot times, local Administrators, Windows updates, services and event logs. |
| `ConfigPath` | None | Optional XML configuration file. Explicit script parameters override XML settings. |
| `DomainControllers` | All discovered current-domain DCs | Optional list of current-domain DCs for directory health checks. `LogServers` is configured separately. |
| `LogServers` | None | Computers whose local Security logs are queried; include all relevant DCs and servers. |
| `EventCollectors` | None | Windows Event Collector hosts whose Wecsvc state and subscription inventory are checked. |
| `AdditionalPrivilegedGroups` | None | Additional domain groups to inventory for effective membership and privileged account exposure. |
| `CertificateAuthorities` | None | CA hosts whose CertSvc service state is checked. |
| `ExpectedCertificateTemplates` | None | Template names expected to be published by at least one enterprise CA. |
| `GmsaTests` | None | Hashtable of host names to arrays of installed gMSA names to test on those hosts. |
| `SccmProvider`, `SiteCode` | None | SMS Provider host and three-character site code; provide both or neither. |
| `NewServerDays` | 30 | Lookback for server computer-object creation. |
| `CertificateDays` | 60 | Report certificates expiring in fewer than this many days, including expired certificates. |
| `LogonDays` | 1 | Security event lookback in days. |
| `PrivilegedLogonMaxEvents` | 5000 | Maximum events returned per privileged-logon query on each log server. Reaching it marks the result `Partial`. |
| `BackupMaxAgeDays` | 2 | Lookback for Configuration Manager status messages. |
| `ReplicationMaxAgeHours` | 24 | Maximum age for successful AD replication partner metadata. |
| `TimeOffsetMinutes` | 5 | Maximum absolute DC clock offset from the report collector. |
| `DiskFreePercent` | 20 | Warn when a fixed logical disk has strictly less than this percentage free. |
| `CriticalServices` | EventLog, LanmanServer, W32Time, Winmgmt, WinRM | Automatic services expected to be running on each `Servers` target. |
| `EventLogMaxPercent` | 90 | Warn when Application, System or Security log files reach this percentage of configured maximum. |
| `CapacityHistoryPath` | None | Optional local JSON history file for disk trend comparisons; protect it like other report data. |
| `CapacityTrendDays` | 7 | Minimum sample age for a disk capacity trend comparison. |
| `CapacityTrendDropPercent` | 10 | Warn when free capacity drops by at least this many percentage points over the trend interval. |
| `StaleDays` | 90 | Enabled users/computers with no logon for this many days are reported as stale. |
| `KrbtgtMaxAgeDays` | 180 | Warn when the krbtgt password is older than this. |
| `MinPasswordLength` | 12 | Minimum acceptable default-domain-policy password length. |
| `LogPath` | `.\Logs` next to the script | Directory for timestamped `EnvironmentHealth_*.log` files (one line per result, one line per completed check task with duration, and run start/finish). Pass an empty string to disable logging. |
| `LogRetentionDays` | 30 | Log files older than this are deleted at the start of each run. |
| `ThrottleLimit` | 8 | Maximum check tasks run in parallel. Use `1` to run one task at a time. |
| `CertificateRevocationMode` | `Online` | Revocation checking for certificate trust: `Online`, `Offline` (cached CRLs/OCSP only) or `NoCheck`. |

#### Optional test certificate and gMSA setup

**Neither a test certificate nor a new gMSA is required to run the report.** The certificate check inspects existing certificates on `Servers`; it does not create, enroll or bind any certificates. The script runs under the current user, which needs the permissions in the prerequisites. It inventories existing gMSAs in AD even without `GmsaTests`; individual host tests are `NotConfigured` unless explicitly supplied. WinRM over the default HTTP transport does not require a certificate.

The following examples modify the environment. Use a disposable lab or obtain approval first; replace all example names and paths. Do not create test objects or alter a production KDS configuration solely to run the report.

##### Optional: test the certificate check

On a **lab member server**, in an elevated Windows PowerShell session, create a short-lived self-signed certificate in the store checked for expiration:

```powershell
$cert = New-SelfSignedCertificate -Type Custom -Subject 'CN=EnvironmentHealth-Test-Only' `
    -CertStoreLocation 'Cert:\LocalMachine\My' `
    -NotAfter (Get-Date).AddDays(7)
$cert | Select-Object Subject, Thumbprint, NotAfter
```

Save the thumbprint to identify this exact certificate later. Do not bind it to a service, trust it as a root, export its private key or use it for production authentication. It will normally produce an **expiry warning** with the default 60-day window and a **trust/revocation warning** because it is self-signed; these are expected and do not demonstrate that a production CA or revocation endpoint works.

From the report collector, replace the server name and find the test certificate in the results:

```powershell
$report = .\Get-EnvironmentHealth.ps1 -Servers 'labserver.corp.example.com'
$report | Where-Object { $_.Check -in @('Certificates', 'Certificate trust and revocation') } |
    Format-List Check, Target, Status, Detail, Data
```

After testing, remove **only the certificate you created**, on that same lab server. Replace the placeholder with its recorded thumbprint and verify the displayed certificate before removal:

```powershell
$thumbprint = 'PASTE-THE-RECORDED-THUMBPRINT'
$testCert = Get-Item -LiteralPath "Cert:\LocalMachine\My\$thumbprint" -ErrorAction Stop
$testCert | Format-List Subject, Thumbprint, NotAfter
Remove-Item -LiteralPath $testCert.PSPath -Confirm
```

This removes the certificate from `LocalMachine\My`; it does not revoke a certificate or remove anything from a trust store.

##### Optional: create and test a gMSA

Use an existing approved gMSA where possible. Create a new one only if an approved workload needs it, for example to run a scheduled report. Creating it requires appropriate delegated AD permissions, the ActiveDirectory RSAT module, a domain-joined host and a usable KDS root key. Verify the forest/domain and host prerequisites in [Microsoft's gMSA guidance](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/group-managed-service-accounts/group-managed-service-accounts/manage-group-managed-service-accounts).

On a DC or AD management host, first check for an existing KDS root key:

```powershell
Get-KdsRootKey
```

If none exists, consult the AD administrators before creating one: it is forest-wide infrastructure, not a per-account test object. **Only if approved and no usable key exists**, an AD administrator can create one on a DC:

```powershell
Add-KdsRootKey -EffectiveImmediately
```

Follow [Microsoft's KDS root-key procedure](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/group-managed-service-accounts/group-managed-service-accounts/create-the-key-distribution-services-kds-root-key); despite the parameter name, allow replication and the documented safety interval (up to 10 hours). Do not backdate the key in production. An existing key must also be usable and replicated to the relevant DCs.

For a **new outbound-only report account**, run the following from the AD management host after approval. `labserver` is the computer that will run or test the gMSA; only that computer is granted managed-password retrieval here. The gMSA name must be unique in the forest.

```powershell
Import-Module ActiveDirectory
$hostComputer = Get-ADComputer -Identity 'labserver' -ErrorAction Stop
New-ADServiceAccount -Name 'gmsa-health' `
    -DNSHostName 'gmsa-health.corp.example.com' `
    -RestrictToOutboundAuthenticationOnly `
    -PrincipalsAllowedToRetrieveManagedPassword $hostComputer
```

After AD replication, sign in **locally on the authorized host** and run the following in elevated Windows PowerShell with the ActiveDirectory RSAT module installed:

```powershell
Import-Module ActiveDirectory
Install-ADServiceAccount -Identity 'gmsa-health'
Test-ADServiceAccount -Identity 'gmsa-health'
```

`True` confirms that this host can use the account; a failure requires investigation of KDS readiness, AD replication, host authorization, DNS and connectivity. Grant the gMSA only the AD, event-log, WinRM/CIM, file and other access required by the chosen report checks; password retrieval permission does not grant those rights. To schedule the report, use the [dashboard scheduled-task example](#dashboard-setup), grant **Log on as a batch job** on the reporting host and verify the completed task and output. A working `Test-ADServiceAccount` result alone does not prove that the report's permissions are sufficient.

To include the installed account in the report's optional host test, run from the collector:

```powershell
$report = .\Get-EnvironmentHealth.ps1 `
    -GmsaTests @{ 'labserver.corp.example.com' = @('gmsa-health') }
$report | Where-Object { $_.Check -eq 'gMSA test' } |
    Format-List Check, Target, Status, Detail
```

The remote host needs the AD module and access to a DC. A WinRM second-hop authentication restriction can make the report's remote test fail even if the local test succeeds; investigate authentication and permissions rather than enabling unrestricted delegation.

#### Scope and interpretation

- Baseline group checks cover the current domain's Domain Admins and built-in Backup Operators and the forest root's Enterprise Admins. `AdditionalPrivilegedGroups` are resolved in the current domain. Privileged-account findings flag stale/missing replicated logon timestamps and user accounts with SPNs for review; they are not a substitute for an approved role model or a verdict that membership is unauthorized. Local Administrators results are inventories, not policy comparisons.
- Directory health checks use AD replication failure and partner metadata, LDAP rootDSE reachability, DNS A/SRV records, SYSVOL/NETLOGON path access, DFS Replication warnings/errors, and the time difference between each DC and the report collector. DNS registration uses SRV answers (not additional A/AAAA records); an unsuccessful SRV query or an SRV answer without a target makes per-DC results `Partial`, not healthy. Event-log checks do not measure DFS-R backlog or prove SYSVOL consistency; collector clock comparison does not prove the configured domain time hierarchy is correct.
- New servers are AD computer objects created during the lookback whose `operatingSystem` attribute contains `Server`; stale or missing attributes and other domains are not covered.
- gMSA inventory is AD configuration, not proof that an account works. `GmsaTests` tests only the named accounts on the named hosts, not every possible host.
- Expiry reporting remains limited to `Cert:\LocalMachine\My`; chain and online revocation checks enumerate LocalMachine certificate stores. User stores are not scanned. CA checks report CertSvc availability on configured hosts and compare expected template names with enterprise CA publication; they do not validate issuance policy, CA database health or CA certificate lifecycle.
- SCCM backup reports success message 5035 and subsequent warning/error status messages from `SMS_SITE_BACKUP` within the lookback. `OK` indicates a recent success message with no later warning/error in that window, not that a later backup completed or that a restore will work. Other backup products and SQL-only backups are not checked. See [Microsoft's status-message reference](https://learn.microsoft.com/en-us/intune/configmgr/develop/reference/core/servers/manage/sms_statusmessage-server-wmi-class).
- Logons include event 4624 when the target SID matches a currently resolved member of the three groups, plus event 4672 special-privilege assignments for all accounts except SYSTEM, LOCAL SERVICE, NETWORK SERVICE and members of the domain's Domain Controllers group (up to 20 excluded SIDs). Filtering runs as an XPath query in the remote Event Log service, so only matching events cross the network. Each query returns at most `PrivilegedLogonMaxEvents` newest events; if reached, the result is `Partial`. Event 4672 can be correlated with 4624 via `LogonId` on the same host. Group membership at the time of an event, other privileged groups, events on unlisted hosts, missing audit policy and expired logs are not covered. Results can be large.
- Disk checks cover fixed logical disks only, not unmounted volumes or network shares. Last boot time is informational, not an uptime alert.
- Pending Windows updates are queried from each host's configured update source and are not compared with an approved patch baseline. Event collector checks inventory Wecsvc and configured subscriptions; they do not prove every source forwards the required channels. A non-running Wecsvc is reported as `NotConfigured` and subscriptions are not queried; investigate if the server is expected to collect events. Service-query and subscription-enumeration failures are still `Error`. Disk trends require repeated runs using the same protected `CapacityHistoryPath`.

#### Checks to consider later

- DFS-R SYSVOL backlog and consistency, including GPO contents and versions across DCs.
- Delegated AD permissions and privileged ACLs compared with an approved role model.
- Fine-grained password policy coverage, unexpected exceptions and effective policies.
- Backup-product-specific off-site/immutable-copy evidence and scheduled restore-test results.
- End-to-end event forwarding checks for expected sources, subscriptions and delivery freshness.

#### Configure checks reported as `NotConfigured`

`NotConfigured` means a required parameter or product integration was not supplied. It does not mean the control passed or failed. Configure only the checks that are in scope, rerun collection and regenerate the dashboard.

| Report check or group | Configuration required |
|---|---|
| Server, disk, reboot, certificate, Windows Update, service and local Administrators checks | Pass `-Servers` with the critical member server FQDNs, for example `-Servers 'srv01.corp.example.com','srv02.corp.example.com'`. |
| Privileged Security-log events | Pass `-LogServers` with the DCs and member servers to read. Enable the required audit policy and keep events for at least `-LogonDays`. |
| gMSA host test | Pass `-GmsaTests` as a host-to-account mapping, for example `-GmsaTests @{ 'srv01.corp.example.com' = @('svcApp') }`. |
| Windows Event Forwarding collector | Pass `-EventCollectors` with the FQDN of each actual collector. Wecsvc must be running for subscription enumeration. |
| SCCM/Configuration Manager backup and version | Pass both `-SccmProvider 'provider.corp.example.com'` and `-SiteCode 'ABC'`. The account needs read access to `root/SMS/site_<SiteCode>` on the SMS Provider. |
| Certificate authority service and templates | Pass `-CertificateAuthorities` with CA FQDNs and `-ExpectedCertificateTemplates 'Template1','Template2'` to compare publication against an approved baseline. |
| Additional privileged role groups | Pass `-AdditionalPrivilegedGroups 'Server Admins','PKI Admins'`, replacing them with groups approved by the role model. |
| Disk capacity trends | Pass `-CapacityHistoryPath 'C:\ProgramData\EnvironmentHealth\capacity.json'` and run repeatedly. Use the same protected file and keep snapshots long enough for `-CapacityTrendDays`. |
| Off-site/secondary/immutable backup copies | The script has no provider-neutral integration for this. Integrate a read-only source from the approved backup platform, such as its API or module, and check recent copy success, destination, retention/lock status and vendor errors. |
| Scheduled restore tests | The script has no provider-neutral restore-test integration. Schedule and record an isolated restore in the approved backup platform, then integrate vendor/API/ticket evidence. Verify recovery success and integrity, not only that the restore job started. |

Before trusting a backup integration, define its workload scope and thresholds for copy age, recovery age and restore-test frequency. A successful primary job or copy is not proof that a recovery point is restorable.

For full help, run `Get-Help .\Get-EnvironmentHealth.ps1 -Full`.

### New-EnvironmentHealthDashboard.ps1

Renders the results from `Get-EnvironmentHealth.ps1` as one self-contained, offline HTML file styled like [windows-security-health-dashboard](https://github.com/DambergC/windows-security-health-dashboard): status cards, an attention-items table, tabs per check group (Active Directory, privileged access, certificates, backups, security posture, gMSA, Configuration Manager and server operations), sortable tables, find-in-page (`/`), a row detail dialog and print/PDF. It makes no changes to AD or servers and only writes the output file. Keep the `templates` directory next to the script.

The overview shows **one tile per check**, combining all target servers. Its status reflects the worst result and its subtitle shows status counts. Click a tile to see results by target, then click a target row for full detail. The attention-items and results tables retain individual target results.

```powershell
.\Get-EnvironmentHealth.ps1 -Servers 'srv01' | .\New-EnvironmentHealthDashboard.ps1 -OutputPath C:\Reports\health.html
.\New-EnvironmentHealthDashboard.ps1 -InputPath C:\Reports\environment-health.json -OutputPath C:\Reports\health.html
```

Parameters: `InputObject` (pipeline), `InputPath` (JSON from `ConvertTo-Json -Depth 10`), `OutputPath` (default `.\EnvironmentHealthDashboard.html`) and `Title`. Report data is embedded as inert JSON and rendered with `textContent`. The file can contain sensitive membership and host data; restrict access to it.

**Optional logo:** Place a PNG named `logo.png` beside `New-EnvironmentHealthDashboard.ps1`, for example `C:\Scripts\HealthDashboard\logo.png`, then generate the dashboard again. The logo appears at the top left beside the heading and is embedded in the HTML. If neither this file nor an encrypted XML logo is present, no logo is shown. An unreadable file or invalid PNG signature stops generation with an error. The generated HTML contains the logo even if the original file is later removed.

Report dates, including `LastLogonDate` and `PasswordLastSet`, use UTC `yyyy-MM-dd HH:mm` strings (for example `2026-11-24 08:38`), including in JSON exports from Windows PowerShell 5.1. Missing dates remain null. The dashboard also formats legacy `/Date(...)/` and ISO 8601 values in older reports. After updating the scripts and the `templates` directory, rerun the report and regenerate the HTML; existing exported files are not changed automatically. `LastLogonDate` is based on the replicated `lastLogonTimestamp`, so it is approximate rather than the precise most recent logon. To find the latest logon across domain controllers, query the non-replicated `lastLogon` on each DC.

#### Dashboard setup

1. **Prepare a management host.** Use a domain-joined Windows computer with Windows PowerShell 5.1 or later and the ActiveDirectory RSAT module (`Add-WindowsCapability -Online -Name Rsat.ActiveDirectory.DS-LDS.Tools~~~~0.0.1.0` on Windows 10/11, or `Install-WindowsFeature RSAT-AD-PowerShell` on Windows Server). Rendering the dashboard itself needs no module and no network access.
2. **Copy the files.** Clone or download this repository and keep these items together in one folder, for example `C:\Scripts\HealthDashboard`: `Get-EnvironmentHealth.ps1`, `New-EnvironmentHealthDashboard.ps1`, the `checks` directory and the `templates` directory.
3. **Allow the scripts to run.** Unblock the files and, if needed, permit local scripts for your user:

   ```powershell
   Get-ChildItem C:\Scripts\HealthDashboard -Recurse -File | Unblock-File
   Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
   ```

4. **Create a protected output folder.** The report contains membership and host data; grant access only to administrators (for example `C:\Reports`, with inheritance removed and access limited to your admin group).
5. **Generate the dashboard.**

   ```powershell
   cd C:\Scripts\HealthDashboard
   .\Get-EnvironmentHealth.ps1 -Servers 'srv01' -LogServers 'dc01' |
       .\New-EnvironmentHealthDashboard.ps1 -OutputPath C:\Reports\health.html
   Invoke-Item C:\Reports\health.html
   ```

6. **Open and share carefully.** The HTML file is self-contained and works offline in any modern browser; press `/` to search, click a row for details, and use print for a PDF.
7. **Optional: refresh on a schedule.** Run as an account with the read access listed in the prerequisites above (ideally a gMSA):

   ```powershell
   $action  = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument '-NoProfile -ExecutionPolicy Bypass -Command "cd C:\Scripts\HealthDashboard; .\Get-EnvironmentHealth.ps1 -Servers srv01 -LogServers dc01 | .\New-EnvironmentHealthDashboard.ps1 -OutputPath C:\Reports\health.html"'
   $trigger = New-ScheduledTaskTrigger -Daily -At 06:00
   Register-ScheduledTask -TaskName 'Environment Health Dashboard' -Action $action -Trigger $trigger `
       -User 'CORP\gmsa-health$' -LogonType Password -RunLevel Limited
   ```

   Using a gMSA requires `-LogonType Password` with the gMSA principal and no stored password; the account needs the "Log on as a batch job" right.

### Create-ADgroupAndGPO.ps1

Creates one global security group and one GPO per computer found in a given OU (including nested OUs). The GPO adds the group to a local group on the computer — `Administrators` by default, or `Remote Desktop Users`, `Users`, or any custom local group via `-LocalGroup` — using Group Policy Preferences. The GPO is security-filtered so it only applies to that specific computer and is linked to the computer's OU. Domain controllers are excluded.

#### Prerequisites

- Windows PowerShell 5.1 or later
- RSAT PowerShell modules:
  - `ActiveDirectory`
  - `GroupPolicy`

  Install on Windows Server: `Install-WindowsFeature RSAT-AD-PowerShell, GPMC`
  Install on Windows 10/11: `Add-WindowsCapability -Online -Name Rsat.ActiveDirectory.DS-LDS.Tools~~~~0.0.1.0; Add-WindowsCapability -Online -Name Rsat.GroupPolicy.Management.Tools~~~~0.0.1.0`
- An account with permissions to:
  - Create security groups in the target group OU
  - Create and link GPOs in the domain (writes to SYSVOL)
- Network access to the PDC emulator (all changes are made against it)
- Write access to the log file location (defaults to the script folder)

#### How to run

Always start with `-WhatIf` to preview what would be created:

```powershell
.\Create-ADgroupAndGPO.ps1 `
    -ServerOU 'OU=Servers,DC=corp,DC=example,DC=com' `
    -GroupOU 'OU=AdminGroups,DC=corp,DC=example,DC=com' `
    -WhatIf
```

Then run it for real:

```powershell
.\Create-ADgroupAndGPO.ps1 `
    -ServerOU 'OU=Servers,DC=corp,DC=example,DC=com' `
    -GroupOU 'OU=AdminGroups,DC=corp,DC=example,DC=com'
```

With custom naming templates (`{ServerName}` is required, `{OUPath}` is optional and includes a trailing hyphen when nonempty):

```powershell
.\Create-ADgroupAndGPO.ps1 `
    -ServerOU 'OU=Servers,DC=corp,DC=example,DC=com' `
    -GroupOU 'OU=AdminGroups,DC=corp,DC=example,DC=com' `
    -GroupNameTemplate 'ADM-{ServerName}' `
    -GpoNameTemplate 'GPO-LocalAdmin-{OUPath}{ServerName}'
```

Target another local group than `Administrators` (built-in groups `Administrators`, `Remote Desktop Users` and `Users` are targeted by their well-known SIDs; any other value is treated as a custom local group that the GPO creates on the computer if it does not exist — adjust the name templates to match):

```powershell
.\Create-ADgroupAndGPO.ps1 `
    -ServerOU 'OU=Servers,DC=corp,DC=example,DC=com' `
    -GroupOU 'OU=AdminGroups,DC=corp,DC=example,DC=com' `
    -LocalGroup 'Remote Desktop Users' `
    -GroupNameTemplate 'SEC-{OUPath}{ServerName}-RDP' `
    -GpoNameTemplate 'LocalRDP-{OUPath}{ServerName}'
```

Repair a single computer where the group and an empty, unlinked managed GPO already exist:

```powershell
.\Create-ADgroupAndGPO.ps1 `
    -ServerOU 'OU=Servers,DC=corp,DC=example,DC=com' `
    -GroupOU 'OU=AdminGroups,DC=corp,DC=example,DC=com' `
    -RepairServer 'SRV01'
```

#### Parameters

| Parameter | Required | Default | Description |
|---|---|---|---|
| `ServerOU` | Yes | – | OU containing the computer accounts (nested OUs are searched) |
| `GroupOU` | Yes | – | OU where the security groups are created |
| `GroupNameTemplate` | No | `SEC-{OUPath}{ServerName}-Admin` | Name template for groups |
| `GpoNameTemplate` | No | `LocalAdmin-{OUPath}{ServerName}` | Name template for GPOs |
| `LocalGroup` | No | `Administrators` | Local group the AD group is added to: `Administrators`, `Remote Desktop Users`, `Users`, or a custom local group name |
| `RepairServer` | No | – | Repair a single named computer |
| `LogFile` | No | `Create-ServerAdminGpo.log` next to the script | Transcript log path; pass `''` to disable |

#### Behavior and safety

- Supports `-WhatIf` and `-Confirm` (ShouldProcess).
- Computers that already have both a matching group and GPO are skipped.
- The script validates naming collisions, group name length, GPO state and security filtering before linking, and aborts a computer with a warning if anything is unexpected.
- All actions are logged to a transcript file (unless `-WhatIf` is used or logging is disabled).

For full help, run:

```powershell
Get-Help .\Create-ADgroupAndGPO.ps1 -Full
```

### FolderSettings.ps1

Backs up a local folder's NTFS security and direct SMB shares to XML, then restores them after the folder has been recreated. It saves the folder's owner, group, permissions and inheritance settings, plus share permissions and supported share properties. Auditing rules are optional.

#### Prerequisites

- Windows PowerShell 5.1 or later, running as administrator, and the `SmbShare` module.
- Run on the source computer for backup and on the destination computer for restore. The destination may be another server, but the folder must exist at the same saved local path; the script does **not** create it. Volume roots, junctions and symbolic links cannot be selected as the target folder.
- Store the XML outside the target folder, in an existing directory. The script will not overwrite an existing backup. Protect the file from tampering and restore only a trusted backup.
- Restoring ownership may require the **Restore files and directories** privilege. Backing up and restoring audit rules with `-IncludeAudit` requires the **Manage auditing and security log** privilege.

#### How to run

Before the upgrade, save the settings:

```powershell
.\FolderSettings.ps1 -Mode Backup -FolderPath 'D:\Application\Data' -XmlPath 'C:\Backups\Data.xml'
```

To include the target folder's auditing rules, add `-IncludeAudit` to the backup command. The restore uses the audit selection saved in the XML.

Copy the XML to the destination server, recreate the folder at the same local path, then preview and restore:

```powershell
.\FolderSettings.ps1 -Mode Restore -XmlPath 'C:\Backups\Data.xml' -WhatIf
.\FolderSettings.ps1 -Mode Restore -XmlPath 'C:\Backups\Data.xml'
```

`-FolderPath` is optional during restore; if specified, it must match the path saved in the XML. `-WhatIf` previews the operation and does not change permissions or shares.

#### Parameters

| Parameter | Required | Description |
|---|---|---|
| `Mode` | Yes | `Backup` or `Restore`. |
| `FolderPath` | Backup only | Existing absolute local folder path; optional on restore and must match the saved path. |
| `XmlPath` | Yes | Backup XML file path. |
| `IncludeAudit` | No | Include the target folder's audit rules in the backup; ignored on restore. |

#### Behavior and safety

- Restore replaces the selected folder's saved NTFS security, including owner and group. It resets existing descendant permissions to inherited permissions: **explicit permissions on subfolders and files are removed**, and blocked inheritance is reset. Child owners are not changed. Only permissions configured for inheritance apply to children; permissions limited to the target folder do not propagate.
- Account SIDs in NTFS and share security descriptors are restored unchanged. Domain accounts must be available on the destination; source-server local accounts have different SIDs on another server and may not resolve or grant access. The script does not remap accounts.
- The script updates matching saved SMB shares or recreates missing shares pointing to the existing folder. It does not create the folder. Conflicting share names stop restore, and shares absent from the backup are left unchanged.
- File contents and individual child ACLs are not backed up. Parent ACLs are not saved, so different parent permissions on the destination can affect inherited permissions or cause verification to fail. Junctions and symbolic links below the target are not followed.
- DFS, administrative, temporary and clustered shares, as well as server-wide SMB settings, are not backed up. Restore is not transactional: if an error occurs, earlier changes may already have been applied.

For full help, run:

```powershell
Get-Help .\FolderSettings.ps1 -Full
```
