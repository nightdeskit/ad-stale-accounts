# Find stale accounts in Active Directory (free PowerShell script)

A single read-only PowerShell script that lists the accounts your Active Directory has quietly forgotten:

- Enabled **users** with no logon in 90+ days (leavers, old contractors, test users)
- Enabled users that **never logged on**
- Enabled users whose **password never expires**
- Enabled **computers** with no logon in 90+ days (domain controllers excluded)
- **Service accounts** (users with a servicePrincipalName), in their own list so they don't flood the stale lists

It changes nothing, needs no install, and writes one CSV per list.

## Usage

```powershell
# Requires the RSAT Active Directory module
.\Get-ADStaleAccounts.ps1                 # 90 days
.\Get-ADStaleAccounts.ps1 -StaleDays 60   # tighter
.\Get-ADStaleAccounts.ps1 -Server dc01.contoso.local -OutputPath C:\Reports

# Skip whole OUs (and everything under them)
.\Get-ADStaleAccounts.ps1 -ExcludeOU 'OU=Service Accounts,DC=contoso,DC=local','OU=Vendors,DC=contoso,DC=local'

# Treat SPN service accounts like normal users again
.\Get-ADStaleAccounts.ps1 -IncludeServiceAccounts
```

Service accounts that only authenticate non-interactively often have no `LastLogonDate`, so by default any enabled user with a servicePrincipalName is kept out of the stale and never-logged-on lists and reported in `Service-Accounts-With-SPN.csv` instead. Service accounts without an SPN can be skipped with `-ExcludeOU`.

Example output:

```
AD stale account check (read-only)
     23  Stale-Users-90-days
      6  Never-Logged-On-Users
     31  Password-Never-Expires
     17  Stale-Computers-90-days
     12  Service-Accounts-With-SPN
```

Install RSAT if needed:

- Windows Server: `Install-WindowsFeature RSAT-AD-PowerShell`
- Windows 10/11: `Add-WindowsCapability -Online -Name Rsat.ActiveDirectory.DS-LDS.Tools~~~~0.0.1.0`

Note: last-logon data comes from `lastLogonTimestamp`, which replicates every 9 to 14 days, so treat anything under ~14 days of the threshold with care.

## Want the full audit?

The **NightDesk AD Hygiene Audit Kit** goes further:

- 25+ checks: Kerberoastable admins, AS-REP roasting, unconstrained delegation, LAPS coverage, krbtgt password age, adminCount orphans, end-of-life Windows, Server 2016 end of support (12 Jan 2027), weak password policy, AD Recycle Bin and more
- A scored HTML report (0-100, grade A-F) with plain-English "why it matters" and "how to fix" for every finding
- A safe cleanup script: disables and quarantines stale accounts with live re-checks, -WhatIf and a one-command undo
- MSP Edition: white-label the report with your company name and logo, use across all clients

Get it at **[nightdeskit.gumroad.com/l/xfqmsh](https://nightdeskit.gumroad.com/l/xfqmsh)**.

## License

MIT. Use it anywhere.
