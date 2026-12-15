#Requires -Version 5.1
<#
.SYNOPSIS
    Free: list stale and never-used accounts in Active Directory (read-only).

.DESCRIPTION
    Lists enabled users and computers with no logon in -StaleDays days, users that never logged
    on, and enabled users whose password never expires. Exports CSVs. Changes nothing.

    This is the free sample of the NightDesk AD Hygiene Audit Kit, which adds 25+ security checks
    (Kerberoastable admins, AS-REP roasting, unconstrained delegation, LAPS coverage, krbtgt age,
    end-of-life Windows and more), a scored HTML report you can hand to a manager or client, and
    a safe cleanup script with an undo log.

.PARAMETER ExcludeOU
    One or more OU distinguished names to skip (the OU and everything under it), for example
    'OU=Service Accounts,DC=contoso,DC=local'.

.PARAMETER IncludeServiceAccounts
    By default, enabled users that have a servicePrincipalName are treated as service accounts:
    they are left out of the stale and never-logged-on lists (they often have no LastLogonDate)
    and listed in their own CSV instead. Use this switch to keep them in the stale lists.

.EXAMPLE
    .\Get-ADStaleAccounts.ps1 -StaleDays 90

.EXAMPLE
    .\Get-ADStaleAccounts.ps1 -ExcludeOU 'OU=Service Accounts,DC=contoso,DC=local'

.NOTES
    MIT License. NightDesk IT.
#>
[CmdletBinding()]
param(
    [ValidateRange(1, 3650)][int]$StaleDays = 90,
    [string]$Server,
    [string]$OutputPath = (Get-Location).Path,
    [string[]]$ExcludeOU = @(),
    [switch]$IncludeServiceAccounts
)

Import-Module ActiveDirectory -ErrorAction Stop
$p = @{}
if ($Server) { $p.Server = $Server }
$cutoff = (Get-Date).AddDays(-$StaleDays)

$excluded = @($ExcludeOU | Where-Object { $_ } | ForEach-Object { ',' + $_.Trim().TrimStart(',') })
function Test-Excluded([string]$dn) {
    foreach ($ou in $excluded) { if ($dn.EndsWith($ou, [System.StringComparison]::OrdinalIgnoreCase)) { return $true } }
    return $false
}

$users = @(Get-ADUser -Filter 'Enabled -eq $true' -Properties LastLogonDate, WhenCreated, PasswordNeverExpires, PasswordLastSet, ServicePrincipalName @p |
    Where-Object { -not (Test-Excluded $_.DistinguishedName) })
$computers = @(Get-ADComputer -Filter 'Enabled -eq $true' -Properties LastLogonDate, OperatingSystem, PrimaryGroupID @p |
    Where-Object { $_.PrimaryGroupID -ne 516 -and $_.PrimaryGroupID -ne 521 -and -not (Test-Excluded $_.DistinguishedName) })

$serviceAccounts = @($users | Where-Object { $_.ServicePrincipalName.Count -gt 0 -and $_.SamAccountName -ne 'krbtgt' })
$personUsers = if ($IncludeServiceAccounts) { $users } else { @($users | Where-Object { $_.ServicePrincipalName.Count -eq 0 }) }

$staleUsers = @($personUsers | Where-Object { $_.LastLogonDate -and $_.LastLogonDate -lt $cutoff -and $_.SamAccountName -ne 'krbtgt' } |
    Select-Object SamAccountName, Name, LastLogonDate, PasswordLastSet, DistinguishedName)
$neverUsed = @($personUsers | Where-Object { -not $_.LastLogonDate -and $_.WhenCreated -lt $cutoff } |
    Select-Object SamAccountName, Name, WhenCreated, DistinguishedName)
$neverExpire = @($users | Where-Object { $_.PasswordNeverExpires } |
    Select-Object SamAccountName, Name, PasswordLastSet, DistinguishedName)
$staleComputers = @($computers | Where-Object { $_.LastLogonDate -and $_.LastLogonDate -lt $cutoff } |
    Select-Object Name, OperatingSystem, LastLogonDate, DistinguishedName)
$serviceList = @($serviceAccounts |
    Select-Object SamAccountName, Name, LastLogonDate, PasswordLastSet, PasswordNeverExpires,
        @{ n = 'SPNs'; e = { $_.ServicePrincipalName -join '; ' } }, DistinguishedName)

$sets = [ordered]@{
    "Stale-Users-$StaleDays-days"     = $staleUsers
    'Never-Logged-On-Users'           = $neverUsed
    'Password-Never-Expires'          = $neverExpire
    "Stale-Computers-$StaleDays-days" = $staleComputers
    'Service-Accounts-With-SPN'       = $serviceList
}

Write-Host ''
Write-Host 'AD stale account check (read-only)' -ForegroundColor Cyan
if ($excluded.Count) { Write-Host ("  Skipping {0} OU(s): {1}" -f $excluded.Count, ($ExcludeOU -join ' | ')) -ForegroundColor DarkGray }
if (-not $IncludeServiceAccounts -and $serviceList.Count) { Write-Host '  Accounts with an SPN are listed separately (use -IncludeServiceAccounts to treat them as normal users)' -ForegroundColor DarkGray }
foreach ($k in $sets.Keys) {
    $file = Join-Path $OutputPath "$k.csv"
    if ($sets[$k].Count -gt 0) { $sets[$k] | Export-Csv -LiteralPath $file -NoTypeInformation -Encoding UTF8 }
    Write-Host ("  {0,5}  {1}" -f $sets[$k].Count, $k)
}
Write-Host ''
Write-Host "CSV files written to $OutputPath" -ForegroundColor Green
Write-Host 'Want the full picture? The NightDesk AD Hygiene Audit Kit runs 25+ security checks and builds a scored report: nightdeskit.gumroad.com/l/xfqmsh' -ForegroundColor DarkGray
