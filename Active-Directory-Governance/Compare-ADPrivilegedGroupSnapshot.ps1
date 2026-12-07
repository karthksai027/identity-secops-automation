<#
.SYNOPSIS
    Shows who was added to or removed from the privileged AD groups between two reports.

.DESCRIPTION
    Get-ADPrivilegedGroupMember.ps1 tells me who is in Domain Admins and the other Tier 0
    groups today. For the quarterly access review the question is usually "what changed
    since last time?", so this compares two of its CSV reports and lists:

      - Added    : in the newer report but not the older one
      - Removed  : in the older report but not the newer one
      - Changed  : same member and group, but the findings changed (for example the
                   password is now older than the limit, or the account was disabled)

    By default it picks the two most recent AD_PrivilegedGroupMembers_*.csv files in
    -ReportDirectory. Works offline, so it doesn't need the ActiveDirectory module.

    Read-only.

.PARAMETER ReferencePath
    The older report. If not given, the second newest report in -ReportDirectory is used.

.PARAMETER DifferencePath
    The newer report. If not given, the newest report in -ReportDirectory is used.

.PARAMETER ReportDirectory
    Where to look for reports when paths aren't given. Default: .\Reports

.PARAMETER OutputDirectory
    Folder for the CSV of changes. Default: .\Reports

.EXAMPLE
    .\Get-ADPrivilegedGroupMember.ps1 | Out-Null
    .\Compare-ADPrivilegedGroupSnapshot.ps1 | Format-Table Change, Group, SamAccountName, Findings

.EXAMPLE
    .\Compare-ADPrivilegedGroupSnapshot.ps1 -ReferencePath .\Reports\AD_PrivilegedGroupMembers_20260901_0900.csv -DifferencePath .\Reports\AD_PrivilegedGroupMembers_20261201_0900.csv

.NOTES
    Author      : Karthik (github.com/karthksai027)
    Input       : CSV reports from Active-Directory-Governance\Get-ADPrivilegedGroupMember.ps1

.LINK
    https://github.com/karthksai027/identity-secops-automation
#>

#Requires -Version 5.1

[CmdletBinding()]
param(
    [string]$ReferencePath,

    [string]$DifferencePath,

    [string]$ReportDirectory = (Join-Path -Path (Get-Location) -ChildPath 'Reports'),

    [string]$OutputDirectory = (Join-Path -Path (Get-Location) -ChildPath 'Reports')
)

$ErrorActionPreference = 'Stop'

if (-not $ReferencePath -or -not $DifferencePath) {
    $reports = @(Get-ChildItem -Path $ReportDirectory -Filter 'AD_PrivilegedGroupMembers_*.csv' -ErrorAction SilentlyContinue |
                 Sort-Object Name -Descending)
    if ($reports.Count -lt 2) {
        throw "Need two AD_PrivilegedGroupMembers_*.csv reports in $ReportDirectory (found $($reports.Count)). Run Get-ADPrivilegedGroupMember.ps1 first, or pass -ReferencePath and -DifferencePath."
    }
    if (-not $DifferencePath) { $DifferencePath = $reports[0].FullName }
    if (-not $ReferencePath)  { $ReferencePath  = $reports[1].FullName }
}

Write-Verbose "Older report: $ReferencePath"
Write-Verbose "Newer report: $DifferencePath"

$old = @(Import-Csv -Path $ReferencePath)
$new = @(Import-Csv -Path $DifferencePath)

# Key on group + DN so the same person in two groups shows up once per group
function Get-RowKey { param($Row) '{0}|{1}' -f $Row.Group, $Row.DistinguishedName }

$oldByKey = @{}
foreach ($r in $old) { $oldByKey[(Get-RowKey $r)] = $r }
$newByKey = @{}
foreach ($r in $new) { $newByKey[(Get-RowKey $r)] = $r }

$changes = New-Object System.Collections.Generic.List[object]

foreach ($key in $newByKey.Keys) {
    $n = $newByKey[$key]
    if (-not $oldByKey.ContainsKey($key)) {
        $changes.Add([PSCustomObject]@{
            Change = 'Added'; Group = $n.Group; SamAccountName = $n.SamAccountName; ObjectClass = $n.ObjectClass
            Enabled = $n.Enabled; Findings = $n.Findings; PreviousFindings = ''; DistinguishedName = $n.DistinguishedName
        })
    }
    elseif ($oldByKey[$key].Findings -ne $n.Findings) {
        $changes.Add([PSCustomObject]@{
            Change = 'Changed'; Group = $n.Group; SamAccountName = $n.SamAccountName; ObjectClass = $n.ObjectClass
            Enabled = $n.Enabled; Findings = $n.Findings; PreviousFindings = $oldByKey[$key].Findings; DistinguishedName = $n.DistinguishedName
        })
    }
}

foreach ($key in $oldByKey.Keys) {
    if (-not $newByKey.ContainsKey($key)) {
        $o = $oldByKey[$key]
        $changes.Add([PSCustomObject]@{
            Change = 'Removed'; Group = $o.Group; SamAccountName = $o.SamAccountName; ObjectClass = $o.ObjectClass
            Enabled = $o.Enabled; Findings = ''; PreviousFindings = $o.Findings; DistinguishedName = $o.DistinguishedName
        })
    }
}

$sorted = @($changes | Sort-Object @{ Expression = { @{ Added = 1; Removed = 2; Changed = 3 }[$_.Change] } }, Group, SamAccountName)

if (-not (Test-Path -Path $OutputDirectory)) {
    New-Item -Path $OutputDirectory -ItemType Directory -Force | Out-Null
}
$csvPath = Join-Path $OutputDirectory ("AD_PrivilegedGroupChanges_{0:yyyyMMdd_HHmm}.csv" -f (Get-Date))
$sorted | Export-Csv -Path $csvPath -NoTypeInformation -Encoding UTF8

Write-Verbose ("Added: {0}. Removed: {1}. Changed: {2}. Report: {3}" -f
    @($sorted | Where-Object Change -eq 'Added').Count, @($sorted | Where-Object Change -eq 'Removed').Count,
    @($sorted | Where-Object Change -eq 'Changed').Count, $csvPath)
$sorted
