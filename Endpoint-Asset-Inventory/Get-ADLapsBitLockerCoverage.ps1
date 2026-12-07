<#
.SYNOPSIS
    Finds AD computers with no LAPS password or no BitLocker recovery key stored in Active Directory.

.DESCRIPTION
    Two things I want true for every domain-joined machine: the local admin password is
    managed by LAPS, and the BitLocker recovery key is backed up somewhere I can get it when
    a laptop comes back locked. This checks both from AD:

      - LAPS      : Windows LAPS (msLAPS-PasswordExpirationTime) or legacy Microsoft LAPS
                    (ms-Mcs-AdmPwdExpirationTime). Flags machines with no LAPS password and
                    machines whose password expired more than -LapsGraceDays ago, which
                    usually means the device is offline or the LAPS policy isn't applying.
      - BitLocker : msFVE-RecoveryInformation objects under the computer object. Flags
                    machines with no recovery key in AD.

    Only the expiry time is read, never the password itself.

    Devices that are Entra joined only (not hybrid) back up to Entra ID instead of AD and
    won't show up here. For hybrid joined devices it depends on your policy, so check one
    machine by hand before trusting a "No BitLocker key" result.

    Read-only.

.PARAMETER SearchBase
    OU to search. Default: the whole domain.

.PARAMETER Server
    Optional domain controller or domain to query.

.PARAMETER LapsGraceDays
    Days past the LAPS expiry time before a machine is flagged as not rotating. Default: 7.

.PARAMETER IncludeDisabled
    Include disabled computer accounts.

.PARAMETER OutputDirectory
    Folder for the CSV report. Default: .\Reports

.EXAMPLE
    .\Get-ADLapsBitLockerCoverage.ps1 -Verbose | Where-Object Findings | Format-Table Name, OperatingSystem, Findings

.EXAMPLE
    .\Get-ADLapsBitLockerCoverage.ps1 -SearchBase "OU=Laptops,DC=contoso,DC=com"

.NOTES
    Author      : Karthik (github.com/karthksai027)
    Module      : ActiveDirectory (RSAT)
    Permissions : The LAPS expiry attributes are readable by normal users. BitLocker recovery
                  objects are only readable by Domain Admins unless read access has been
                  delegated, so run it with an account that can see them. If no keys are found
                  at all the script warns instead of reporting every machine as missing.

.LINK
    https://github.com/karthksai027/identity-secops-automation
#>

#Requires -Version 5.1
#Requires -Modules ActiveDirectory

[CmdletBinding()]
param(
    [string]$SearchBase,

    [string]$Server,

    [ValidateRange(0, 365)]
    [int]$LapsGraceDays = 7,

    [switch]$IncludeDisabled,

    [string]$OutputDirectory = (Join-Path -Path (Get-Location) -ChildPath 'Reports')
)

$ErrorActionPreference = 'Stop'

$srv = @{}
if ($Server) { $srv.Server = $Server }

if (-not $SearchBase) { $SearchBase = (Get-ADDomain @srv).DistinguishedName }

# Only ask AD for the LAPS attributes the schema actually has, otherwise Get-ADComputer fails
$schemaNC = (Get-ADRootDSE @srv).schemaNamingContext
$lapsAttributes = foreach ($attr in 'msLAPS-PasswordExpirationTime', 'ms-Mcs-AdmPwdExpirationTime') {
    if (Get-ADObject @srv -SearchBase $schemaNC -LDAPFilter "(lDAPDisplayName=$attr)") { $attr }
}
if (-not $lapsAttributes) {
    Write-Warning 'Neither Windows LAPS nor legacy LAPS attributes exist in the schema. Every machine will show as having no LAPS.'
}
Write-Verbose "LAPS attributes found in schema: $($lapsAttributes -join ', ')"

$filter = if ($IncludeDisabled) { '*' } else { 'Enabled -eq $true' }
$computers = @(Get-ADComputer @srv -Filter $filter -SearchBase $SearchBase `
    -Properties (@('OperatingSystem', 'LastLogonDate', 'PrimaryGroupID') + @($lapsAttributes)))

# BitLocker recovery objects live under the computer object: CN=<date>{<guid>},CN=PC01,OU=...
$keyCount = @{}
$keys = @(Get-ADObject @srv -SearchBase $SearchBase -LDAPFilter '(objectClass=msFVE-RecoveryInformation)' -Properties whenCreated)
foreach ($k in $keys) {
    $parent = $k.DistinguishedName -replace '^CN=.+?(?<!\\),', ''
    if ($keyCount.ContainsKey($parent)) { $keyCount[$parent]++ } else { $keyCount[$parent] = 1 }
}
$bitLockerReadable = $keys.Count -gt 0
if (-not $bitLockerReadable -and $computers.Count -gt 0) {
    Write-Warning 'No BitLocker recovery objects were found. Either none are backed up to AD or this account cannot read them. BitLocker columns are left blank.'
}

$now = (Get-Date).ToUniversalTime()

$report = foreach ($c in $computers) {
    $findings = New-Object System.Collections.Generic.List[string]

    $lapsType   = $null
    $lapsExpiry = $null
    foreach ($attr in $lapsAttributes) {
        $raw = $c.$attr
        if ($raw) {
            $lapsType   = if ($attr -eq 'msLAPS-PasswordExpirationTime') { 'Windows LAPS' } else { 'Legacy LAPS' }
            $lapsExpiry = [datetime]::FromFileTimeUtc([int64]$raw)
            break
        }
    }
    if (-not $lapsType) { $findings.Add('No LAPS password') }
    elseif ($lapsExpiry -lt $now.AddDays(-$LapsGraceDays)) { $findings.Add("LAPS expired over $LapsGraceDays days ago") }

    $keyTotal = if ($bitLockerReadable) { [int]$keyCount[$c.DistinguishedName] } else { $null }
    if ($bitLockerReadable -and $keyTotal -eq 0) { $findings.Add('No BitLocker key in AD') }

    $role = switch ($c.PrimaryGroupID) {
        516     { 'Domain Controller' }
        521     { 'Domain Controller (RODC)' }
        default { if ("$($c.OperatingSystem)" -match 'Server') { 'Server' } else { 'Workstation' } }
    }

    [PSCustomObject]@{
        Name              = $c.Name
        Role              = $role
        OperatingSystem   = $c.OperatingSystem
        Enabled           = $c.Enabled
        LastLogonDate     = $c.LastLogonDate
        LapsType          = $lapsType
        LapsExpiryUtc     = $lapsExpiry
        BitLockerKeys     = $keyTotal
        Findings          = $findings -join '; '
        DistinguishedName = $c.DistinguishedName
    }
}

if (-not (Test-Path -Path $OutputDirectory)) {
    New-Item -Path $OutputDirectory -ItemType Directory -Force | Out-Null
}
$csvPath = Join-Path $OutputDirectory ("AD_LapsBitLockerCoverage_{0:yyyyMMdd_HHmm}.csv" -f (Get-Date))
@($report) | Sort-Object Role, Name | Export-Csv -Path $csvPath -NoTypeInformation -Encoding UTF8

Write-Verbose ("Computers: {0}. No LAPS: {1}. LAPS not rotating: {2}. No BitLocker key: {3}. Report: {4}" -f
    @($report).Count,
    @($report | Where-Object { $_.Findings -like '*No LAPS*' }).Count,
    @($report | Where-Object { $_.Findings -like '*LAPS expired*' }).Count,
    @($report | Where-Object { $_.Findings -like '*BitLocker*' }).Count, $csvPath)
$report
