<#
.SYNOPSIS
    Lists Entra Connect sync errors (duplicate attributes and other provisioning errors) and checks when the tenant last synced.

.DESCRIPTION
    With hybrid identity, a joiner whose proxyAddresses or UPN clashes with an existing
    object doesn't fail loudly. The object just sits with a provisioning error in Entra ID
    until someone notices the account is missing a mailbox or a licence. This script:

      1. Checks the tenant's last directory sync time and warns if it is older than
         -MaxSyncAgeHours (Entra Connect normally syncs every 30 minutes).
      2. Lists every user, group and contact with onPremisesProvisioningErrors: the
         attribute that caused it (for example proxyAddresses or UserPrincipalName), the
         clashing value and when it happened.

    Fix the clash on-prem in AD, then run Start-ADSyncSyncCycle -PolicyType Delta on the
    Entra Connect server.

    Read-only.

.PARAMETER MaxSyncAgeHours
    Warn if the last directory sync is older than this. Default: 3.

.PARAMETER OutputDirectory
    Folder for the CSV report. Default: .\Reports

.EXAMPLE
    .\Get-EntraConnectSyncError.ps1 -Verbose | Format-Table ObjectType, DisplayName, PropertyCausingError, Value

.NOTES
    Author      : Karthik (github.com/karthksai027)
    Module      : Microsoft.Graph.Authentication
    Scopes      : Directory.Read.All
    Entra role  : Global Reader or Directory Readers

.LINK
    https://github.com/karthksai027/identity-secops-automation
#>

#Requires -Version 5.1
#Requires -Modules Microsoft.Graph.Authentication

[CmdletBinding()]
param(
    [ValidateRange(1, 720)]
    [int]$MaxSyncAgeHours = 3,

    [string]$OutputDirectory = (Join-Path -Path (Get-Location) -ChildPath 'Reports')
)

$ErrorActionPreference = 'Stop'

#region Helpers
function Connect-GraphIfNeeded {
    param([Parameter(Mandatory)][string[]]$Scopes)
    $ctx = Get-MgContext
    if (-not $ctx) {
        Connect-MgGraph -Scopes $Scopes -NoWelcome
        $ctx = Get-MgContext
    }
    if ($ctx.AuthType -eq 'Delegated') {
        $missing = $Scopes | Where-Object { $_ -notin $ctx.Scopes }
        if ($missing) { Write-Warning "Graph session is missing scopes: $($missing -join ', '). Reconnect with Connect-MgGraph -Scopes $($Scopes -join ',')" }
    }
    $ctx
}

function Invoke-GraphPaged {
    param([Parameter(Mandatory)][string]$Uri)
    $items = New-Object System.Collections.Generic.List[object]
    while ($Uri) {
        $resp = Invoke-MgGraphRequest -Method GET -Uri $Uri -OutputType PSObject
        if ($resp.PSObject.Properties.Name -contains 'value') { foreach ($v in $resp.value) { $items.Add($v) } }
        else { $items.Add($resp) }
        $Uri = $resp.'@odata.nextLink'
    }
    , $items.ToArray()
}
#endregion

Connect-GraphIfNeeded -Scopes 'Directory.Read.All' | Out-Null

$base = 'https://graph.microsoft.com/v1.0'

# ---- 1. Tenant sync status ----
$org = @(Invoke-GraphPaged -Uri "$base/organization?`$select=displayName,onPremisesSyncEnabled,onPremisesLastSyncDateTime")[0]
if (-not $org.onPremisesSyncEnabled) {
    Write-Warning "Directory sync is not enabled for $($org.displayName). Nothing to check."
    return
}
$lastSync = ([datetime]$org.onPremisesLastSyncDateTime).ToUniversalTime()
$ageHours = [math]::Round(((Get-Date).ToUniversalTime() - $lastSync).TotalHours, 1)
if ($ageHours -gt $MaxSyncAgeHours) {
    Write-Warning "Last directory sync was $ageHours hours ago ($lastSync UTC). Check the Entra Connect server and the ADSync service."
}
else {
    Write-Verbose "Last directory sync: $lastSync UTC ($ageHours hours ago)."
}

# ---- 2. Objects with provisioning errors ----
$sources = @(
    @{ Type = 'User';    Uri = "$base/users?`$select=id,displayName,userPrincipalName,onPremisesSyncEnabled,onPremisesProvisioningErrors&`$top=999" }
    @{ Type = 'Group';   Uri = "$base/groups?`$select=id,displayName,mail,onPremisesSyncEnabled,onPremisesProvisioningErrors&`$top=999" }
    @{ Type = 'Contact'; Uri = "$base/contacts?`$select=id,displayName,mail,onPremisesSyncEnabled,onPremisesProvisioningErrors&`$top=999" }
)

$report = foreach ($s in $sources) {
    Write-Verbose "Reading $($s.Type.ToLower())s..."
    foreach ($obj in (Invoke-GraphPaged -Uri $s.Uri)) {
        foreach ($err in @($obj.onPremisesProvisioningErrors)) {
            if (-not $err) { continue }
            [PSCustomObject]@{
                ObjectType           = $s.Type
                DisplayName          = $obj.displayName
                Identity             = if ($obj.userPrincipalName) { $obj.userPrincipalName } else { $obj.mail }
                Category             = $err.category
                PropertyCausingError = $err.propertyCausingError
                Value                = $err.value
                OccurredUtc          = $err.occurredDateTime
                ObjectId             = $obj.id
            }
        }
    }
}

if (-not (Test-Path -Path $OutputDirectory)) {
    New-Item -Path $OutputDirectory -ItemType Directory -Force | Out-Null
}
$csvPath = Join-Path $OutputDirectory ("Entra_SyncErrors_{0:yyyyMMdd_HHmm}.csv" -f (Get-Date))
@($report) | Sort-Object OccurredUtc -Descending | Export-Csv -Path $csvPath -NoTypeInformation -Encoding UTF8

Write-Verbose ("Objects with sync errors: {0}. Report: {1}" -f @($report).Count, $csvPath)
$report
