<#
.SYNOPSIS
    Compares two Conditional Access exports and lists every policy and named location that was added, removed or changed.

.DESCRIPTION
    I run Export-EntraConditionalAccessPolicy.ps1 before touching Conditional Access. This
    compares two of those export folders so I can see exactly what changed afterwards (or
    what someone else changed since the last backup), down to the setting:

      - Added / Removed : a policy or named location that only exists in one export
      - Changed         : one row per setting that differs, with the old and new value,
                          for example conditions.users.excludeGroups or state

    Policies and locations are matched by id, so a rename shows up as a changed
    displayName rather than a remove and an add. modifiedDateTime is ignored.

    By default it picks the two most recent ConditionalAccess_* folders in -ReportDirectory.
    Works offline, no Graph connection needed.

    Read-only.

.PARAMETER ReferencePath
    The older export folder. If not given, the second newest export in -ReportDirectory is used.

.PARAMETER DifferencePath
    The newer export folder. If not given, the newest export in -ReportDirectory is used.

.PARAMETER ReportDirectory
    Where to look for exports when paths aren't given. Default: .\Reports

.PARAMETER OutputDirectory
    Folder for the CSV of differences. Default: .\Reports

.EXAMPLE
    .\Compare-EntraConditionalAccessExport.ps1 | Format-Table Change, Type, DisplayName, Setting, OldValue, NewValue -Wrap

.EXAMPLE
    .\Compare-EntraConditionalAccessExport.ps1 -ReferencePath .\Reports\ConditionalAccess_20261101_0900 -DifferencePath .\Reports\ConditionalAccess_20261207_0900

.NOTES
    Author      : Karthik (github.com/karthksai027)
    Input       : Export folders from Entra-ID-Governance\Export-EntraConditionalAccessPolicy.ps1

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
    $exports = @(Get-ChildItem -Path $ReportDirectory -Directory -Filter 'ConditionalAccess_*' -ErrorAction SilentlyContinue |
                 Sort-Object Name -Descending)
    if ($exports.Count -lt 2) {
        throw "Need two ConditionalAccess_* export folders in $ReportDirectory (found $($exports.Count)). Run Export-EntraConditionalAccessPolicy.ps1 first, or pass -ReferencePath and -DifferencePath."
    }
    if (-not $DifferencePath) { $DifferencePath = $exports[0].FullName }
    if (-not $ReferencePath)  { $ReferencePath  = $exports[1].FullName }
}

Write-Verbose "Older export: $ReferencePath"
Write-Verbose "Newer export: $DifferencePath"

#region Helpers
# Flattens a JSON object into setting path -> value, e.g. conditions.users.excludeGroups -> "id1, id2"
function ConvertTo-FlatSetting {
    param($InputObject, [string]$Prefix = '', [hashtable]$Result = @{})
    if ($null -eq $InputObject) {
        if ($Prefix) { $Result[$Prefix] = '' }
    }
    elseif ($InputObject -is [System.Management.Automation.PSCustomObject]) {
        foreach ($prop in $InputObject.PSObject.Properties) {
            $path = if ($Prefix) { "$Prefix.$($prop.Name)" } else { $prop.Name }
            ConvertTo-FlatSetting -InputObject $prop.Value -Prefix $path -Result $Result | Out-Null
        }
    }
    elseif ($InputObject -is [System.Collections.IEnumerable] -and $InputObject -isnot [string]) {
        $items = @($InputObject)
        if ($items.Count -gt 0 -and $items[0] -is [System.Management.Automation.PSCustomObject]) {
            # Arrays of objects (rare in CA) are compared as compact JSON
            $Result[$Prefix] = ($items | ForEach-Object { $_ | ConvertTo-Json -Depth 20 -Compress }) -join ' | '
        }
        else {
            $Result[$Prefix] = (@($items | ForEach-Object { "$_" }) | Sort-Object) -join ', '
        }
    }
    else {
        $Result[$Prefix] = "$InputObject"
    }
    $Result
}

function Import-CaExport {
    param([Parameter(Mandatory)][string]$Path)
    $objects = @{}
    foreach ($sub in @(@{ Folder = 'policies'; Type = 'Policy' }, @{ Folder = 'namedLocations'; Type = 'NamedLocation' })) {
        $dir = Join-Path $Path $sub.Folder
        if (-not (Test-Path -Path $dir)) { continue }
        foreach ($file in Get-ChildItem -Path $dir -Filter '*.json') {
            $json = Get-Content -Path $file.FullName -Raw | ConvertFrom-Json
            $objects["$($sub.Type)|$($json.id)"] = [PSCustomObject]@{
                Type        = $sub.Type
                DisplayName = $json.displayName
                Settings    = ConvertTo-FlatSetting -InputObject $json
            }
        }
    }
    $objects
}
#endregion

$old = Import-CaExport -Path $ReferencePath
$new = Import-CaExport -Path $DifferencePath
$ignore = 'modifiedDateTime', 'createdDateTime', '@odata.context'

$diff = New-Object System.Collections.Generic.List[object]

foreach ($key in $new.Keys) {
    $n = $new[$key]
    if (-not $old.ContainsKey($key)) {
        $diff.Add([PSCustomObject]@{ Change = 'Added'; Type = $n.Type; DisplayName = $n.DisplayName; Setting = ''; OldValue = ''; NewValue = $n.Settings['state'] })
        continue
    }
    $o = $old[$key]
    $paths = @($o.Settings.Keys) + @($n.Settings.Keys) | Sort-Object -Unique
    foreach ($path in $paths) {
        if ($ignore -contains $path) { continue }
        $ov = $o.Settings[$path]
        $nv = $n.Settings[$path]
        if ("$ov" -ne "$nv") {
            $diff.Add([PSCustomObject]@{ Change = 'Changed'; Type = $n.Type; DisplayName = $n.DisplayName; Setting = $path; OldValue = $ov; NewValue = $nv })
        }
    }
}
foreach ($key in $old.Keys) {
    if (-not $new.ContainsKey($key)) {
        $o = $old[$key]
        $diff.Add([PSCustomObject]@{ Change = 'Removed'; Type = $o.Type; DisplayName = $o.DisplayName; Setting = ''; OldValue = $o.Settings['state']; NewValue = '' })
    }
}

$sorted = @($diff | Sort-Object Type, DisplayName, Change, Setting)

if (-not (Test-Path -Path $OutputDirectory)) {
    New-Item -Path $OutputDirectory -ItemType Directory -Force | Out-Null
}
$csvPath = Join-Path $OutputDirectory ("ConditionalAccess_Diff_{0:yyyyMMdd_HHmm}.csv" -f (Get-Date))
$sorted | Export-Csv -Path $csvPath -NoTypeInformation -Encoding UTF8

Write-Verbose ("Added: {0}. Removed: {1}. Changed settings: {2}. Report: {3}" -f
    @($sorted | Where-Object Change -eq 'Added').Count, @($sorted | Where-Object Change -eq 'Removed').Count,
    @($sorted | Where-Object Change -eq 'Changed').Count, $csvPath)
$sorted
