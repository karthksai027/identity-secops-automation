#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }
<#
    Checks the two Compare-* scripts against small sample reports, so a change to the
    diff logic shows up in CI instead of during an access review.
    Run locally:  Invoke-Pester -Path ./tests/Compare.Tests.ps1 -Output Detailed
#>
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseDeclaredVarsMoreThanAssignments', '', Justification = 'Pester shares variables across BeforeAll/It blocks')]
param()

BeforeAll {
    $repoRoot = Split-Path -Path $PSScriptRoot -Parent
}

Describe 'Compare-ADPrivilegedGroupSnapshot' {

    BeforeAll {
        $script = Join-Path $repoRoot 'Active-Directory-Governance/Compare-ADPrivilegedGroupSnapshot.ps1'
        $header = '"Group","MemberName","SamAccountName","ObjectClass","Enabled","Findings","DistinguishedName"'

        $oldCsv = Join-Path $TestDrive 'old.csv'
        @(
            $header
            '"Domain Admins","Alice","alice","user","True","","CN=Alice,OU=Admins,DC=contoso,DC=com"'
            '"Domain Admins","Bob","bob","user","True","Password older than 365 days","CN=Bob,OU=Admins,DC=contoso,DC=com"'
            '"Enterprise Admins","Alice","alice","user","True","","CN=Alice,OU=Admins,DC=contoso,DC=com"'
        ) | Set-Content -Path $oldCsv

        $newCsv = Join-Path $TestDrive 'new.csv'
        @(
            $header
            '"Domain Admins","Alice","alice","user","True","Inactive 90+ days","CN=Alice,OU=Admins,DC=contoso,DC=com"'
            '"Domain Admins","Carol","carol","user","True","","CN=Carol,OU=IT,DC=contoso,DC=com"'
            '"Enterprise Admins","Alice","alice","user","True","","CN=Alice,OU=Admins,DC=contoso,DC=com"'
        ) | Set-Content -Path $newCsv

        $result = @(& $script -ReferencePath $oldCsv -DifferencePath $newCsv -OutputDirectory (Join-Path $TestDrive 'out'))
    }

    It 'finds the new member' {
        $added = @($result | Where-Object Change -eq 'Added')
        $added.Count | Should -Be 1
        $added[0].SamAccountName | Should -Be 'carol'
    }

    It 'finds the removed member and keeps their old findings' {
        $removed = @($result | Where-Object Change -eq 'Removed')
        $removed.Count | Should -Be 1
        $removed[0].SamAccountName | Should -Be 'bob'
        $removed[0].PreviousFindings | Should -Be 'Password older than 365 days'
    }

    It 'flags a member whose findings changed' {
        $changed = @($result | Where-Object Change -eq 'Changed')
        $changed.Count | Should -Be 1
        $changed[0].SamAccountName | Should -Be 'alice'
        $changed[0].Group | Should -Be 'Domain Admins'
    }

    It 'ignores a member who did not change' {
        @($result | Where-Object Group -eq 'Enterprise Admins').Count | Should -Be 0
    }

    It 'writes the changes to a CSV' {
        @(Get-ChildItem -Path (Join-Path $TestDrive 'out') -Filter 'AD_PrivilegedGroupChanges_*.csv').Count | Should -Be 1
    }
}

Describe 'Compare-EntraConditionalAccessExport' {

    BeforeAll {
        $script = Join-Path $repoRoot 'Entra-ID-Governance/Compare-EntraConditionalAccessExport.ps1'

        $oldDir = Join-Path $TestDrive 'ConditionalAccess_20261101_0900'
        $newDir = Join-Path $TestDrive 'ConditionalAccess_20261201_0900'
        foreach ($d in $oldDir, $newDir) {
            New-Item -Path (Join-Path $d 'policies'), (Join-Path $d 'namedLocations') -ItemType Directory -Force | Out-Null
        }

        # Same policy in both: switched to report-only, one more group excluded, modified date moved
        '{"id":"11111111-aaaa","displayName":"Require MFA","state":"enabled","modifiedDateTime":"2026-11-01","conditions":{"users":{"includeUsers":["All"],"excludeGroups":["g1"]}},"grantControls":{"builtInControls":["mfa"]}}' |
            Set-Content -Path (Join-Path $oldDir 'policies/Require MFA_11111111.json')
        '{"id":"11111111-aaaa","displayName":"Require MFA","state":"enabledForReportingButNotEnforced","modifiedDateTime":"2026-12-01","conditions":{"users":{"includeUsers":["All"],"excludeGroups":["g2","g1"]}},"grantControls":{"builtInControls":["mfa"]}}' |
            Set-Content -Path (Join-Path $newDir 'policies/Require MFA_11111111.json')

        # Only in the old export
        '{"id":"22222222-bbbb","displayName":"Block legacy","state":"enabled"}' |
            Set-Content -Path (Join-Path $oldDir 'policies/Block legacy_22222222.json')

        # Only in the new export
        '{"id":"33333333-cccc","displayName":"Admins MFA","state":"enabled"}' |
            Set-Content -Path (Join-Path $newDir 'policies/Admins MFA_33333333.json')

        $result = @(& $script -ReferencePath $oldDir -DifferencePath $newDir -OutputDirectory (Join-Path $TestDrive 'out'))
    }

    It 'finds the new policy' {
        $added = @($result | Where-Object Change -eq 'Added')
        $added.Count | Should -Be 1
        $added[0].DisplayName | Should -Be 'Admins MFA'
    }

    It 'finds the deleted policy' {
        $removed = @($result | Where-Object Change -eq 'Removed')
        $removed.Count | Should -Be 1
        $removed[0].DisplayName | Should -Be 'Block legacy'
    }

    It 'catches a policy switched to report-only' {
        $state = @($result | Where-Object { $_.Change -eq 'Changed' -and $_.Setting -eq 'state' })
        $state.Count | Should -Be 1
        $state[0].NewValue | Should -Be 'enabledForReportingButNotEnforced'
    }

    It 'catches a new exclusion group, whatever order the IDs come back in' {
        $excl = @($result | Where-Object Setting -eq 'conditions.users.excludeGroups')
        $excl.Count | Should -Be 1
        $excl[0].OldValue | Should -Be 'g1'
        $excl[0].NewValue | Should -Be 'g1, g2'
    }

    It 'does not report modifiedDateTime as a change' {
        @($result | Where-Object Setting -eq 'modifiedDateTime').Count | Should -Be 0
    }
}
