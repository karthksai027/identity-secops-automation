# Changelog

Notable changes to this repo. Newest first.

## 2026-12-10

- Added `tests/IdentityProtocols.Tests.ps1`: Pester tests for `ConvertFrom-JwtToken` and `ConvertFrom-SamlResponse`. Tokens are signed with a throwaway key inside the test, so it checks a good signature, a tampered payload, expired and no-MFA tokens, `alg none`, and SAML audience, Reply URL, expiry and unsigned-response warnings, all offline.
- Added `docs/Sample-Output.md` with made-up example output from the inactive users, MFA strength and privileged group reports, and linked it from the README.
- Added `tests/Compare.Tests.ps1`: Pester tests for `Compare-ADPrivilegedGroupSnapshot` and `Compare-EntraConditionalAccessExport`, run against small sample reports in CI. They check added, removed and changed members, a policy switched to report-only, exclusion groups in a different order, and that `modifiedDateTime` alone isn't reported as a change.
- `Invoke-ADGovernanceReport`: the HTML footer still had the old toolkit name. Removed it to match the script headers.

## 2026-12-07

- KQL headers: dropped the old "Identity & SecOps Toolkit" tag so they match the script headers.
- `kerberoasting_rc4_service_tickets.kql`: computer accounts weren't being filtered out. Event 4769 logs them as `HOST$@DOMAIN`, so `endswith "$"` never matched.
- `ad_privileged_group_change.kql`: removed Protected Users from the watched groups. Adding someone to it hardens the account, so it was just noise.
- `kerberoasting_rc4_service_tickets.kql`: `SecurityEvent` has no `TicketEncryptionType` column, so the query never ran in Sentinel. It now reads the 4769 fields from the `EventData` XML.
- Added `asrep_roasting_no_preauth.kql` (AS-REP roasting, event 4768).
- Added `Compare-ADPrivilegedGroupSnapshot`, `Get-ADLapsBitLockerCoverage`, `Get-EntraConnectSyncError` and `Compare-EntraConditionalAccessExport`. Lab section for now: tested against sample data, not run at work yet.

## 2026-12-01

- README: noted that much of the lab / SC-200 section was written with AI assistance.
- Reworded script help that read like exam objectives; it now says what I use each script for.
- Fixed `Get-EntraStaleAccount` and `Get-EntraPrivilegedRoleReport` failing on Windows PowerShell 5.1 when working out the last sign-in date (`Measure-Object -Maximum` does not accept dates there).
- Fixed `Invoke-CompromisedAccountResponse` failing to look up guest accounts: the `#EXT#` in the UPN is now URL-encoded.
- `Update-ScheduledTaskCredential` now stops with a clear message if the credential prompt is cancelled.

## 2026-11-25

- Rewrote the README. Split the scripts into the ones I run at work and the ones from SC-200 study and lab work, so it's clear what has been used in production.
- Updated certification status: passed SC-300, now studying for SC-200.
- Added this changelog so changes are easier to follow from here on.

## 2026-11-18

- First public version. Moved my AD and Entra ID reporting scripts off my desktop and into this repo.
- Added PSScriptAnalyzer and Pester checks in GitHub Actions.
