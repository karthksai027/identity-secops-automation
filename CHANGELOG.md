# Changelog

Notable changes to this repo. Newest first.

## 2026-12-17

- Flattened the folders: `Active-Directory/`, `Entra-ID/`, `M365-Security/`, `KQL/` and `Utilities/` replace the 12 old ones. The old `SC-200-Threat-Hunting/Endpoint/` was all domain controller queries, so it's now `KQL/Active-Directory/`.
- Shortened the help in `Invoke-CompromisedAccountResponse` and reworded the KQL README.
- Shortened the older entries in this changelog.

## 2026-12-10

- Added Pester tests for the JWT and SAML decoders. They sign tokens with a throwaway key, so they run offline.
- Added `docs/Sample-Output.md` (made-up example output from three of the reports).
- Added Pester tests for the two compare scripts, run against small sample reports in CI.
- Removed the old toolkit name from the `Invoke-ADGovernanceReport` HTML footer.

## 2026-12-07

- Dropped the old toolkit name from the KQL headers.
- `kerberoasting_rc4_service_tickets.kql`: computer accounts weren't being filtered out. Event 4769 logs them as `HOST$@DOMAIN`, so `endswith "$"` never matched.
- `ad_privileged_group_change.kql`: stopped watching Protected Users. Adding someone there hardens the account, so it was just noise.
- `kerberoasting_rc4_service_tickets.kql`: `SecurityEvent` has no `TicketEncryptionType` column, so the query never ran in Sentinel. It now reads the 4769 fields from the `EventData` XML.
- Added `asrep_roasting_no_preauth.kql` (AS-REP roasting, event 4768).
- Added `Compare-ADPrivilegedGroupSnapshot`, `Get-ADLapsBitLockerCoverage`, `Get-EntraConnectSyncError` and `Compare-EntraConditionalAccessExport` (lab section; only tested against sample data so far).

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
