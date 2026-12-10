# Sample output

What three of the reports look like, so you can see the output without running anything. **The data below is made up** (contoso.com, invented names). Real reports go to `.\Reports` as dated CSVs and are kept out of git by `.gitignore`.

Columns are trimmed to the useful ones here. The CSVs have a few more (DistinguishedName, Description, WhenCreated and so on).

## Get-ADInactiveUser

`AD_InactiveUsers_90d_20261201_0915.csv`, sorted by days since logon. The consultant accounts at the top are the usual finding: the project ended but the exit never reached IT.

| Name | SamAccountName | Department | LastLogonDate | DaysSinceLogon | NeverLoggedOn | PasswordLastSet |
|---|---|---|---|---|---|---|
| Ravi Teja (Consultant) | c.raviteja | Projects | 2026-03-14 | 262 | False | 2026-01-05 |
| Meena Iyer (Consultant) | c.meena | Projects | 2026-06-02 | 182 | False | 2026-04-20 |
| Training PC Login | svc.training | IT | 2026-07-19 | 135 | False | 2024-11-30 |
| Arjun Rao | arao | Piping | | | True | 2026-08-11 |
| Kavya Reddy (Consultant) | c.kavya | Projects | 2026-08-28 | 95 | False | 2026-06-01 |

## Get-EntraMfaStrengthReport

`Entra_MfaStrength_AtRisk_20261201_0920.csv`, only the users with a finding, admins first.

| UserPrincipalName | IsAdmin | MfaStrength | MethodsRegistered | Findings |
|---|---|---|---|---|
| it.admin@contoso.com | True | Strong | password, microsoftAuthenticator | Admin without phishing-resistant MFA |
| helpdesk1@contoso.com | True | Weak | password, phone | Only weak MFA (SMS/voice); Admin without phishing-resistant MFA |
| site.engineer3@contoso.com | False | Weak | password, phone | Only weak MFA (SMS/voice) |
| new.joiner@contoso.com | False | None | password | No MFA method registered |

The full file (`Entra_MfaStrength_All_…csv`) has every enabled user, with `MfaStrength` of Phishing-resistant, Strong, Weak or None.

## Get-ADPrivilegedGroupMember

`AD_PrivilegedGroupMembers_20261201_0925.csv`. Feed two of these into `Compare-ADPrivilegedGroupSnapshot.ps1` to see what changed between reviews.

| Group | MemberName | ObjectClass | Enabled | LastLogonDate | Findings |
|---|---|---|---|---|---|
| Domain Admins | Administrator | user | True | 2026-11-29 | Password older than 365 days; Not marked sensitive (delegable) |
| Domain Admins | IT Admin (adm) | user | True | 2026-12-01 | |
| Domain Admins | svc.backup | user | True | 2026-12-01 | Password never expires; Has SPN (Kerberoastable); Not marked sensitive (delegable) |
| Enterprise Admins | Administrator | user | True | 2026-11-29 | Password older than 365 days; Not marked sensitive (delegable) |
| Schema Admins | Old Contractor | user | False | 2025-02-10 | Disabled but still privileged; No logon in 90 days |
