# Sentinel-Entra-KQL-Playbooks

Copy-paste Microsoft Sentinel & Defender XDR KQL detection rules, Entra ID hunting queries, and System-Assigned Managed Identity Logic Apps playbooks built for rapid SOC deployment and offline schema validation.

[![Detection Validation CI](https://github.com/DamianMacancela/Sentinel-Entra-KQL-Playbooks/actions/workflows/ci.yml/badge.svg)](https://github.com/DamianMacancela/Sentinel-Entra-KQL-Playbooks/actions/workflows/ci.yml)
![Release](https://img.shields.io/badge/release-v1.0.0-0969da)
![Rules](https://img.shields.io/badge/KQL_Rules-24-2ea44f)
![License: MIT](https://img.shields.io/badge/License-MIT-lightgrey)

![Sentinel-Entra-KQL-Playbooks CLI Demo](assets/demo.gif)

## Quick Start (One-Line Verification)

Requires Python 3.10+ (zero external package dependencies):

```bash
git clone https://github.com/DamianMacancela/Sentinel-Entra-KQL-Playbooks.git && cd Sentinel-Entra-KQL-Playbooks && python scripts/sentinel_kit.py validate && python scripts/sentinel_kit.py emulate
```

Copy any `.kql` rule directly into **Microsoft Sentinel -> Analytics -> Scheduled query rule** or **Logs**, update `ApprovedAppIds` / `KnownCorporateASNs` for your tenant, and run CI checks before committing tuning changes.

---

## Detection Index & MITRE ATT&CK Filter

Filter rules locally by MITRE tactic, Sentinel table, or severity using `scripts/sentinel_kit.py list`:

```bash
python scripts/sentinel_kit.py list --tactic CredentialAccess
python scripts/sentinel_kit.py list --table AuditLogs --severity Critical
```

<!-- DETECTION-INDEX:START -->
### MITRE ATT&CK Coverage Matrix

| MITRE Tactic | Rule Count | Rule IDs | CLI Filter |
| :--- | :---: | :--- | :--- |
| **Collection** | 4 | `ENTRA-003`, `UEBA-003`, `UEBA-005`, `UEBA-006` | `python scripts/sentinel_kit.py list --tactic Collection` |
| **CredentialAccess** | 9 | `ENTRA-001`, `ENTRA-002`, `ENTRA-006`, `ENTRA-007`, `ENTRA-011`, `ENTRA-012`, `UEBA-004`, `UEBA-008`, `UEBA-010` | `python scripts/sentinel_kit.py list --tactic CredentialAccess` |
| **DefenseEvasion** | 6 | `ENTRA-005`, `ENTRA-008`, `UEBA-003`, `UEBA-007`, `UEBA-008`, `UEBA-009` | `python scripts/sentinel_kit.py list --tactic DefenseEvasion` |
| **Discovery** | 1 | `UEBA-002` | `python scripts/sentinel_kit.py list --tactic Discovery` |
| **Execution** | 1 | `UEBA-011` | `python scripts/sentinel_kit.py list --tactic Execution` |
| **Exfiltration** | 2 | `UEBA-005`, `UEBA-006` | `python scripts/sentinel_kit.py list --tactic Exfiltration` |
| **Impact** | 1 | `UEBA-009` | `python scripts/sentinel_kit.py list --tactic Impact` |
| **InitialAccess** | 4 | `ENTRA-005`, `ENTRA-006`, `ENTRA-007`, `UEBA-001` | `python scripts/sentinel_kit.py list --tactic InitialAccess` |
| **LateralMovement** | 3 | `ENTRA-001`, `ENTRA-011`, `UEBA-012` | `python scripts/sentinel_kit.py list --tactic LateralMovement` |
| **Persistence** | 8 | `ENTRA-003`, `ENTRA-004`, `ENTRA-009`, `ENTRA-010`, `ENTRA-012`, `UEBA-001`, `UEBA-003`, `UEBA-010` | `python scripts/sentinel_kit.py list --tactic Persistence` |
| **PrivilegeEscalation** | 5 | `ENTRA-004`, `ENTRA-009`, `ENTRA-010`, `UEBA-002`, `UEBA-012` | `python scripts/sentinel_kit.py list --tactic PrivilegeEscalation` |

### Copy-Paste KQL Detection Catalog

| ID | Rule Title | MITRE Tactic | Technique | Severity | Primary Tables |
| :--- | :--- | :--- | :--- | :--- | :--- |
| [`ENTRA-001`](detections/entra-id/ENTRA-001_AiTM_SessionCookie_ASN_Drift.kql) | AiTM Session Cookie Replay via ASN and Country Drift | `CredentialAccess`, `LateralMovement` | `T1539`, `T1550.004` | **High** | `SigninLogs`, `AADNonInteractiveUserSignInLogs` |
| [`ENTRA-002`](detections/entra-id/ENTRA-002_MFA_Fatigue_Push_Bombing.kql) | MFA Fatigue Push Bombing Followed by Interactive Approval | `CredentialAccess` | `T1621` | **Critical** | `SigninLogs` |
| [`ENTRA-003`](detections/entra-id/ENTRA-003_OAuth2_Illicit_Consent_Grant.kql) | Illicit OAuth2 Application Consent Grant to High-Risk Graph Scopes | `Persistence`, `Collection` | `T1550.001`, `T1528` | **High** | `AuditLogs` |
| [`ENTRA-004`](detections/entra-id/ENTRA-004_AppRegistration_Credential_Injection.kql) | Client Secret or Certificate Added to Existing Entra Application | `Persistence`, `PrivilegeEscalation` | `T1098.001` | **High** | `AuditLogs` |
| [`ENTRA-005`](detections/entra-id/ENTRA-005_Impossible_Travel_With_High_Risk_App.kql) | Impossible Travel Preceding Sensitive Admin or Financial Portal Access | `InitialAccess`, `DefenseEvasion` | `T1078` | **High** | `SigninLogs` |
| [`ENTRA-006`](detections/entra-id/ENTRA-006_Device_Code_Phishing_Flow.kql) | OAuth 2.0 Device Code Authentication Flow Outside Authorized Kiosks | `InitialAccess`, `CredentialAccess` | `T1528`, `T1566.002` | **High** | `SigninLogs` |
| [`ENTRA-007`](detections/entra-id/ENTRA-007_Legacy_Auth_Protocol_Spray_Bypass.kql) | Legacy Authentication Protocol Password Spray and MFA Bypass | `CredentialAccess`, `InitialAccess` | `T1110.003`, `T1078` | **Medium** | `SigninLogs` |
| [`ENTRA-008`](detections/entra-id/ENTRA-008_Conditional_Access_Policy_Tampering.kql) | Conditional Access Policy Disabled or Scoped Down | `DefenseEvasion` | `T1562.001` | **High** | `AuditLogs` |
| [`ENTRA-009`](detections/entra-id/ENTRA-009_Global_Admin_Or_Privileged_Role_Assignment.kql) | Privileged Directory Role Assigned Outside PIM or Break-Glass Policy | `PrivilegeEscalation`, `Persistence` | `T1098.003` | **Critical** | `AuditLogs` |
| [`ENTRA-010`](detections/entra-id/ENTRA-010_External_Guest_Privilege_Escalation.kql) | External B2B Guest User Invited and Elevated to Group or App Role | `Persistence`, `PrivilegeEscalation` | `T1136.003`, `T1098` | **High** | `AuditLogs` |
| [`ENTRA-011`](detections/entra-id/ENTRA-011_SeamlessSSO_Or_PRT_Suspicious_Refresh.kql) | Seamless SSO or Primary Refresh Token Usage from Unmanaged Host IP | `CredentialAccess`, `LateralMovement` | `T1550.004`, `T1528` | **High** | `SigninLogs`, `AADNonInteractiveUserSignInLogs` |
| [`ENTRA-012`](detections/entra-id/ENTRA-012_Rogue_MFA_Method_Registration_Post_Login.kql) | New MFA or Security Info Method Registered After Anomalous Sign-In | `Persistence`, `CredentialAccess` | `T1098.005` | **Critical** | `AuditLogs`, `SigninLogs` |
| [`UEBA-001`](detections/sentinel-ueba/UEBA-001_FirstTime_Country_With_Mailbox_Rule.kql) | First-Time Country Sign-In Correlated with Exchange Inbox Rule Creation | `InitialAccess`, `Persistence` | `T1078`, `T1564.008` | **Critical** | `BehaviorAnalytics`, `OfficeActivity` |
| [`UEBA-002`](detections/sentinel-ueba/UEBA-002_BlastRadius_PeerGroup_Anomaly_Spike.kql) | High Blast-Radius Identity Exhibiting Peer-Group Anomaly Spike | `PrivilegeEscalation`, `Discovery` | `T1078`, `T1087.004` | **High** | `BehaviorAnalytics`, `IdentityInfo` |
| [`UEBA-003`](detections/sentinel-ueba/UEBA-003_Hidden_Inbox_Forwarding_Financial_Keywords.kql) | Exchange Inbox Rule Forwarding or Deleting Financial Keywords | `Persistence`, `DefenseEvasion`, `Collection` | `T1564.008`, `T1114.003` | **High** | `OfficeActivity` |
| [`UEBA-004`](detections/sentinel-ueba/UEBA-004_ServicePrincipal_KeyVault_Secret_Sweep.kql) | Service Principal Anomalous Key Vault Secret Enumeration Sweep | `CredentialAccess` | `T1552.001`, `T1528` | **Critical** | `AzureDiagnostics`, `AADServicePrincipalSignInLogs` |
| [`UEBA-005`](detections/sentinel-ueba/UEBA-005_SharePoint_Bulk_Download_OffHours.kql) | Off-Hours Bulk SharePoint or OneDrive File Download Burst | `Collection`, `Exfiltration` | `T1213.002`, `T1530` | **High** | `OfficeActivity` |
| [`UEBA-006`](detections/sentinel-ueba/UEBA-006_Core_Banking_Mass_Table_Exfiltration.kql) | Core Financial Database Bulk Customer Table Extraction | `Collection`, `Exfiltration` | `T1530`, `T1005` | **Critical** | `SQLSecurityAuditEvents` |
| [`UEBA-007`](detections/sentinel-ueba/UEBA-007_Suspicious_AuditLog_Disabled_Or_Bypass.kql) | Exchange Unified Audit Log or Mailbox Auditing Disabled | `DefenseEvasion` | `T1562.008` | **High** | `OfficeActivity` |
| [`UEBA-008`](detections/sentinel-ueba/UEBA-008_OAuth_Token_Replay_From_Proxy_ASN.kql) | Non-Interactive OAuth Token Replay Over Hosting or Anonymizer ASN | `CredentialAccess`, `DefenseEvasion` | `T1528`, `T1090.003` | **High** | `AADNonInteractiveUserSignInLogs`, `BehaviorAnalytics` |
| [`UEBA-009`](detections/sentinel-ueba/UEBA-009_Diagnostic_Settings_Deleted_Evasion.kql) | Azure Diagnostic Settings or Sentinel Log Export Deleted | `DefenseEvasion`, `Impact` | `T1562.008` | **Critical** | `AzureActivity` |
| [`UEBA-010`](detections/sentinel-ueba/UEBA-010_HighVolume_Failed_Login_Before_Reset.kql) | Brute-Force Sign-In Spike Immediately Followed by Self-Service Password Reset | `CredentialAccess`, `Persistence` | `T1110.001`, `T1098` | **High** | `SigninLogs`, `AuditLogs` |
| [`UEBA-011`](detections/sentinel-ueba/UEBA-011_PowerShell_Download_Cradle_DeviceEvents.kql) | Suspicious Encoded PowerShell or Download Cradle Spawning from Office Process | `Execution` | `T1059.001`, `T1204.002` | **High** | `DeviceProcessEvents` |
| [`UEBA-012`](detections/sentinel-ueba/UEBA-012_Lateral_Session_Correlation_Identity_To_Host.kql) | Cross-Domain Identity Anomaly Correlated with Endpoint Privilege Logon | `LateralMovement`, `PrivilegeEscalation` | `T1078`, `T1021.002` | **Critical** | `SigninLogs`, `DeviceLogonEvents` |
<!-- DETECTION-INDEX:END -->

---

## Logic Apps Response Playbooks

All ARM templates in [`playbooks/logic-apps/`](playbooks/logic-apps/README.md) use **System-Assigned Managed Identity** (`azuresentinel` + Microsoft Graph HTTP actions) with zero embedded client secrets:

| Playbook | Trigger | Automated Action | Linked Detections |
| :--- | :--- | :--- | :--- |
| [`PB-01`](playbooks/logic-apps/PB-01_Revoke_Entra_Sessions_Disable_User.json) | Sentinel Incident | Revokes Entra refresh tokens (`revokeSignInSessions`) + optional disable on critical flag | `ENTRA-001`, `ENTRA-002`, `ENTRA-012` |
| [`PB-02`](playbooks/logic-apps/PB-02_Enrich_Incident_IP_Risk_And_Comments.json) | Sentinel Incident | Queries Entra Identity Protection `riskyUsers` and posts Tier-1/Tier-2 checklist comment | `ENTRA-005`, `UEBA-001`, `UEBA-003` |
| [`PB-03`](playbooks/logic-apps/PB-03_Isolate_Compromised_App_Remove_OAuth_Grant.json) | Sentinel Incident | Enumerates flagged `oauth2PermissionGrants` for service principal containment | `ENTRA-003`, `ENTRA-004` |
| [`PB-04`](playbooks/logic-apps/PB-04_Create_LOPDP_72h_Triage_Snapshot.json) | Sentinel Incident | Tags `High`/`Critical` data incidents with `LOPDP-Art43-Check` 72h DPD review SLA | `UEBA-005`, `UEBA-006` |

---

## Lab Case Studies (Artifact-First)

* [`CS-01`](case-studies/CS-01_AiTM_Session_Replay_EntraID.md) — **AiTM Session Cookie Replay in Entra ID** (`T1539`, `T1550.004`): topology diagram, RFC 5737 telemetry, `ENTRA-001` ASN exclusion tuning, and `PB-01` + ISO/IEC 27001 `A.8.5` / `A.5.26` containment.
* [`CS-02`](case-studies/CS-02_OAuth_Consent_And_UEBA_Escalation.md) — **Illicit OAuth2 Consent + Financial Inbox Persistence** (`T1528`, `T1564.008`): correlating `AuditLogs` app consent grants with hidden `OfficeActivity` deletion rules (`ENTRA-003` + `UEBA-003`).

---

## Validation & Engineering Boundaries

* **Tested locally & in CI:** `.github/workflows/ci.yml` executes `sentinel_kit.py validate`, `sentinel_kit.py emulate`, `sentinel_kit.py index --check-readme`, `unittest`, and filename/IP hygiene checks on every commit.
* **Lab telemetry standard:** Every IP literal (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, RFC 1918) and user principal (`@contoso.example`) in tests and docs is synthetic; `scripts/sentinel_kit.py` rejects non-RFC5737/1918 IP literals automatically.
* **Known scope limits:** Offline Python checks verify query structure, documented table schemas, ARM JSON structure, and core correlation fixtures rather than live Azure Log Analytics ingestion latency; always run pilot rules in **Report-Only / Alert-Only** mode before enabling automated containment.

## License & Security

Released under the [MIT License](LICENSE). See [SECURITY.md](SECURITY.md) for responsible disclosure and [CONTRIBUTING.md](CONTRIBUTING.md) for rule submission standards.
