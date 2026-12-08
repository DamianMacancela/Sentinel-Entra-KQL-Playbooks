# Case Study CS-02: Illicit OAuth2 Consent Grant Correlated with Hidden Financial Inbox Rules

> **Lab Scope & Sanitization Notice:** Identities (`alice.treasury@contoso.example`), OAuth app IDs (`11111111-2222-3333-4444-555555555555`), and IPs (`203.0.113.77` — RFC 5737 TEST-NET-3) belong exclusively to lab fixtures (`tests/fixtures/entra_audit.json`, `tests/fixtures/sentinel_ueba.json`).

---

## 1. Executive Summary

After compromising a user session, an attacker consented to a malicious third-party enterprise app (`DocVerify-CloudSync-Lab`) requesting `Mail.ReadWrite`, `Files.ReadWrite.All`, and `offline_access` (`ENTRA-003` / `MITRE ATT&CK T1528`), then created an Exchange rule silently deleting incoming invoice and wire threads (`UEBA-003` / `T1564.008`). Correlating consent audit events with inbox tampering exposes persistent token access that password resets alone do not revoke.

---

## 2. Attack & Detection Flow

```mermaid
flowchart LR
    ATK["Operator IP\n203.0.113.77 (RFC 5737)"] -->|Grants Mail.ReadWrite + offline_access| AUDIT["Entra AuditLogs\nENTRA-003"]
    ATK -->|New-InboxRule Delete invoice/wire| EXO["Exchange Audit\nUEBA-003"]
    AUDIT --> SENTINEL["Microsoft Sentinel\nIncident Correlation"]
    EXO --> SENTINEL
    SENTINEL -->|Revoke OAuth Grant| PB03["Logic App PB-03\nIsolate App & Token"]
```

---

## 3. Emulation & Sanitized Telemetry

Excerpts from `tests/fixtures/entra_audit.json` and `tests/fixtures/sentinel_ueba.json`:

```json
{
  "OperationName": "Consent to application",
  "Result": "success",
  "InitiatedByUser": "alice.treasury@contoso.example",
  "InitiatedByIP": "203.0.113.77",
  "AppDisplayName": "DocVerify-CloudSync-Lab",
  "GrantedScopes": ["User.Read", "Mail.ReadWrite", "Files.ReadWrite.All", "offline_access"]
}
```

```json
{
  "Table": "OfficeActivity",
  "Operation": "New-InboxRule",
  "UserId": "alice.treasury@contoso.example",
  "ClientIP": "203.0.113.77",
  "Parameters": {
    "SubjectContainsWords": ["invoice", "wire", "payment"],
    "DeleteMessage": true,
    "MarkAsRead": true
  }
}
```

---

## 4. Detection Logic & False-Positive Tuning

* **Rule `ENTRA-003`:** Expands `TargetResources.modifiedProperties` on `Consent to application` operations and filters against explicit high-risk Microsoft Graph delegated scopes (`Mail.ReadWrite`, `RoleManagement.ReadWrite.Directory`, `offline_access`) while excluding enterprise-approved GUIDs in `ApprovedAppIds`.
* **Rule `UEBA-003`:** Filters `New-InboxRule` / `Set-InboxRule` actions targeting payment vocabulary (`invoice`, `wire`, `remittance`, `swift`), excluding benign internal forwarding within `InternalDomain = "@contoso.example"` when destructive deletion flags are absent.

---

## 5. Remediation & Governance Controls

1. **Application Isolation (`PB-03`):** Enumerate delegated permission grants, delete offending `oauth2PermissionGrants/{id}`, set `accountEnabled=false` on the rogue Service Principal, and purge malicious inbox rule `ArchiveSweep`.
2. **ISO/IEC 27001:2022 Alignment:** `A.5.15` (Access control), `A.8.2` (Privileged access rights), `A.8.15` (Logging).
3. **LOPDP Controls:** Technical safeguarding of confidential communications under **LOPDP Art. 40** and breach materiality check within **Art. 43** timelines.
