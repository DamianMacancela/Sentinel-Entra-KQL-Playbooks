# Case Study CS-01: Adversary-in-the-Middle (AiTM) Session Replay in Entra ID

> **Lab Scope & Sanitization Notice:** Every address (`198.51.100.12`, `203.0.113.77` — RFC 5737 TEST-NET-2/3), UPN (`alice.treasury@contoso.example`), and correlation ID originates from sanitized synthetic telemetry (`tests/fixtures/entra_signins.json`).

---

## 1. Executive Summary

During an AiTM phishing test targeting a treasury operator (`alice.treasury@contoso.example`), an adversary captured a valid MFA-authenticated session token from `198.51.100.12` (AS64512) and replayed the same `CorrelationId` three minutes later from `203.0.113.77` (AS64599) (`MITRE ATT&CK T1539 / T1550.004`). Early detection via `ENTRA-001` paired with `PB-01` token revocation prevents follow-on wire approval fraud and potential personal data compromise under **LOPDP Art. 43**.

---

## 2. Isolated Lab Topology

```mermaid
flowchart LR
    USR["Treasury User\n198.51.100.12 (AS64512)"] -->|Valid MFA Sign-In| ENTRA["Microsoft Entra ID\nSigninLogs"]
    ATK["AiTM Proxy Operator\n203.0.113.77 (AS64599)"] -->|Replayed CorrelationId| ENTRA
    ENTRA -->|Telemetry Ingestion| SENTINEL["Microsoft Sentinel\nENTRA-001 Analytics Rule"]
    SENTINEL -->|Incident Webhook| PB01["Logic App PB-01\nrevokeSignInSessions"]
    SENTINEL -->|GRC Tagging| PB04["Logic App PB-04\nLOPDP 72h Review"]
```

---

## 3. Emulation & Sanitized Telemetry

Command to reproduce locally:

```bash
python scripts/sentinel_kit.py emulate --fixtures tests/fixtures
```

Sanitized excerpt from `tests/fixtures/entra_signins.json`:

```json
[
  {
    "TimeGenerated": "2026-12-08T14:01:10Z",
    "UserPrincipalName": "alice.treasury@contoso.example",
    "CorrelationId": "lab-corr-aitm-0001",
    "ResultType": 0,
    "IPAddress": "198.51.100.12",
    "AutonomousSystemNumber": "64512",
    "LocationDetails": { "countryOrRegion": "EC", "city": "Cuenca" }
  },
  {
    "TimeGenerated": "2026-12-08T14:04:42Z",
    "UserPrincipalName": "alice.treasury@contoso.example",
    "CorrelationId": "lab-corr-aitm-0001",
    "ResultType": 0,
    "IPAddress": "203.0.113.77",
    "AutonomousSystemNumber": "64599",
    "LocationDetails": { "countryOrRegion": "NL", "city": "Amsterdam" }
  }
]
```

---

## 4. Detection Logic & False-Positive Tuning

Rule applied: [`detections/entra-id/ENTRA-001_AiTM_SessionCookie_ASN_Drift.kql`](../detections/entra-id/ENTRA-001_AiTM_SessionCookie_ASN_Drift.kql)

* **Dual-signal condition:** Joins interactive `SigninLogs` against `AADNonInteractiveUserSignInLogs` on matching `CorrelationId` and `UserPrincipalName` within a `2h` window.
* **False-positive tuning:** Normal telecom roaming inside Ecuador (`AllowedHomeCountries = dynamic(["EC", "US"])`) or expected corporate egress (`KnownCorporateASNs = dynamic(["64512"])`) is excluded when country remains constant, isolating cross-border ASN jumps such as `AS64512 -> AS64599`.

---

## 5. Remediation & Governance Controls

1. **Containment (`PB-01`):** Trigger `POST /v1.0/users/{upn}/revokeSignInSessions` via Logic App Managed Identity, force credential reset, and inspect recent inbox rules (`UEBA-003`).
2. **ISO/IEC 27001:2022 Alignment:** `A.8.5` (Secure authentication), `A.5.26` (Response to information security incidents), and `A.5.28` (Collection of evidence).
3. **LOPDP Notification SLA:** Initiate internal DPD assessment (`PB-04`) to determine whether personal financial data was accessed inside the `<= 72h` notification threshold under **Ecuador LOPDP Art. 43**.
