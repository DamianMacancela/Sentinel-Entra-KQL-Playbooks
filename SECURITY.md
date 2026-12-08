# Security Policy

## Reporting a Vulnerability

If you identify a bug that could cause alert evasion, unintended suppression, or secret exposure in a playbook template, please do not disclose it in a public GitHub issue.

Send reproduction steps and affected rule/playbook IDs to **damianmacancela@gmail.com**.

## Lab Telemetry & Sanitization Policy

All IP literals, tenant identifiers, user principal names (`@contoso.example`), and sample payloads in this repository belong exclusively to isolated test environments and **RFC 5737** (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) or **RFC 1918** (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) ranges. Never submit real customer logs, production tokens, or unmasked PII in pull requests or issues.
