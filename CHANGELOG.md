# Changelog

All notable changes to `Sentinel-Entra-KQL-Playbooks` are documented in this file.

## [v1.0.0] - 2026-12-08

### Added
- **24 documented KQL detection rules** split across `detections/entra-id/` (`ENTRA-001`..`ENTRA-012`) and `detections/sentinel-ueba/` (`UEBA-001`..`UEBA-012`).
- **4 Azure Logic Apps ARM playbook templates** in `playbooks/logic-apps/` (`PB-01`..`PB-04`) for session revocation, incident IP enrichment, illicit OAuth grant removal, and 72-hour LOPDP breach triage export.
- **Zero-dependency CLI & validator** (`scripts/sentinel_kit.py`) supporting `validate`, `list`, `index`, and `emulate` workflows against sanitized fixtures (`tests/fixtures/`).
- **2 end-to-end lab case studies** in `case-studies/` (`CS-01` AiTM session replay and `CS-02` OAuth consent + Key Vault UEBA escalation) mapped to MITRE ATT&CK and ISO/IEC 27001:2022 / LOPDP controls.
- **GitHub Actions CI pipeline** (`.github/workflows/ci.yml`) enforcing KQL metadata validation, ARM JSON linting, RFC 5737/1918 IP hygiene, and unit tests.
