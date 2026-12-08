# Contributing

Contributions of new Microsoft Sentinel KQL detections, false-positive tuning refinements, and Logic Apps response templates are welcome.

## Detection Quality Bar

Every `.kql` file added under `detections/entra-id/` or `detections/sentinel-ueba/` must:

1. **Include the standard metadata header block** (`// Id:`, `// Title:`, `// Tactic:`, `// Technique:`, `// Severity:`, `// Tables:`, `// QueryFrequency:`, `// QueryPeriod:`, `// FalsePositives:`, `// Author:`, `// Status:`).
2. **Use documented Sentinel / Defender XDR schemas** (`SigninLogs`, `AuditLogs`, `BehaviorAnalytics`, `OfficeActivity`, `DeviceProcessEvents`, etc.) with explicit `TimeGenerated` scoping and `let` thresholds at the top.
3. **Document known false positives and benign exclusions** so SOC engineers can tune thresholds safely before enabling automated remediation.
4. **Stay strictly sanitized:** Use only RFC 5737 / RFC 1918 IP addresses and `.example` / `.invalid` domains in query examples, case studies, and test fixtures.

## Local Verification Before Opening a PR

Run the full validation and simulation suite locally (requires Python 3.10+, stdlib only):

```bash
python scripts/sentinel_kit.py validate
python scripts/sentinel_kit.py emulate --fixtures tests/fixtures
python -m unittest discover -s tests -v
```

If you add or rename a detection rule, regenerate the index table and check `git diff` on `README.md`:

```bash
python scripts/sentinel_kit.py index --write-readme
```
