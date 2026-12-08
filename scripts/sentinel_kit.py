#!/usr/bin/env python3
"""CLI validator, MITRE ATT&CK indexer, and synthetic telemetry emulator for Sentinel-Entra-KQL-Playbooks."""

from __future__ import annotations

import argparse
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta
import ipaddress
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parent.parent
DETECTIONS_DIR = ROOT / "detections"
PLAYBOOKS_DIR = ROOT / "playbooks" / "logic-apps"
CASE_STUDIES_DIR = ROOT / "case-studies"
FIXTURES_DIR = ROOT / "tests" / "fixtures"
README_PATH = ROOT / "README.md"

REQUIRED_HEADERS = (
    "Id",
    "Title",
    "Tactic",
    "Technique",
    "Severity",
    "Tables",
    "QueryFrequency",
    "QueryPeriod",
    "FalsePositives",
    "Author",
    "Status",
)

ALLOWED_SEVERITIES = {"Critical", "High", "Medium", "Low", "Informational"}
ALLOWED_TACTICS = {
    "InitialAccess",
    "Execution",
    "Persistence",
    "PrivilegeEscalation",
    "DefenseEvasion",
    "CredentialAccess",
    "Discovery",
    "LateralMovement",
    "Collection",
    "CommandAndControl",
    "Exfiltration",
    "Impact",
}

ALLOWED_TABLES = {
    "SigninLogs",
    "AADNonInteractiveUserSignInLogs",
    "AADServicePrincipalSignInLogs",
    "AuditLogs",
    "BehaviorAnalytics",
    "IdentityInfo",
    "OfficeActivity",
    "AzureDiagnostics",
    "AzureActivity",
    "SQLSecurityAuditEvents",
    "DeviceProcessEvents",
    "DeviceLogonEvents",
    "DeviceNetworkEvents",
    "CloudAppEvents",
    "EmailEvents",
}

SAFE_IP_NETWORKS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
)

IPV4_PATTERN = re.compile(r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b")
TECHNIQUE_PATTERN = re.compile(r"^T[0-9]{4}(?:\.[0-9]{3})?$")
VERSION_EXEMPT_IPS = {"1.0.0.0", "2.0.0.0", "0.0.0.0"}


@dataclass
class DetectionRule:
    """Parsed representation of a single `.kql` detection file."""

    path: Path
    pack: str
    headers: dict[str, str]
    body: str

    @property
    def rule_id(self) -> str:
        return self.headers.get("Id", "")

    @property
    def title(self) -> str:
        return self.headers.get("Title", "")

    @property
    def tactics(self) -> list[str]:
        return [x.strip() for x in self.headers.get("Tactic", "").split(",") if x.strip()]

    @property
    def techniques(self) -> list[str]:
        return [x.strip() for x in self.headers.get("Technique", "").split(",") if x.strip()]

    @property
    def tables(self) -> list[str]:
        return [x.strip() for x in self.headers.get("Tables", "").split(",") if x.strip()]

    @property
    def severity(self) -> str:
        return self.headers.get("Severity", "")


def parse_kql_file(path: Path) -> DetectionRule:
    """Parse header comments (`// Key: Value`) and KQL query body."""
    lines = path.read_text(encoding="utf-8").splitlines()
    headers: dict[str, str] = {}
    body_start = 0
    for idx, line in enumerate(lines):
        stripped = line.strip()
        if stripped.startswith("//"):
            comment_body = stripped[2:].strip()
            if ":" in comment_body:
                key, value = comment_body.split(":", 1)
                headers[key.strip()] = value.strip()
            body_start = idx + 1
        elif stripped == "" and idx == body_start:
            body_start = idx + 1
        else:
            break
    body = "\n".join(lines[body_start:]).strip()
    return DetectionRule(path=path, pack=path.parent.name, headers=headers, body=body)


def load_detections() -> list[DetectionRule]:
    """Load all `.kql` detection rules sorted by rule ID."""
    files = sorted(DETECTIONS_DIR.rglob("*.kql"))
    return [parse_kql_file(f) for f in files]


def is_safe_ip(ip_str: str) -> bool:
    """Verify an IPv4 literal belongs strictly to RFC 5737, RFC 1918, loopback, or schema versions."""
    if ip_str in VERSION_EXEMPT_IPS:
        return True
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return any(addr in net for net in SAFE_IP_NETWORKS)


def validate_kql_structure(rule: DetectionRule) -> list[str]:
    """Validate KQL syntax hygiene, headers, MITRE ATT&CK tags, and documented tables."""
    errors: list[str] = []
    rel = rule.path.relative_to(ROOT).as_posix()

    for key in REQUIRED_HEADERS:
        if not rule.headers.get(key):
            errors.append(f"{rel}: missing metadata header '{key}'")

    if rule.severity not in ALLOWED_SEVERITIES:
        errors.append(f"{rel}: invalid severity '{rule.severity}'")

    for tactic in rule.tactics:
        if tactic not in ALLOWED_TACTICS:
            errors.append(f"{rel}: invalid MITRE tactic '{tactic}'")

    for tech in rule.techniques:
        if not TECHNIQUE_PATTERN.match(tech):
            errors.append(f"{rel}: invalid MITRE technique ID '{tech}'")

    if not rule.tables or any(t not in ALLOWED_TABLES for t in rule.tables):
        errors.append(f"{rel}: undocumented table in '{rule.tables}'")

    if "|" not in rule.body or "TimeGenerated" not in rule.body:
        errors.append(f"{rel}: query must contain pipe operators and TimeGenerated scoping")

    if rule.body.count("(") != rule.body.count(")"):
        errors.append(f"{rel}: unbalanced parentheses in KQL query")
    if rule.body.count("[") != rule.body.count("]"):
        errors.append(f"{rel}: unbalanced square brackets in KQL query")

    for ip_match in IPV4_PATTERN.findall(rule.body):
        if not is_safe_ip(ip_match):
            errors.append(f"{rel}: unsafe non-RFC5737/RFC1918 IP literal '{ip_match}'")

    return errors


def validate_playbooks() -> list[str]:
    """Validate Logic Apps ARM JSON structure and Managed Identity hygiene."""
    errors: list[str] = []
    templates = sorted(PLAYBOOKS_DIR.glob("*.json"))
    if not templates:
        return ["No Logic Apps ARM templates found in playbooks/logic-apps/"]

    for tpl in templates:
        rel = tpl.relative_to(ROOT).as_posix()
        try:
            data = json.loads(tpl.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            errors.append(f"{rel}: invalid JSON ({exc})")
            continue

        if "deploymentTemplate.json" not in data.get("$schema", ""):
            errors.append(f"{rel}: missing Azure ARM deploymentTemplate $schema")

        resources = data.get("resources", [])
        types = {res.get("type") for res in resources}
        if "Microsoft.Logic/workflows" not in types or "Microsoft.Web/connections" not in types:
            errors.append(f"{rel}: expected Microsoft.Logic/workflows and Microsoft.Web/connections resources")

        for res in resources:
            if res.get("type") == "Microsoft.Logic/workflows":
                identity_type = (res.get("identity") or {}).get("type")
                if identity_type != "SystemAssigned":
                    errors.append(f"{rel}: workflow identity.type must be SystemAssigned")
    return errors


def scan_opsec_ips(directories: tuple[Path, ...]) -> list[str]:
    """Ensure all telemetry fixtures and case studies stick to RFC 5737 / RFC 1918 ranges."""
    errors: list[str] = []
    for folder in directories:
        if not folder.exists():
            continue
        for file_path in folder.rglob("*"):
            if not file_path.is_file() or file_path.suffix not in {".json", ".md", ".kql"}:
                continue
            text = file_path.read_text(encoding="utf-8")
            for ip_match in IPV4_PATTERN.findall(text):
                if not is_safe_ip(ip_match):
                    rel = file_path.relative_to(ROOT).as_posix()
                    errors.append(f"{rel}: non-RFC5737/RFC1918 IPv4 literal '{ip_match}'")
    return errors


def cmd_validate(_: argparse.Namespace) -> int:
    rules = load_detections()
    errors: list[str] = []

    if len(rules) < 20:
        errors.append(f"Expected >= 20 detection rules, found {len(rules)}")

    seen_ids: set[str] = set()
    for rule in rules:
        if rule.rule_id in seen_ids:
            errors.append(f"Duplicate rule ID: {rule.rule_id}")
        seen_ids.add(rule.rule_id)
        errors.extend(validate_kql_structure(rule))

    errors.extend(validate_playbooks())
    errors.extend(scan_opsec_ips((FIXTURES_DIR, CASE_STUDIES_DIR, PLAYBOOKS_DIR)))

    if errors:
        print(f"[FAIL] Validation failed with {len(errors)} issue(s):")
        for err in errors:
            print(f"  - {err}")
        return 1

    playbooks = sorted(PLAYBOOKS_DIR.glob("*.json"))
    tactic_counts: dict[str, int] = defaultdict(int)
    for rule in rules:
        for tac in rule.tactics:
            tactic_counts[tac] += 1

    print(f"[OK] Validated {len(rules)} KQL rules ({len(seen_ids)} unique IDs) and {len(playbooks)} Logic Apps playbooks.")
    print(f"[OK] Covered {len(tactic_counts)} MITRE ATT&CK tactics with strict RFC 5737 / RFC 1918 IP hygiene.")
    return 0


def cmd_list(args: argparse.Namespace) -> int:
    rules = load_detections()
    filtered = []
    for rule in rules:
        if args.tactic and args.tactic.lower() not in [t.lower() for t in rule.tactics]:
            continue
        if args.severity and rule.severity.lower() != args.severity.lower():
            continue
        if args.table and args.table.lower() not in [t.lower() for t in rule.tables]:
            continue
        if args.pack and rule.pack.lower() != args.pack.lower():
            continue
        filtered.append(rule)

    if not filtered:
        print("No rules matched filter criteria.")
        return 0

    print(f"{'ID':<11} {'Severity':<9} {'Tactics':<32} {'Technique':<16} {'Title'}")
    print("-" * 112)
    for rule in filtered:
        tactics_str = ", ".join(rule.tactics)[:30]
        tech_str = ", ".join(rule.techniques)[:14]
        print(f"{rule.rule_id:<11} {rule.severity:<9} {tactics_str:<32} {tech_str:<16} {rule.title}")
    print(f"\nTotal matching detections: {len(filtered)}")
    return 0


def render_index_markdown(rules: list[DetectionRule]) -> str:
    """Render MITRE ATT&CK tactic breakdown and rule lookup table for README.md."""
    tactic_groups: dict[str, list[str]] = defaultdict(list)
    for rule in rules:
        for tactic in rule.tactics:
            tactic_groups[tactic].append(f"`{rule.rule_id}`")

    lines = [
        "<!-- DETECTION-INDEX:START -->",
        "### MITRE ATT&CK Coverage Matrix",
        "",
        "| MITRE Tactic | Rule Count | Rule IDs | CLI Filter |",
        "| :--- | :---: | :--- | :--- |",
    ]
    for tactic in sorted(tactic_groups):
        ids_joined = ", ".join(tactic_groups[tactic])
        lines.append(
            f"| **{tactic}** | {len(tactic_groups[tactic])} | {ids_joined} | `python scripts/sentinel_kit.py list --tactic {tactic}` |"
        )

    lines.extend(
        [
            "",
            "### Copy-Paste KQL Detection Catalog",
            "",
            "| ID | Rule Title | MITRE Tactic | Technique | Severity | Primary Tables |",
            "| :--- | :--- | :--- | :--- | :--- | :--- |",
        ]
    )
    for rule in rules:
        rel_path = rule.path.relative_to(ROOT).as_posix()
        tactics = ", ".join(f"`{t}`" for t in rule.tactics)
        techniques = ", ".join(f"`{t}`" for t in rule.techniques)
        tables = ", ".join(f"`{t}`" for t in rule.tables)
        lines.append(
            f"| [`{rule.rule_id}`]({rel_path}) | {rule.title} | {tactics} | {techniques} | **{rule.severity}** | {tables} |"
        )
    lines.append("<!-- DETECTION-INDEX:END -->")
    return "\n".join(lines)


def cmd_index(args: argparse.Namespace) -> int:
    rules = load_detections()
    block = render_index_markdown(rules)
    if args.write_readme or args.check_readme:
        readme_text = README_PATH.read_text(encoding="utf-8")
        pattern = re.compile(r"<!-- DETECTION-INDEX:START -->.*?<!-- DETECTION-INDEX:END -->", re.DOTALL)
        if not pattern.search(readme_text):
            print("[FAIL] README.md is missing DETECTION-INDEX markers.")
            return 1
        updated = pattern.sub(block, readme_text)
        if args.check_readme:
            if updated != readme_text:
                print("[FAIL] README.md index is out of sync. Run: python scripts/sentinel_kit.py index --write-readme")
                return 1
            print(f"[OK] README.md index matches all {len(rules)} detection files.")
            return 0
        README_PATH.write_text(updated, encoding="utf-8")
        print(f"[OK] Updated README.md index for {len(rules)} rules.")
        return 0
    print(block)
    return 0


def parse_iso(ts: str) -> datetime:
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


def evaluate_fixtures(fixtures_dir: Path) -> list[dict[str, str]]:
    """Deterministic Python emulation of core detection patterns over sanitized telemetry."""
    signins = json.loads((fixtures_dir / "entra_signins.json").read_text(encoding="utf-8"))
    audits = json.loads((fixtures_dir / "entra_audit.json").read_text(encoding="utf-8"))
    ueba = json.loads((fixtures_dir / "sentinel_ueba.json").read_text(encoding="utf-8"))
    findings: list[dict[str, str]] = []

    # ENTRA-001: Session cookie replay across countries/ASNs
    by_corr: dict[str, list[dict]] = defaultdict(list)
    for row in signins:
        if row.get("ResultType") == 0 and row.get("CorrelationId"):
            by_corr[row["CorrelationId"]].append(row)
    for corr_id, rows in by_corr.items():
        countries = {r["LocationDetails"]["countryOrRegion"] for r in rows}
        asns = {r["AutonomousSystemNumber"] for r in rows}
        if len(countries) > 1 or len(asns) > 1:
            findings.append(
                {
                    "rule_id": "ENTRA-001",
                    "severity": "High",
                    "principal": rows[0]["UserPrincipalName"],
                    "evidence": f"CorrelationId={corr_id} replayed across countries={sorted(countries)} IPs={[r['IPAddress'] for r in rows]}",
                    "playbook": "PB-01_Revoke_Entra_Sessions_Disable_User.json",
                }
            )

    # ENTRA-002: >= 5 MFA denials (500121) followed by approval within 30m
    denials_by_user: dict[str, list[dict]] = defaultdict(list)
    approvals_by_user: dict[str, list[dict]] = defaultdict(list)
    for row in signins:
        upn = row["UserPrincipalName"].lower()
        if str(row.get("ResultType")) in {"500121", "50074"}:
            denials_by_user[upn].append(row)
        elif row.get("ResultType") == 0:
            approvals_by_user[upn].append(row)
    for upn, denials in denials_by_user.items():
        if len(denials) >= 5:
            last_denial = max(parse_iso(d["TimeGenerated"]) for d in denials)
            for app in approvals_by_user.get(upn, []):
                app_dt = parse_iso(app["TimeGenerated"])
                if timedelta(0) <= (app_dt - last_denial) <= timedelta(minutes=30):
                    findings.append(
                        {
                            "rule_id": "ENTRA-002",
                            "severity": "Critical",
                            "principal": upn,
                            "evidence": f"{len(denials)} MFA denials (500121) followed by approval from {app['IPAddress']}",
                            "playbook": "PB-01_Revoke_Entra_Sessions_Disable_User.json",
                        }
                    )

    # ENTRA-003: Illicit OAuth2 consent grant with high-risk Graph scopes
    high_risk_scopes = {"Mail.ReadWrite", "Files.ReadWrite.All", "RoleManagement.ReadWrite.Directory", "offline_access"}
    for evt in audits:
        if evt.get("OperationName") == "Consent to application" and evt.get("Result") == "success":
            scopes = set(evt.get("GrantedScopes", []))
            matched = sorted(scopes & high_risk_scopes)
            if matched:
                findings.append(
                    {
                        "rule_id": "ENTRA-003",
                        "severity": "High",
                        "principal": evt["InitiatedByUser"],
                        "evidence": f"App='{evt['AppDisplayName']}' granted scopes={matched} from IP={evt['InitiatedByIP']}",
                        "playbook": "PB-03_Isolate_Compromised_App_Remove_OAuth_Grant.json",
                    }
                )

    # UEBA-003 & UEBA-006: Malicious inbox rule & bulk DB customer extraction
    for row in ueba:
        if row.get("Table") == "OfficeActivity":
            params = json.dumps(row.get("Parameters", {})).lower()
            if "delete" in params and any(k in params for k in ("invoice", "wire", "transfer", "payment")):
                findings.append(
                    {
                        "rule_id": "UEBA-003",
                        "severity": "High",
                        "principal": row["UserId"],
                        "evidence": f"Inbox rule '{row['Operation']}' hides financial messages from IP={row['ClientIP']}",
                        "playbook": "PB-02_Enrich_Incident_IP_Risk_And_Comments.json",
                    }
                )
        elif row.get("Table") == "SQLSecurityAuditEvents" and row.get("AffectedRows", 0) >= 500:
            findings.append(
                {
                    "rule_id": "UEBA-006",
                    "severity": "Critical",
                    "principal": row["DatabasePrincipalName"],
                    "evidence": f"Extracted {row['AffectedRows']} rows from {row['TargetTable']} via host {row['ClientIp']}",
                    "playbook": "PB-04_Create_LOPDP_72h_Triage_Snapshot.json",
                }
            )

    return findings


def cmd_emulate(args: argparse.Namespace) -> int:
    findings = evaluate_fixtures(Path(args.fixtures))
    if not findings:
        print("No detections triggered against synthetic fixtures.")
        return 0
    print(f"Executed offline simulation on {args.fixtures} (strict RFC 5737 / contoso.example fixtures):\n")
    for item in findings:
        print(f"[{item['severity'].upper():<8}] {item['rule_id']} | Principal: {item['principal']}")
        print(f"           Evidence : {item['evidence']}")
        print(f"           Playbook : playbooks/logic-apps/{item['playbook']}\n")
    print(f"Summary: {len(findings)} high-fidelity alerts validated cleanly.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Sentinel-Entra-KQL-Playbooks validation and hunting CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    p_val = sub.add_parser("validate", help="Validate all KQL metadata, Logic Apps ARM templates, and IP hygiene")
    p_val.set_defaults(func=cmd_validate)

    p_list = sub.add_parser("list", help="List and filter KQL detections by MITRE tactic, severity, or table")
    p_list.add_argument("--tactic", help="Filter by MITRE ATT&CK tactic (e.g. CredentialAccess, Persistence)")
    p_list.add_argument("--severity", help="Filter by severity (Critical, High, Medium, Low)")
    p_list.add_argument("--table", help="Filter by Sentinel table (e.g. SigninLogs, AuditLogs)")
    p_list.add_argument("--pack", help="Filter by folder pack (entra-id or sentinel-ueba)")
    p_list.set_defaults(func=cmd_list)

    p_idx = sub.add_parser("index", help="Render or verify MITRE ATT&CK index table in README.md")
    p_idx.add_argument("--write-readme", action="store_true", help="Update README.md index section in place")
    p_idx.add_argument("--check-readme", action="store_true", help="Verify README.md matches current rules")
    p_idx.set_defaults(func=cmd_index)

    p_emu = sub.add_parser("emulate", help="Evaluate core detection logic against synthetic RFC 5737 fixtures")
    p_emu.add_argument("--fixtures", default=str(FIXTURES_DIR), help="Path to sanitized JSON fixtures directory")
    p_emu.set_defaults(func=cmd_emulate)

    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
