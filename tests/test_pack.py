"""Unit tests for KQL detection validation, MITRE index consistency, OPSEC IP rules, and emulation."""

import os
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import sentinel_kit  # noqa: E402


class DetectionPackTests(unittest.TestCase):
    def test_minimum_twenty_detections_with_valid_metadata(self) -> None:
        rules = sentinel_kit.load_detections()
        self.assertGreaterEqual(len(rules), 24, "Expected at least 24 documented KQL rules")
        for rule in rules:
            errors = sentinel_kit.validate_kql_structure(rule)
            self.assertEqual(errors, [], f"Validation errors in {rule.path}: {errors}")

    def test_logic_apps_playbooks_valid(self) -> None:
        errors = sentinel_kit.validate_playbooks()
        self.assertEqual(errors, [], f"Playbook errors: {errors}")

    def test_opsec_ip_hygiene_across_fixtures_and_case_studies(self) -> None:
        errors = sentinel_kit.scan_opsec_ips(
            (sentinel_kit.FIXTURES_DIR, sentinel_kit.CASE_STUDIES_DIR, sentinel_kit.PLAYBOOKS_DIR)
        )
        self.assertEqual(errors, [], f"Found unsafe non-RFC5737/1918 IP literals: {errors}")

    def test_emulate_detects_all_synthetic_scenarios(self) -> None:
        findings = sentinel_kit.evaluate_fixtures(sentinel_kit.FIXTURES_DIR)
        rule_ids = {item["rule_id"] for item in findings}
        self.assertEqual(
            rule_ids,
            {"ENTRA-001", "ENTRA-002", "ENTRA-003", "UEBA-003", "UEBA-006"},
        )

    def test_cli_list_filter_by_tactic(self) -> None:
        env = dict(os.environ)
        result = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "sentinel_kit.py"), "list", "--tactic", "Persistence"],
            capture_output=True,
            text=True,
            check=False,
            env=env,
        )
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        self.assertIn("ENTRA-003", result.stdout)
        self.assertIn("UEBA-003", result.stdout)


if __name__ == "__main__":
    unittest.main()
