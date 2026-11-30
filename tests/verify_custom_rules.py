"""
Module 4: Custom Wazuh Detection Rules Validator & Offline Test Harness
========================================================================
Validates:
1. XML well-formedness and unique custom rule IDs (>= 100000) in local_rules.xml.
2. Presence of all 4 required detection categories (brute_force,
   suspicious_powershell, privilege_escalation, unauthorized_access) and MITRE IDs.
3. Regex & field simulation against sanitized synthetic test logs.
"""

import argparse
import json
from pathlib import Path
import re
import sys
from typing import Any, Dict, List, Optional, Tuple
import xml.etree.ElementTree as ET


REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_RULES_PATH = REPO_ROOT / "configs" / "wazuh_manager" / "local_rules.xml"
DEFAULT_TEST_LOGS_PATH = REPO_ROOT / "data" / "synthetic" / "custom_rules_test_logs.json"

REQUIRED_CATEGORIES = (
    "brute_force",
    "suspicious_powershell",
    "privilege_escalation",
    "unauthorized_access",
)


def parse_custom_rules(rules_path: Path) -> List[Dict[str, Any]]:
    """Parse local_rules.xml into structured rule definitions."""
    tree = ET.parse(rules_path)
    root = tree.getroot()
    rules: List[Dict[str, Any]] = []

    for rule_el in root.findall(".//rule"):
        rule_id = rule_el.attrib.get("id", "")
        level = int(rule_el.attrib.get("level", "0"))
        groups_raw = rule_el.findtext("group", "")
        groups = [g.strip() for g in groups_raw.split(",") if g.strip()]
        mitre_ids = [m.text.strip() for m in rule_el.findall("./mitre/id") if m.text]
        regex_el = rule_el.find("regex")
        field_el = rule_el.find("field")

        rules.append(
            {
                "id": rule_id,
                "level": level,
                "frequency": rule_el.attrib.get("frequency"),
                "timeframe": rule_el.attrib.get("timeframe"),
                "if_group": rule_el.findtext("if_group"),
                "if_matched_sid": rule_el.findtext("if_matched_sid"),
                "regex": regex_el.text if regex_el is not None else None,
                "field_name": field_el.attrib.get("name") if field_el is not None else None,
                "field_pattern": field_el.text if field_el is not None else None,
                "description": (rule_el.findtext("description") or "").strip(),
                "groups": groups,
                "mitre_ids": mitre_ids,
            }
        )
    return rules


def audit_custom_rules(rules: List[Dict[str, Any]]) -> Tuple[bool, List[str]]:
    """Validate rule ID uniqueness, severity bounds, MITRE tags, and 4 categories."""
    errors: List[str] = []
    seen_ids = set()
    covered_categories = set()

    for rule in rules:
        rid = rule["id"]
        if not rid.isdigit() or int(rid) < 100000:
            errors.append(f"Rule '{rid}' must use custom numeric ID >= 100000.")
        if rid in seen_ids:
            errors.append(f"Duplicate custom rule ID '{rid}'.")
        seen_ids.add(rid)

        if not (0 <= rule["level"] <= 15):
            errors.append(f"Rule {rid} has invalid level {rule['level']} (must be 0-15).")
        if not rule["description"]:
            errors.append(f"Rule {rid} is missing a <description>.")
        if rid != "100001" and not rule["mitre_ids"]:
            errors.append(f"Rule {rid} should include at least one <mitre><id> mapping.")

        if rule["regex"]:
            try:
                re.compile(rule["regex"])
            except re.error as exc:
                errors.append(f"Rule {rid} has invalid regex: {exc}")

        for cat in REQUIRED_CATEGORIES:
            if cat in rule["groups"]:
                covered_categories.add(cat)

    missing_cats = [c for c in REQUIRED_CATEGORIES if c not in covered_categories]
    if missing_cats:
        errors.append(f"Missing required detection categories: {', '.join(missing_cats)}")

    return len(errors) == 0, errors


def simulate_log_match(
    rules: List[Dict[str, Any]],
    source_group: str,
    raw_log: str,
    event_id: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    """Evaluate single-event regex/field rules against a synthetic log entry."""
    for rule in rules:
        if rule["id"] == "100001" or rule["if_matched_sid"]:
            continue
        if rule["if_group"] and rule["if_group"] != source_group:
            continue
        if rule["field_pattern"] and event_id:
            if re.search(rule["field_pattern"], event_id):
                return rule
            continue
        if rule["regex"] and re.search(rule["regex"], raw_log):
            return rule
    return None


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate Module 4 custom Wazuh rules.")
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Run synthetic log simulation against custom rules.",
    )
    args = parser.parse_args()

    rules = parse_custom_rules(DEFAULT_RULES_PATH)
    ok, errors = audit_custom_rules(rules)

    print("=" * 72)
    print("CUSTOM WAZUH DETECTION RULES AUDIT (MODULE 4)")
    print("=" * 72)
    print(f"Rules Loaded: {len(rules)} | Structure & MITRE Audit: {'PASS' if ok else 'FAIL'}")
    for err in errors:
        print(f"  - {err}")

    sim_failures = 0
    if args.demo:
        cases = json.loads(DEFAULT_TEST_LOGS_PATH.read_text(encoding="utf-8"))["test_cases"]
        print("-" * 72)
        print("Synthetic Log Simulation Results:")
        for case in cases:
            matched = simulate_log_match(
                rules,
                source_group=case["source_group"],
                raw_log=case["raw_log"],
                event_id=case.get("event_id"),
            )
            matched_id = matched["id"] if matched else None
            passed = matched_id == case["expected_rule_id"]
            if not passed:
                sim_failures += 1
            status = "PASS" if passed else "FAIL"
            mitre = matched["mitre_ids"] if matched else []
            print(f"  [{status}] {case['name']:<36} -> rule={matched_id} mitre={mitre}")

    print("=" * 72)
    return 0 if (ok and sim_failures == 0) else 1


if __name__ == "__main__":
    sys.exit(main())
