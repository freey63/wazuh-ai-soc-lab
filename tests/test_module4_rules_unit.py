"""
Offline Unit & Simulation Tests for Module 4 (Custom Detection Rules).
"""

import json

from tests.verify_custom_rules import (
    DEFAULT_RULES_PATH,
    DEFAULT_TEST_LOGS_PATH,
    audit_custom_rules,
    parse_custom_rules,
    simulate_log_match,
)


def test_local_rules_xml_passes_structure_and_category_audit():
    """Ensure all 4 custom detection categories, unique IDs, and MITRE IDs exist."""
    rules = parse_custom_rules(DEFAULT_RULES_PATH)
    ok, errors = audit_custom_rules(rules)
    assert ok is True, f"Custom rules audit failed: {errors}"
    assert len(rules) >= 9


def test_custom_rules_match_all_synthetic_attack_and_benign_cases():
    """Verify synthetic attack logs trigger expected rules and benign logs do not."""
    rules = parse_custom_rules(DEFAULT_RULES_PATH)
    cases = json.loads(DEFAULT_TEST_LOGS_PATH.read_text(encoding="utf-8"))["test_cases"]

    for case in cases:
        matched = simulate_log_match(
            rules,
            source_group=case["source_group"],
            raw_log=case["raw_log"],
            event_id=case.get("event_id"),
        )
        matched_id = matched["id"] if matched else None
        assert matched_id == case["expected_rule_id"], (
            f"Case {case['name']} expected rule {case['expected_rule_id']}, got {matched_id}"
        )


def test_brute_force_rules_require_frequency_threshold():
    """Brute-force rules must use frequency >= 5 within a bounded timeframe."""
    rules = {r["id"]: r for r in parse_custom_rules(DEFAULT_RULES_PATH)}
    for bf_id in ("100110", "100111"):
        assert bf_id in rules
        assert int(rules[bf_id]["frequency"]) >= 5
        assert int(rules[bf_id]["timeframe"]) <= 120
