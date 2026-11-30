"""
Offline Unit & Configuration Tests for Module 5 (Suricata IDS).
"""

import json

from tests.verify_suricata import (
    SURICATA_LOCALFILE_XML,
    SURICATA_RULES,
    SURICATA_YAML,
    SYNTHETIC_EVE,
    WAZUH_OSSEC_CONF,
    audit_suricata_rules,
    audit_suricata_yaml,
    audit_wazuh_suricata_forwarding,
)


def test_suricata_yaml_has_evelog_and_homenet():
    """Verify suricata.yaml configures HOME_NET, eve.json output, and custom rules."""
    ok, errors = audit_suricata_yaml(SURICATA_YAML)
    assert ok is True, f"suricata.yaml audit errors: {errors}"


def test_suricata_custom_rules_valid_and_unique():
    """Verify local-soc-lab.rules defines valid signatures with unique SIDs."""
    ok, errors, sids = audit_suricata_rules(SURICATA_RULES)
    assert ok is True, f"Suricata rules audit errors: {errors}"
    assert 9000001 in sids
    assert 9000003 in sids


def test_wazuh_configured_to_ingest_suricata_eve_json():
    """Verify both snippet and Wazuh Manager ossec.conf ingest eve.json as JSON."""
    ok_snippet, errs1 = audit_wazuh_suricata_forwarding(SURICATA_LOCALFILE_XML)
    ok_mgr, errs2 = audit_wazuh_suricata_forwarding(WAZUH_OSSEC_CONF)
    assert ok_snippet is True, f"Snippet errors: {errs1}"
    assert ok_mgr is True, f"Manager errors: {errs2}"


def test_synthetic_suricata_eve_sample_parses():
    """Verify synthetic eve.json includes alert and dns records."""
    events = json.loads(SYNTHETIC_EVE.read_text(encoding="utf-8"))
    event_types = {e["event_type"] for e in events}
    assert "alert" in event_types
    assert "dns" in event_types
