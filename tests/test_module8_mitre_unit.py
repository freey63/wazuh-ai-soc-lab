"""
Offline Unit Tests for Module 8 (MITRE ATT&CK Mapping).
"""

import json
from pathlib import Path

from mitre_mapper.mapper import MitreMapper, format_mitre_summary


REPO_ROOT = Path(__file__).resolve().parent.parent
SYNTHETIC_ALERTS = REPO_ROOT / "data" / "synthetic" / "wazuh_alerts_sample.json"


def test_mitre_mapper_enriches_all_synthetic_alerts():
    """Verify synthetic alerts map to expected ATT&CK technique IDs & explanations."""
    alerts = json.loads(SYNTHETIC_ALERTS.read_text(encoding="utf-8"))
    summary = MitreMapper().map_alerts(alerts)

    assert summary.total_alerts == len(alerts)
    assert summary.mapped_alerts == len(alerts)

    by_id = {a["id"]: a["mitre_enriched"] for a in summary.enriched_alerts}
    assert [t["technique_id"] for t in by_id["alert-001"]] == ["T1110.001"]
    assert [t["technique_id"] for t in by_id["alert-002"]] == ["T1059.001", "T1027"]
    assert [t["technique_id"] for t in by_id["alert-006"]] == ["T1548.003"]
    assert all(t["plain_explanation"] and t["tactic"] for t in by_id["alert-002"])


def test_mitre_mapper_fallback_works_without_explicit_wazuh_mitre_field():
    """Verify Suricata SID and rule-group fallback mapping when rule.mitre is absent."""
    mapper = MitreMapper()
    suricata_scan_alert = {
        "id": "scan-1",
        "agent": {"name": "ubuntu-endpoint-01"},
        "rule": {"id": "86601", "groups": ["ids", "suricata"], "description": "Suricata scan"},
        "data": {"alert": {"signature_id": 9000001}},
    }
    mapped = mapper.map_alert(suricata_scan_alert)
    assert len(mapped) == 1
    assert mapped[0].technique_id == "T1046"
    assert mapped[0].tactic == "Discovery"


def test_format_mitre_summary_displays_technique_ids_and_explanations():
    """Ensure CLI formatter renders technique IDs, tactics, and explanations."""
    alerts = json.loads(SYNTHETIC_ALERTS.read_text(encoding="utf-8"))
    summary = MitreMapper().map_alerts(alerts)
    output = format_mitre_summary(summary)

    assert "T1110.001" in output
    assert "T1059.001" in output
    assert "Why it matters:" in output
