"""
Offline Unit & Safety Tests for Module 9 (AI-Assisted Investigation).
"""

import json
from pathlib import Path
from unittest.mock import MagicMock, patch
import pytest

from ai_assistant.investigator import (
    AISOCInvestigator,
    enforce_human_approval_gate,
    record_analyst_decision,
)
from threat_intel.misp_client import load_synthetic_iocs


REPO_ROOT = Path(__file__).resolve().parent.parent
SYNTHETIC_ALERTS = REPO_ROOT / "data" / "synthetic" / "wazuh_alerts_sample.json"
SYNTHETIC_IOCS = REPO_ROOT / "data" / "synthetic" / "misp_iocs_sample.json"


def test_ai_investigator_explains_alert_and_summarizes_incident_safely():
    """Verify plain-English explanation, severity elevation, and zero auto-remediation."""
    alerts = json.loads(SYNTHETIC_ALERTS.read_text(encoding="utf-8"))
    bundle = load_synthetic_iocs(SYNTHETIC_IOCS)
    investigator = AISOCInvestigator(provider="mock", ioc_bundle=bundle)

    inv = investigator.explain_alert(alerts[1])  # PowerShell + MISP C2 domain
    assert inv.severity_label == "Critical"
    assert "win-endpoint-01" in inv.plain_english_explanation
    assert "c2-test-indicator.example.invalid" in inv.plain_english_explanation
    assert inv.requires_human_approval is True
    assert inv.auto_remediation_executed is False
    assert len(inv.recommended_investigation_steps) >= 3

    summary = investigator.summarize_incident(alerts)
    assert summary.total_alerts == len(alerts)
    assert summary.critical_or_high_alerts >= 5
    assert summary.requires_human_approval is True
    assert summary.auto_remediation_executed is False


def test_human_approval_gate_blocks_unapproved_remediation():
    """Safety guarantee: automatic or rejected remediation must raise PermissionError."""
    with pytest.raises(PermissionError):
        enforce_human_approval_gate(None)

    rejected = record_analyst_decision(
        target_id="alert-002",
        proposed_action="Isolate host",
        decision="REJECTED",
        analyst_name="SOC Analyst Tier-1",
        justification="False positive approved maintenance script.",
    )
    with pytest.raises(PermissionError):
        enforce_human_approval_gate(rejected)

    approved = record_analyst_decision(
        target_id="alert-002",
        proposed_action="Block C2 domain",
        decision="APPROVED",
        analyst_name="SOC Analyst Tier-1",
        justification="Verified MISP C2 indicator.",
    )
    enforce_human_approval_gate(approved)


def test_record_analyst_decision_requires_audit_fields():
    """Analyst decision audit must require valid decision, analyst name, and reason."""
    with pytest.raises(ValueError):
        record_analyst_decision("a1", "block", "MAYBE", "analyst", "reason")
    with pytest.raises(ValueError):
        record_analyst_decision("a1", "block", "APPROVED", "", "reason")
    with pytest.raises(ValueError):
        record_analyst_decision("a1", "block", "APPROVED", "analyst", "")


def test_openai_provider_used_when_configured_with_mocked_http(monkeypatch):
    """Verify OpenAI REST API integration works when OPENAI_API_KEY is set."""
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test-valid-key")
    alerts = json.loads(SYNTHETIC_ALERTS.read_text(encoding="utf-8"))
    investigator = AISOCInvestigator(provider="openai")

    mock_resp = MagicMock(status_code=200)
    mock_resp.json.return_value = {
        "choices": [{"message": {"content": "Mocked LLM explanation for PowerShell alert."}}]
    }
    with patch("ai_assistant.investigator.requests.post", return_value=mock_resp):
        inv = investigator.explain_alert(alerts[1])

    assert inv.provider_used == "openai"
    assert inv.plain_english_explanation == "Mocked LLM explanation for PowerShell alert."
    assert inv.auto_remediation_executed is False
