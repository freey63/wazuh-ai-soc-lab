"""
Offline Unit Tests for Module 10 (SOC Dashboard & Incident Reporting).
"""

import ast
from pathlib import Path

from ai_assistant.investigator import record_analyst_decision
from dashboard.components.metrics import (
    build_alerts_dataframe,
    build_endpoints_dataframe,
    build_ioc_matches_dataframe,
)
from dashboard.data_loader import load_soc_dashboard_data
from dashboard.reporting.report_generator import (
    generate_json_report,
    generate_markdown_report,
)


REPO_ROOT = Path(__file__).resolve().parent.parent


def test_dashboard_data_loader_demo_mode_metrics():
    """Verify demo mode aggregates alerts, severity, endpoints, IOCs, and MITRE."""
    snap = load_soc_dashboard_data(demo=True)
    assert len(snap.alerts) == 8
    assert len(snap.endpoints) == 3
    assert len(snap.correlation_report.matches) == 7
    assert sum(snap.severity_counts.values()) == 8
    assert len(snap.mitre_summary.technique_counts) >= 6


def test_dashboard_dataframes_populate_cleanly():
    """Verify UI DataFrame helpers return non-empty structured rows."""
    snap = load_soc_dashboard_data(demo=True)
    assert len(build_alerts_dataframe(snap)) == 8
    assert len(build_endpoints_dataframe(snap)) == 3
    assert len(build_ioc_matches_dataframe(snap)) == 7


def test_incident_report_generator_outputs_markdown_and_json():
    """Verify Markdown and JSON reports contain all SOC sections and approval audit."""
    snap = load_soc_dashboard_data(demo=True)
    decision = record_analyst_decision(
        target_id="alert-002",
        proposed_action="Block c2-test-indicator.example.invalid",
        decision="APPROVED",
        analyst_name="SOC Analyst Tier-1",
        justification="Verified MISP C2 match in lab simulation.",
    )

    md = generate_markdown_report(snap, decisions=[decision])
    js = generate_json_report(snap, decisions=[decision])

    for required in (
        "# SOC Incident Investigation Report",
        "Auto-Remediation Executed",
        "Connected Endpoints Status",
        "Confirmed MISP IOC Correlation Hits",
        "MITRE ATT&CK Techniques Observed",
        "Human Analyst Approval Audit Log",
        "APPROVED",
    ):
        assert required in md
    assert '"auto_remediation_executed": false' in js
    assert '"APPROVED"' in js


def test_streamlit_app_parses_cleanly():
    """Ensure dashboard/app.py has valid Python syntax."""
    source = (REPO_ROOT / "dashboard" / "app.py").read_text(encoding="utf-8")
    ast.parse(source)
