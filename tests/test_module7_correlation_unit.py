"""
Offline Unit Tests for Module 7 (IOC Correlation Engine).
"""

import json
from pathlib import Path

from threat_intel.ioc_correlator import (
    IOCCorrelator,
    extract_observables,
    format_correlation_report,
)
from threat_intel.misp_client import load_synthetic_iocs


REPO_ROOT = Path(__file__).resolve().parent.parent
SYNTHETIC_ALERTS = REPO_ROOT / "data" / "synthetic" / "wazuh_alerts_sample.json"
SYNTHETIC_IOCS = REPO_ROOT / "data" / "synthetic" / "misp_iocs_sample.json"


def test_correlator_identifies_matching_ips_domains_and_hashes():
    """Verify IP, domain, and MD5/SHA256 matches across synthetic Wazuh alerts."""
    alerts = json.loads(SYNTHETIC_ALERTS.read_text(encoding="utf-8"))
    bundle = load_synthetic_iocs(SYNTHETIC_IOCS)

    report = IOCCorrelator(bundle).correlate_alerts(alerts)
    counts = report.counts_by_type()

    assert report.total_alerts_scanned == len(alerts)
    assert counts["ip"] >= 3       # SSH brute force, Suricata C2, AWS ConsoleLogin
    assert counts["domain"] >= 2   # PowerShell URL + Suricata DNS query
    assert counts["hash"] >= 2     # FIM SHA256 + MD5
    assert "alert-006" not in report.matched_alert_ids  # Linux sudo has no IOC
    assert "alert-008" not in report.matched_alert_ids  # Benign SSH login has no IOC


def test_extract_observables_ignores_agent_own_ip():
    """Agent's own metadata IP must not trigger false-positive IOC matches."""
    alert = {
        "id": "alert-clean",
        "agent": {"id": "001", "name": "ubuntu-endpoint-01", "ip": "198.51.100.42"},
        "data": {"srcip": "192.168.64.50"},
        "full_log": "Accepted publickey for socadmin from 192.168.64.50",
    }
    obs = extract_observables(alert)
    assert "198.51.100.42" not in obs["ips"]
    assert "192.168.64.50" in obs["ips"]


def test_format_correlation_report_contains_summary_fields():
    """Ensure CLI output displays counts and matched indicators clearly."""
    alerts = json.loads(SYNTHETIC_ALERTS.read_text(encoding="utf-8"))
    bundle = load_synthetic_iocs(SYNTHETIC_IOCS)
    report = IOCCorrelator(bundle).correlate_alerts(alerts)
    rendered = format_correlation_report(report)

    assert "IOC CORRELATION REPORT" in rendered
    assert "198.51.100.42" in rendered
    assert "c2-test-indicator.example.invalid" in rendered
