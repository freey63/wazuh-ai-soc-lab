"""
Module 10: SOC Dashboard Data Loader & Aggregator
================================================
Loads telemetry from either sanitized synthetic datasets (for public demos)
or live Wazuh + MISP APIs (via .env), computing KPIs for Streamlit.
"""

from collections import Counter
from dataclasses import dataclass
import json
from pathlib import Path
from typing import Any, Dict, List, Optional
from dotenv import load_dotenv
import os

from ai_assistant.investigator import (
    AISOCInvestigator,
    AlertInvestigation,
    IncidentSummary,
    severity_from_rule_level,
)
from mitre_mapper.mapper import MitreMapper, MitreSummary
from tests.test_wazuh_api import WazuhAPIClient
from tests.verify_agents import SYNTHETIC_AGENTS, fetch_agents
from threat_intel.ioc_correlator import (
    CorrelationReport,
    IOCCorrelator,
    fetch_wazuh_alerts_from_indexer,
)
from threat_intel.misp_client import MISPClient, load_synthetic_iocs


REPO_ROOT = Path(__file__).resolve().parent.parent
SYNTHETIC_ALERTS = REPO_ROOT / "data" / "synthetic" / "wazuh_alerts_sample.json"
SYNTHETIC_IOCS = REPO_ROOT / "data" / "synthetic" / "misp_iocs_sample.json"


@dataclass
class SOCDashboardSnapshot:
    """Unified telemetry snapshot rendered by the Streamlit SOC Dashboard."""

    mode: str
    alerts: List[Dict[str, Any]]
    endpoints: List[Dict[str, Any]]
    severity_counts: Dict[str, int]
    correlation_report: CorrelationReport
    mitre_summary: MitreSummary
    investigations: List[AlertInvestigation]
    incident_summary: IncidentSummary


def compute_severity_counts(
    alerts: List[Dict[str, Any]], matched_alert_ids: set
) -> Dict[str, int]:
    """Compute Critical/High/Medium/Low counts across alerts."""
    counts = Counter({"Critical": 0, "High": 0, "Medium": 0, "Low": 0})
    for alert in alerts:
        level = int(alert.get("rule", {}).get("level", 0))
        has_ioc = str(alert.get("id", "")) in matched_alert_ids
        label = severity_from_rule_level(level, has_ioc_match=has_ioc)
        counts[label] += 1
    return dict(counts)


def load_soc_dashboard_data(
    demo: bool = True, llm_provider: Optional[str] = None
) -> SOCDashboardSnapshot:
    """Load alerts, endpoints, MISP IOCs, MITRE mapping, and AI triage data."""
    load_dotenv()

    if demo:
        alerts = json.loads(SYNTHETIC_ALERTS.read_text(encoding="utf-8"))
        bundle = load_synthetic_iocs(SYNTHETIC_IOCS)
        endpoints = SYNTHETIC_AGENTS
        mode_label = "Synthetic Demo Mode"
        provider = llm_provider or "mock"
    else:
        alerts = fetch_wazuh_alerts_from_indexer(size=100)
        bundle = MISPClient.from_env().fetch_all_indicators()
        host = os.getenv("WAZUH_API_HOST", "localhost")
        port = int(os.getenv("WAZUH_API_PORT", 55000))
        user = os.getenv("WAZUH_API_USER", "wazuh-wui")
        password = os.getenv("WAZUH_API_PASSWORD", "")
        client = WazuhAPIClient(f"https://{host}:{port}", user, password)
        endpoints = fetch_agents(client) if client.authenticate() else []
        mode_label = "Live Wazuh + MISP"
        provider = llm_provider or os.getenv("LLM_PROVIDER", "mock")

    correlation_report = IOCCorrelator(bundle).correlate_alerts(alerts)
    mitre_summary = MitreMapper().map_alerts(alerts)
    investigator = AISOCInvestigator(provider=provider, ioc_bundle=bundle)
    investigations = [investigator.explain_alert(a) for a in alerts]
    incident_summary = investigator.summarize_incident(alerts)
    severity_counts = compute_severity_counts(
        alerts, correlation_report.matched_alert_ids
    )

    return SOCDashboardSnapshot(
        mode=mode_label,
        alerts=alerts,
        endpoints=endpoints,
        severity_counts=severity_counts,
        correlation_report=correlation_report,
        mitre_summary=mitre_summary,
        investigations=investigations,
        incident_summary=incident_summary,
    )
