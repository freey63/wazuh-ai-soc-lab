"""
Module 9: AI-Assisted Investigation CLI Verification Script
============================================================
Runs human-in-the-loop AI triage over Wazuh alerts (or synthetic alerts in
'--demo' mode), displays plain-English explanations, incident summary, and
verifies that automatic remediation is never executed without human approval.
"""

import argparse
import json
from pathlib import Path
import sys
from dotenv import load_dotenv


REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from ai_assistant.investigator import (
    AISOCInvestigator,
    enforce_human_approval_gate,
    record_analyst_decision,
)
from threat_intel.misp_client import MISPClient, load_synthetic_iocs


SYNTHETIC_ALERTS = REPO_ROOT / "data" / "synthetic" / "wazuh_alerts_sample.json"
SYNTHETIC_IOCS = REPO_ROOT / "data" / "synthetic" / "misp_iocs_sample.json"


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify Module 9 AI SOC Investigator.")
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Run offline AI triage on synthetic alerts and IOCs.",
    )
    args = parser.parse_args()

    load_dotenv()
    if args.demo:
        alerts = json.loads(SYNTHETIC_ALERTS.read_text(encoding="utf-8"))
        bundle = load_synthetic_iocs(SYNTHETIC_IOCS)
        investigator = AISOCInvestigator(provider="mock", ioc_bundle=bundle)
    else:
        try:
            alerts = AISOCInvestigator.fetch_authorized_alerts(limit=50)
            bundle = MISPClient.from_env().fetch_all_indicators()
            investigator = AISOCInvestigator(ioc_bundle=bundle)
        except Exception as exc:
            print(f"[!] Live AI investigation fetch failed: {exc}")
            return 1

    summary = investigator.summarize_incident(alerts)
    sample_inv = investigator.explain_alert(alerts[1] if len(alerts) > 1 else alerts[0])

    print("=" * 78)
    print(f"AI-ASSISTED SOC INVESTIGATION (MODULE 9) - Provider: {investigator.active_provider}")
    print("=" * 78)
    print(f"Incident Title: {summary.incident_title}")
    print(f"Executive Summary:\n  {summary.executive_summary}")
    print("-" * 78)
    print(f"Sample Plain-English Alert Explanation [{sample_inv.alert_id}] ({sample_inv.severity_label}):")
    print(f"  {sample_inv.plain_english_explanation}")
    print("Recommended Investigation Steps:")
    for step in sample_inv.recommended_investigation_steps:
        print(f"  - {step}")
    print("-" * 78)
    print(f"Auto-Remediation Executed: {summary.auto_remediation_executed}")
    print(f"Human Approval Required:   {summary.requires_human_approval}")

    # Demonstrate human approval gate
    decision = record_analyst_decision(
        target_id=sample_inv.alert_id,
        proposed_action=sample_inv.proposed_containment_options[0],
        decision="APPROVED",
        analyst_name="SOC Analyst Tier-1",
        justification="Confirmed malicious MISP C2 domain in authorized lab simulation.",
    )
    enforce_human_approval_gate(decision)
    print(f"[+] Analyst Decision Recorded: {decision.decision} by {decision.analyst_name}")
    print("=" * 78)
    return 0


if __name__ == "__main__":
    sys.exit(main())
