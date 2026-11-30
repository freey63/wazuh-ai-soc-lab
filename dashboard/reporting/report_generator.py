"""
Module 10: SOC Incident Report Generator (Markdown & JSON)
===========================================================
Exports structured Tier-1/Tier-2 incident investigation reports including
severity metrics, connected endpoints, MISP IOC hits, MITRE ATT&CK techniques,
AI summaries, and human analyst approval audit records.
"""

from datetime import datetime, timezone
import json
from typing import List, Optional

from ai_assistant.investigator import HumanDecisionRecord
from dashboard.data_loader import SOCDashboardSnapshot


def generate_markdown_report(
    snapshot: SOCDashboardSnapshot,
    organization: str = "Homelab Cyber Defense Center",
    analyst_name: str = "SOC Analyst Tier-1",
    decisions: Optional[List[HumanDecisionRecord]] = None,
) -> str:
    """Render a portfolio-grade Markdown incident investigation report."""
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    decisions = decisions or []
    summary = snapshot.incident_summary
    ioc_counts = snapshot.correlation_report.counts_by_type()
    active_endpoints = [
        e for e in snapshot.endpoints if str(e.get("status", "")).lower() == "active"
    ]

    lines = [
        "# SOC Incident Investigation Report",
        "",
        f"- **Organization:** {organization}",
        f"- **Prepared By:** {analyst_name}",
        f"- **Generated At:** {generated_at}",
        f"- **Telemetry Mode:** {snapshot.mode}",
        f"- **Auto-Remediation Executed:** `{summary.auto_remediation_executed}` *(Human-in-the-Loop Enforced)*",
        "",
        "---",
        "",
        "## 1. Executive Summary",
        "",
        f"**Incident Title:** {summary.incident_title}",
        "",
        summary.executive_summary,
        "",
        "### Key Metrics",
        "| Metric | Value |",
        "| :--- | :---: |",
        f"| Total Alerts Analyzed | {len(snapshot.alerts)} |",
        f"| Critical Severity Alerts | {snapshot.severity_counts.get('Critical', 0)} |",
        f"| High Severity Alerts | {snapshot.severity_counts.get('High', 0)} |",
        f"| Medium Severity Alerts | {snapshot.severity_counts.get('Medium', 0)} |",
        f"| Low Severity Alerts | {snapshot.severity_counts.get('Low', 0)} |",
        f"| Active Monitored Endpoints | {len(active_endpoints)} / {len(snapshot.endpoints)} |",
        f"| Confirmed MISP IOC Hits | {len(snapshot.correlation_report.matches)} (IP: {ioc_counts['ip']}, Domain: {ioc_counts['domain']}, Hash: {ioc_counts['hash']}) |",
        "",
        "---",
        "",
        "## 2. Connected Endpoints Status",
        "",
        "| Agent ID | Hostname | Operating System | Status | Lab IP |",
        "| :--- | :--- | :--- | :--- | :--- |",
    ]

    for ep in snapshot.endpoints:
        os_info = ep.get("os", {})
        os_name = f"{os_info.get('name', 'unknown')} {os_info.get('version', '')}".strip()
        lines.append(
            f"| {ep.get('id', '?')} | {ep.get('name', '?')} | {os_name} | "
            f"{ep.get('status', '?')} | {ep.get('ip', 'N/A')} |"
        )

    lines.extend(
        [
            "",
            "---",
            "",
            "## 3. Confirmed MISP IOC Correlation Hits",
            "",
            "| Alert ID | Endpoint | Type | Matched Indicator | MISP Event |",
            "| :--- | :--- | :--- | :--- | :--- |",
        ]
    )

    if snapshot.correlation_report.matches:
        for m in snapshot.correlation_report.matches:
            lines.append(
                f"| {m.alert_id} | {m.agent_name} | {m.indicator_type} | "
                f"`{m.matched_value}` | #{m.misp_event_id} ({m.misp_category}) |"
            )
    else:
        lines.append("| - | - | - | No IOC matches observed | - |")

    lines.extend(
        [
            "",
            "---",
            "",
            "## 4. MITRE ATT&CK Techniques Observed",
            "",
            "| Technique ID & Name | Alert Count |",
            "| :--- | :---: |",
        ]
    )
    for tech, count in snapshot.mitre_summary.technique_counts.items():
        lines.append(f"| {tech} | {count} |")

    lines.extend(
        [
            "",
            "---",
            "",
            "## 5. AI-Assisted Triage Findings & Recommended Steps",
            "",
        ]
    )
    for inv in snapshot.investigations:
        if inv.severity_label in ("Critical", "High") or inv.ioc_matches:
            lines.append(f"### [{inv.alert_id}] {inv.agent_name} — Severity: **{inv.severity_label}**")
            lines.append(f"- **Summary:** {inv.plain_english_explanation}")
            lines.append(f"- **MITRE ATT&CK:** {', '.join(inv.mitre_techniques) or 'None'}")
            lines.append("- **Recommended Analyst Checks:**")
            for step in inv.recommended_investigation_steps:
                lines.append(f"  - {step}")
            lines.append("")

    lines.extend(
        [
            "---",
            "",
            "## 6. Human Analyst Approval Audit Log",
            "",
        ]
    )
    if decisions:
        for d in decisions:
            lines.append(
                f"- **{d.decision}** (`{d.alert_or_incident_id}`) by **{d.analyst_name}** "
                f"at {d.recorded_at}: {d.proposed_action} — *Justification:* {d.justification}"
            )
    else:
        lines.append("- Pending analyst review and explicit approval before any containment action.")

    return "\n".join(lines) + "\n"


def generate_json_report(
    snapshot: SOCDashboardSnapshot,
    organization: str = "Homelab Cyber Defense Center",
    analyst_name: str = "SOC Analyst Tier-1",
    decisions: Optional[List[HumanDecisionRecord]] = None,
) -> str:
    """Serialize incident investigation report into structured JSON."""
    decisions = decisions or []
    payload = {
        "organization": organization,
        "analyst_name": analyst_name,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "mode": snapshot.mode,
        "severity_counts": snapshot.severity_counts,
        "endpoints": snapshot.endpoints,
        "ioc_correlation": snapshot.correlation_report.to_dict(),
        "mitre_techniques": snapshot.mitre_summary.technique_counts,
        "incident_summary": snapshot.incident_summary.to_dict(),
        "investigations": [i.to_dict() for i in snapshot.investigations],
        "human_decisions": [
            {
                "target": d.alert_or_incident_id,
                "action": d.proposed_action,
                "decision": d.decision,
                "analyst": d.analyst_name,
                "justification": d.justification,
                "recorded_at": d.recorded_at,
            }
            for d in decisions
        ],
    }
    return json.dumps(payload, indent=2)
