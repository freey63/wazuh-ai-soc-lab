"""
Module 10: DataFrame & Display Helpers for the Streamlit SOC Dashboard.
"""

from typing import Dict, List
import pandas as pd

from dashboard.data_loader import SOCDashboardSnapshot


def build_alerts_dataframe(snapshot: SOCDashboardSnapshot) -> pd.DataFrame:
    """Build a flat DataFrame of alerts, severity, MITRE IDs, and IOC status."""
    matched_ids = snapshot.correlation_report.matched_alert_ids
    inv_by_id = {inv.alert_id: inv for inv in snapshot.investigations}
    rows: List[Dict[str, str]] = []

    for alert in snapshot.alerts:
        aid = str(alert.get("id", "unknown"))
        inv = inv_by_id.get(aid)
        rule = alert.get("rule", {})
        rows.append(
            {
                "Alert ID": aid,
                "Timestamp": str(alert.get("timestamp", "")),
                "Endpoint": str(alert.get("agent", {}).get("name", "unknown")),
                "Rule ID": str(rule.get("id", "")),
                "Severity": inv.severity_label if inv else "Low",
                "Description": str(rule.get("description", "")),
                "MITRE ATT&CK": ", ".join(inv.mitre_techniques) if inv else "",
                "IOC Match": "YES" if aid in matched_ids else "No",
            }
        )
    return pd.DataFrame(rows)


def build_endpoints_dataframe(snapshot: SOCDashboardSnapshot) -> pd.DataFrame:
    """Build a DataFrame summarizing connected Wazuh endpoints."""
    rows: List[Dict[str, str]] = []
    for ep in snapshot.endpoints:
        os_info = ep.get("os", {})
        rows.append(
            {
                "Agent ID": str(ep.get("id", "?")),
                "Hostname": str(ep.get("name", "?")),
                "OS": f"{os_info.get('name', 'unknown')} {os_info.get('version', '')}".strip(),
                "Status": str(ep.get("status", "unknown")).upper(),
                "Lab IP": str(ep.get("ip", "N/A")),
                "Last KeepAlive": str(ep.get("lastKeepAlive", "N/A")),
            }
        )
    return pd.DataFrame(rows)


def build_ioc_matches_dataframe(snapshot: SOCDashboardSnapshot) -> pd.DataFrame:
    """Build a DataFrame of correlated MISP IOC hits."""
    rows = [
        {
            "Alert ID": m.alert_id,
            "Endpoint": m.agent_name,
            "Rule ID": m.rule_id,
            "IOC Type": m.indicator_type.upper(),
            "Matched Indicator": m.matched_value,
            "MISP Event": f"#{m.misp_event_id}",
            "Category": m.misp_category,
            "Context": m.misp_comment,
        }
        for m in snapshot.correlation_report.matches
    ]
    return pd.DataFrame(rows)
