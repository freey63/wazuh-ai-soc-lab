"""
Module 10: AI-Powered SOC Analyst Dashboard (Streamlit)
=======================================================
Run locally:
    streamlit run dashboard/app.py
"""

import os
from pathlib import Path
import sys
import pandas as pd
import streamlit as st


REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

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


st.set_page_config(
    page_title="AI-Powered SOC Dashboard | Wazuh Lab",
    page_icon="🛡️",
    layout="wide",
)

if "analyst_decisions" not in st.session_state:
    st.session_state["analyst_decisions"] = []

st.title("🛡️ AI-Powered SOC Operations Dashboard")
st.caption(
    "Centralized Wazuh SIEM + Suricata IDS + MISP Threat Intel + MITRE ATT&CK + "
    "Human-in-the-Loop AI Triage"
)

with st.sidebar:
    st.header("SOC Controls")
    data_mode = st.radio(
        "Telemetry Source",
        options=["Synthetic Demo Mode", "Live Wazuh + MISP"],
        index=0,
        help="Use Synthetic Demo Mode for safe public demos without running VMs.",
    )
    llm_provider = st.selectbox(
        "AI Triage Provider",
        options=["mock", "openai", "gemini"],
        index=0,
    )
    analyst_name = st.text_input(
        "Analyst Name",
        value=os.getenv("ANALYST_NAME", "SOC Analyst Tier-1"),
    )
    org_name = st.text_input(
        "SOC Organization",
        value=os.getenv("SOC_ORGANIZATION_NAME", "Homelab Cyber Defense Center"),
    )

use_demo = data_mode == "Synthetic Demo Mode"

try:
    snapshot = load_soc_dashboard_data(demo=use_demo, llm_provider=llm_provider)
except Exception as exc:
    st.error(
        f"Could not connect to live Wazuh/MISP services ({exc}). "
        "Switch to 'Synthetic Demo Mode' in the sidebar or verify your .env credentials."
    )
    st.stop()

# Top KPI Row
col1, col2, col3, col4, col5 = st.columns(5)
active_eps = sum(
    1 for ep in snapshot.endpoints if str(ep.get("status", "")).lower() == "active"
)
high_crit = snapshot.severity_counts.get("Critical", 0) + snapshot.severity_counts.get("High", 0)

col1.metric("Total Alerts", len(snapshot.alerts))
col2.metric("Critical / High", high_crit)
col3.metric("Connected Endpoints", f"{active_eps} / {len(snapshot.endpoints)}")
col4.metric("MISP IOC Matches", len(snapshot.correlation_report.matches))
col5.metric("MITRE Techniques", len(snapshot.mitre_summary.technique_counts))

tab_overview, tab_endpoints, tab_iocs, tab_mitre, tab_ai, tab_reports = st.tabs(
    [
        "📊 Alerts & Severity",
        "💻 Connected Endpoints",
        "🎯 IOC Matches (MISP)",
        "🧭 MITRE ATT&CK",
        "🤖 AI Investigation (Human Approval)",
        "📄 Incident Reports",
    ]
)

with tab_overview:
    st.subheader("Alert Severity Distribution")
    sev_df = pd.DataFrame(
        {
            "Severity": ["Critical", "High", "Medium", "Low"],
            "Count": [
                snapshot.severity_counts.get("Critical", 0),
                snapshot.severity_counts.get("High", 0),
                snapshot.severity_counts.get("Medium", 0),
                snapshot.severity_counts.get("Low", 0),
            ],
        }
    ).set_index("Severity")
    st.bar_chart(sev_df)

    st.subheader("Recent Security Alerts")
    alerts_df = build_alerts_dataframe(snapshot)
    sev_filter = st.multiselect(
        "Filter by Severity",
        options=["Critical", "High", "Medium", "Low"],
        default=["Critical", "High", "Medium", "Low"],
    )
    filtered_df = alerts_df[alerts_df["Severity"].isin(sev_filter)]
    st.dataframe(filtered_df, use_container_width=True, hide_index=True)

with tab_endpoints:
    st.subheader("Monitored Wazuh Endpoints")
    st.dataframe(build_endpoints_dataframe(snapshot), use_container_width=True, hide_index=True)

with tab_iocs:
    st.subheader("Wazuh Alerts Correlated Against MISP Threat Intelligence")
    ioc_df = build_ioc_matches_dataframe(snapshot)
    if ioc_df.empty:
        st.info("No MISP IOC matches found in the current alert batch.")
    else:
        st.dataframe(ioc_df, use_container_width=True, hide_index=True)

with tab_mitre:
    st.subheader("Detected MITRE ATT&CK Techniques")
    if snapshot.mitre_summary.technique_counts:
        mitre_df = pd.DataFrame(
            [
                {"Technique": k, "Alerts": v}
                for k, v in snapshot.mitre_summary.technique_counts.items()
            ]
        ).set_index("Technique")
        st.bar_chart(mitre_df)

    st.subheader("Plain-English Technique Explanations")
    for enriched in snapshot.mitre_summary.enriched_alerts:
        for m in enriched.get("mitre_enriched", []):
            with st.expander(
                f"[{enriched.get('id')}] {m['technique_id']} — {m['name']} ({m['tactic']})"
            ):
                st.write(f"**Endpoint:** `{enriched.get('agent', {}).get('name', 'unknown')}`")
                st.write(f"**What happened:** {m['plain_explanation']}")
                st.write(f"**Analyst Focus:** {m['analyst_focus']}")

with tab_ai:
    st.subheader("AI Incident Briefing & Human-in-the-Loop Triage")
    st.success(
        "Safety Policy Active: Automatic remediation is DISABLED. "
        "All containment decisions require explicit human approval."
    )
    st.markdown(f"**{snapshot.incident_summary.incident_title}**")
    st.write(snapshot.incident_summary.executive_summary)

    alert_ids = [inv.alert_id for inv in snapshot.investigations]
    selected_id = st.selectbox("Select Alert to Investigate", options=alert_ids)
    selected_inv = next(i for i in snapshot.investigations if i.alert_id == selected_id)

    st.markdown(f"**Severity:** `{selected_inv.severity_label}` | **Endpoint:** `{selected_inv.agent_name}`")
    st.info(selected_inv.plain_english_explanation)
    st.markdown("**Recommended Read-Only Investigation Steps:**")
    for step in selected_inv.recommended_investigation_steps:
        st.markdown(f"- {step}")

    st.markdown("**Human Analyst Approval Decision:**")
    proposed_action = st.selectbox(
        "Proposed Action", options=selected_inv.proposed_containment_options
    )
    decision_choice = st.radio("Decision", options=["APPROVED", "REJECTED"], horizontal=True)
    justification = st.text_input(
        "Analyst Justification (Required for Audit Trail)",
        placeholder="e.g. Confirmed C2 domain match in MISP during authorized lab exercise.",
    )
    if st.button("Record Human Decision"):
        try:
            rec = record_analyst_decision(
                target_id=selected_inv.alert_id,
                proposed_action=proposed_action,
                decision=decision_choice,
                analyst_name=analyst_name,
                justification=justification,
            )
            st.session_state["analyst_decisions"].append(rec)
            st.success(f"Recorded {rec.decision} for {rec.alert_or_incident_id} by {rec.analyst_name}.")
        except ValueError as err:
            st.warning(str(err))

    if st.session_state["analyst_decisions"]:
        st.markdown("**Session Audit Decisions:**")
        for rec in st.session_state["analyst_decisions"]:
            st.write(
                f"- `{rec.decision}` | `{rec.alert_or_incident_id}` | "
                f"{rec.analyst_name} | {rec.justification}"
            )

with tab_reports:
    st.subheader("Generate & Export SOC Incident Report")
    decisions = st.session_state["analyst_decisions"]
    md_report = generate_markdown_report(
        snapshot, organization=org_name, analyst_name=analyst_name, decisions=decisions
    )
    json_report = generate_json_report(
        snapshot, organization=org_name, analyst_name=analyst_name, decisions=decisions
    )

    dl1, dl2 = st.columns(2)
    dl1.download_button(
        label="⬇️ Download Markdown Report (.md)",
        data=md_report,
        file_name="soc_incident_report.md",
        mime="text/markdown",
    )
    dl2.download_button(
        label="⬇️ Download JSON Report (.json)",
        data=json_report,
        file_name="soc_incident_report.json",
        mime="application/json",
    )
    st.markdown("### Report Preview")
    st.markdown(md_report)
