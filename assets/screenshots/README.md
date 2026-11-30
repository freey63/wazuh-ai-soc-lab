# Sanitized Screenshots Guide

Store sanitized screenshots of your running lab in this directory (`assets/screenshots/`) and reference them in `README.md`.

## Recommended Screenshots to Capture
1. `01_wazuh_dashboard_home.png` — Wazuh Dashboard main overview after Module 1 setup.
2. `02_wazuh_endpoints_active.png` — Active `ubuntu-endpoint-01` and `win-endpoint-01` agents (Module 2).
3. `03_custom_rules_and_suricata_alerts.png` — Custom Wazuh rules & Suricata alerts in Threat Hunting (Modules 4–5).
4. `04_streamlit_soc_dashboard.png` — Streamlit SOC Overview, IOC Matches, and MITRE ATT&CK tabs (Module 10).
5. `05_ai_human_approval_workflow.png` — AI Investigation tab showing human approval gate (Modules 9–10).

## Mandatory Sanitization Rules Before Committing Screenshots
- Blur or redact **real home/public IP addresses**, **email addresses**, **AWS Account IDs**, and **any API tokens/passwords**.
- Never commit raw terminal captures that print `.env` values.
