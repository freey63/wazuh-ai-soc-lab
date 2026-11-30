# Module 10: SOC Dashboard & Incident Reporting Guide

## 1. What We Are Building & Why (SOC Analyst View)

In a real SOC, raw logs live in the SIEM, threat indicators live in MISP, and analysts need a **single operational view** to triage alerts, track endpoints, correlate IOCs, review MITRE ATT&CK coverage, and generate executive-ready **Incident Reports**.

Our Streamlit portal ([`dashboard/app.py`](../dashboard/app.py)) unifies Modules 1–9 into one interactive UI with two modes:
1. **Synthetic Demo Mode (Default):** Runs out of the box on any machine with zero VMs or API keys—ideal for GitHub reviewers and technical interviews.
2. **Live Wazuh + MISP Mode:** Connects to your running Wazuh Manager/Indexer and MISP server via `.env`.

---

## 2. Launching the Dashboard

```bash
.venv/bin/streamlit run dashboard/app.py
```

Open `http://localhost:8501` in your browser to inspect:
- **Total Alerts & Severity Distribution** (`Critical`, `High`, `Medium`, `Low`)
- **Connected Endpoints** (Windows & Linux Wazuh agents)
- **MISP IOC Matches** (IPs, domains, file hashes)
- **MITRE ATT&CK Techniques** (charts + plain-English explanations)
- **AI Investigation & Human Approval Gate** (never auto-remediates)
- **1-Click Incident Report Export** (`.md` and `.json`)

---

## 3. Verification

```bash
.venv/bin/pytest tests/test_module10_dashboard_unit.py -v
```
