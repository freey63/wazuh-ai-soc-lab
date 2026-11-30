# Project Demonstration Guide (For Recruiters & Live Interviews)

Use this 5-minute walkthrough to demonstrate the project cleanly using **sanitized synthetic telemetry** (safe for public screensharing and GitHub).

---

## Step 1: Verify All Automated Security & Detection Tests
```bash
.venv/bin/pytest -v
```
*Talking point:* Every module—from `ossec.conf` XML ingestion, AWS IAM least-privilege auditing, custom Wazuh rules, Suricata signatures, MISP token redaction, IOC correlation, MITRE mapping, to the AI human-approval safety gate—is verified by automated tests.

---

## Step 2: Run CLI Pipeline Demos
1. **Endpoint Coverage Check (Module 2):**
   ```bash
   .venv/bin/python tests/verify_agents.py --demo
   ```
2. **Custom Rule Simulation (Module 4):**
   ```bash
   .venv/bin/python tests/verify_custom_rules.py --demo
   ```
3. **MISP IOC Correlation (Modules 6–7):**
   ```bash
   .venv/bin/python tests/verify_ioc_correlation.py --demo
   ```
4. **MITRE ATT&CK & AI Triage (Modules 8–9):**
   ```bash
   .venv/bin/python tests/verify_ai_investigator.py --demo
   ```

---

## Step 3: Launch the Streamlit SOC Dashboard (Module 10)
```bash
.venv/bin/streamlit run dashboard/app.py
```
1. Keep **Synthetic Demo Mode** selected in the sidebar.
2. Walk through **Alerts & Severity** → **Connected Endpoints** → **IOC Matches (MISP)** → **MITRE ATT&CK**.
3. Open **AI Investigation (Human Approval)**: select `alert-002` (PowerShell download cradle contacting `c2-test-indicator.example.invalid`), show the plain-English explanation, and record an explicit **APPROVED** analyst decision.
4. Open **Incident Reports** and download the Markdown/JSON incident report (matching [`docs/sample-reports/sample_incident_report.md`](sample-reports/sample_incident_report.md)).
