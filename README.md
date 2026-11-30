# AI-Powered SOC Home Lab Using Wazuh

![Python](https://img.shields.io/badge/Python-3.9%2B-blue?logo=python&logoColor=white)
![SIEM](https://img.shields.io/badge/SIEM-Wazuh%204.9-005571)
![IDS](https://img.shields.io/badge/NIDS-Suricata-orange)
![Threat Intel](https://img.shields.io/badge/Threat%20Intel-MISP-purple)
![Framework](https://img.shields.io/badge/Framework-MITRE%20ATT%26CK-red)
![Dashboard](https://img.shields.io/badge/Dashboard-Streamlit-FF4B4B?logo=streamlit&logoColor=white)
![Security](https://img.shields.io/badge/DevSecOps-Zero%20Secrets%20in%20Git-brightgreen)

An end-to-end **Security Operations Center (SOC) Home Lab** demonstrating centralized log collection, Windows/Linux endpoint telemetry, AWS cloud security monitoring, custom Wazuh detection rules, Suricata network intrusion detection, MISP threat intelligence correlation, MITRE ATT&CK mapping, **human-in-the-loop AI incident triage**, and a **Streamlit SOC Dashboard & Incident Report Generator**.

> **Safety & Ethics Notice:** All rules, network probes, and AI triage workflows are built strictly for **authorized, self-owned lab systems** and **sanitized synthetic demonstration datasets**. Zero credentials, private keys, or real production data are committed to this repository.

---

## Why This Project Matters (SOC Analyst & Engineering Value)

- **End-to-End SOC Pipeline:** Connects Host Telemetry (HIDS), Network Alerts (NIDS), Cloud Audit Logs (AWS), Threat Intelligence (MISP), and ATT&CK Frameworks into one investigation workflow.
- **Detection Engineering:** Custom Wazuh XML rules (`local_rules.xml`) and custom Suricata signatures (`local-soc-lab.rules`) tested against benign and attack log fixtures.
- **DevSecOps Hygiene:** Environment-variable secret loading, read-only least-privilege AWS IAM policy auditing, `.gitignore` enforcement, and automated `pytest` coverage across all 10 modules.
- **Safe AI Architecture:** AI explains alerts and summarizes incidents in plain English—while **strictly blocking automatic remediation** unless a human analyst records explicit approval.
- **Zero-Friction Recruiter Demo:** Includes **Synthetic Demo Mode** so anyone cloning this repo can run `pytest` and launch the Streamlit SOC Dashboard in under 2 minutes without needing VMs.

---

## Architecture Overview

```text
+-----------------------------------------------------------------------------------+
|                            TELEMETRY & DATA SOURCES                               |
|                                                                                   |
|  [Windows Endpoint]       [Ubuntu Linux Endpoint]        [AWS Cloud Account]      |
|  - Wazuh Agent            - Wazuh Agent                  - CloudTrail             |
|  - Security/PS 4104 Logs  - Auth / Syslog                - GuardDuty              |
|                           - Suricata IDS (eve.json)      - VPC Flow Logs          |
+------------+------------------------+-----------------------------+---------------+
             |                        |                             |
             v                        v                             v
+-----------------------------------------------------------------------------------+
|                        CENTRAL SIEM LAYER (Wazuh Stack)                           |
|                                                                                   |
|   Wazuh Manager (Decoders + Custom Rules + MITRE Mapping)  --->  Wazuh Indexer    |
|                                  |                                     |          |
|                                  v                                     v          |
|                         Wazuh REST API (:55000)              Wazuh Dashboard      |
+----------------------------------+------------------------------------------------+
                                   |
                                   v  (Authorized Read-Only API + .env Secrets)
+-----------------------------------------------------------------------------------+
|                   PYTHON SOC AUTOMATION & INTELLIGENCE LAYER                      |
|                                                                                   |
|  [MISP Threat Intel] ---> [IOC Correlator] <--- [MITRE ATT&CK Mapper]             |
|  (IPs, Domains, Hashes)          |                                                |
|                                  v                                                |
|                    [AI Investigation Assistant (Human-in-the-Loop)]               |
|                    - Plain-English explanation & recommended triage steps         |
|                    - Never auto-remediates; enforces explicit human approval      |
|                                  |                                                |
|                                  v                                                |
|                    [Streamlit SOC Dashboard & Report Generator]                   |
+-----------------------------------------------------------------------------------+
```

Detailed architecture & trust boundaries: [`docs/architecture.md`](docs/architecture.md)

---

## All 10 Modules Implemented & Verified

| Module | Component | Status | Documentation |
| :--- | :--- | :--- | :--- |
| **Module 1** | Wazuh SIEM Deployment (Manager, Indexer, Dashboard) | Built & Unit-Tested | [`docs/module_1_wazuh_deployment.md`](docs/module_1_wazuh_deployment.md) |
| **Module 2** | Endpoint Onboarding (Windows & Linux Agents) | Built & Unit-Tested | [`docs/module_2_endpoint_onboarding.md`](docs/module_2_endpoint_onboarding.md) |
| **Module 3** | AWS Integration (CloudTrail, GuardDuty, VPC Flow, IAM) | Built & Unit-Tested | [`docs/module_3_aws_integration.md`](docs/module_3_aws_integration.md) |
| **Module 4** | Custom Detection Rules (Brute-Force, PowerShell, PrivEsc) | Built & Unit-Tested | [`docs/module_4_custom_detection_rules.md`](docs/module_4_custom_detection_rules.md) |
| **Module 5** | Suricata IDS Integration (`eve.json` → Wazuh) | Built & Unit-Tested | [`docs/module_5_suricata_ids.md`](docs/module_5_suricata_ids.md) |
| **Module 6** | MISP Threat Intelligence Integration (IPs, Domains, Hashes) | Built & Unit-Tested | [`docs/module_6_misp_integration.md`](docs/module_6_misp_integration.md) |
| **Module 7** | Automated IOC Correlation Engine | Built & Unit-Tested | [`docs/module_7_ioc_correlation.md`](docs/module_7_ioc_correlation.md) |
| **Module 8** | MITRE ATT&CK Technique Mapping & Explanations | Built & Unit-Tested | [`docs/module_8_mitre_attack.md`](docs/module_8_mitre_attack.md) |
| **Module 9** | AI-Assisted Investigation (Human-in-the-Loop) | Built & Unit-Tested | [`docs/module_9_ai_investigation.md`](docs/module_9_ai_investigation.md) |
| **Module 10** | Streamlit SOC Dashboard & Incident Report Generator | Built & Unit-Tested | [`docs/module_10_soc_dashboard.md`](docs/module_10_soc_dashboard.md) |

---

## 2-Minute Quick Start (Synthetic Demo Mode)

```bash
git clone https://github.com/<your-username>/wazuh-ai-soc-lab.git
cd wazuh-ai-soc-lab
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# 1. Run all automated unit, security-audit, and rule-simulation tests
pytest -v

# 2. Launch the interactive Streamlit SOC Dashboard
streamlit run dashboard/app.py
```

---

## Documentation & Portfolio Artifacts

- **Full Installation Guide:** [`docs/installation.md`](docs/installation.md)
- **Recruiter / Live Demo Guide:** [`docs/demo-guide.md`](docs/demo-guide.md)
- **System Architecture:** [`docs/architecture.md`](docs/architecture.md)
- **Custom Wazuh Rules:** [`configs/wazuh_manager/local_rules.xml`](configs/wazuh_manager/local_rules.xml)
- **Sample Investigation Report:** [`docs/sample-reports/sample_incident_report.md`](docs/sample-reports/sample_incident_report.md)
- **AWS Cost Control Guide:** [`docs/aws-cost-guide.md`](docs/aws-cost-guide.md)
- **Troubleshooting Log:** [`docs/troubleshooting.md`](docs/troubleshooting.md)
- **GitHub & Resume Guide:** [`docs/github_and_resume_guide.md`](docs/github_and_resume_guide.md)
- **Screenshot Sanitization Guide:** [`assets/screenshots/README.md`](assets/screenshots/README.md)
