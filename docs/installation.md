# Complete Installation Guide

Follow these steps to set up the **AI-Powered SOC Home Lab** on macOS (or Linux) safely without committing secrets.

---

## 1. Local Python & Repository Setup (Runs on Your Mac)

```bash
git clone https://github.com/<your-username>/wazuh-ai-soc-lab.git
cd wazuh-ai-soc-lab
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
```

Edit `.env` only locally—never commit `.env` to Git.

---

## 2. Run Offline Verification & Synthetic Demo Immediately

Without installing any VMs, Docker, or paid API keys, you can verify all 10 modules and launch the Streamlit dashboard:

```bash
pytest -v
streamlit run dashboard/app.py
```

---

## 3. Full Lab Infrastructure Deployment (Module by Module)

1. **Module 1 (Wazuh SIEM):** [`docs/module_1_wazuh_deployment.md`](module_1_wazuh_deployment.md) (UTM Ubuntu VM or Docker Compose)
2. **Module 2 (Windows & Linux Agents):** [`docs/module_2_endpoint_onboarding.md`](module_2_endpoint_onboarding.md)
3. **Module 3 (AWS Telemetry & Cost Guide):** [`docs/module_3_aws_integration.md`](module_3_aws_integration.md) & [`docs/aws-cost-guide.md`](aws-cost-guide.md)
4. **Module 4 (Custom Detection Rules):** [`docs/module_4_custom_detection_rules.md`](module_4_custom_detection_rules.md)
5. **Module 5 (Suricata IDS):** [`docs/module_5_suricata_ids.md`](module_5_suricata_ids.md)
6. **Module 6 (MISP Threat Intel):** [`docs/module_6_misp_integration.md`](module_6_misp_integration.md)
7. **Module 7 (IOC Correlation):** [`docs/module_7_ioc_correlation.md`](module_7_ioc_correlation.md)
8. **Module 8 (MITRE ATT&CK):** [`docs/module_8_mitre_attack.md`](module_8_mitre_attack.md)
9. **Module 9 (AI Investigation):** [`docs/module_9_ai_investigation.md`](module_9_ai_investigation.md)
10. **Module 10 (SOC Dashboard & Reporting):** [`docs/module_10_soc_dashboard.md`](module_10_soc_dashboard.md)
