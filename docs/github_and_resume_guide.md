# GitHub Upload, Sanitization & Resume Guide

This guide helps you publish this project safely to GitHub and present it effectively to HR recruiters and SOC hiring managers.

---

## 1. Pre-Push DevSecOps Checklist (Never Upload Secrets!)

Before running `git add` or `git push`, always verify that sensitive files are ignored:

```bash
git status
```

Confirm these are **NOT** listed in `git status`:
- `.env` (your real passwords and API keys)
- `deploy/certs/` (`*.pem`, `*.key` private keys)
- `.venv/` (local Python packages)

To double-check for accidental secrets in tracked files:
```bash
git grep -n "sk-" || true
git grep -n "AKIA" || true
```

---

## 2. How to Commit & Push Cleanly to GitHub

1. Create a new public repository on GitHub named **`wazuh-ai-soc-lab`** (do **not** initialize with a README, since we already created one).
2. Stage, commit, and push from your project root:

```bash
git add .
git status   # Double-check NO .env or .pem/.key files appear!
git commit -m "feat(module-1): initialize SOC lab repo and Wazuh SIEM deployment"
git branch -M main
git remote add origin https://github.com/<your-username>/wazuh-ai-soc-lab.git
git push -u origin main
```

*(Tip: Commit after each completed module so interviewers see real incremental engineering history instead of one giant upload.)*

---

## 3. Screenshot Sanitization Checklist

When capturing screenshots for `assets/screenshots/`:
- Blur or redact any real home public IP addresses, personal email addresses, AWS Account IDs, or API tokens.
- Keep synthetic lab hostnames/IPs (`172.28.0.x` or `192.168.x.x`) clearly labeled as lab-only.

---

## 4. Resume Bullet Points (Update Metrics as You Complete Modules)

Use these ATS-friendly bullet points on your resume under **Projects**:

**AI-Powered SOC Home Lab (Wazuh, Python, Suricata, MISP, AWS, Streamlit)** | *GitHub Link*
- **SIEM & Log Ingestion:** Deployed and tuned a multi-tier **Wazuh 4.9 SIEM** (Manager, Indexer, Dashboard) on Ubuntu Linux (`4 GB` resource-constrained host), configuring encrypted agent telemetry (`1514/1515`) and centralized syslog ingestion (`514/udp`).
- **Detection Engineering (Module 4–5):** *(Add after completion)* Authored custom Wazuh XML detection rules mapped to **MITRE ATT&CK** (`T1110`, `T1059.001`, `T1548`) and integrated **Suricata IDS** (`eve.json`) to detect brute-force, suspicious PowerShell, privilege escalation, and lab network scans.
- **Threat Intel & AI Triage (Module 6–10):** *(Add after completion)* Built Python REST API pipelines correlating Wazuh alerts with **MISP IOCs** (IPs, domains, hashes), a **human-in-the-loop AI triage assistant**, and a **Streamlit SOC dashboard** generating structured incident reports.

---

## 5. How to Explain This Project in an HR / Tier-1 SOC Interview

Keep a 60-second pitch ready:
> *"I built an end-to-end SOC home lab centered on Wazuh SIEM to practice real Tier-1/Tier-2 analyst workflows. I deployed the Wazuh Manager, Indexer, and Dashboard, onboarded Windows, Linux, Suricata network telemetry, and AWS logs, wrote custom detection rules mapped to MITRE ATT&CK, and built Python automation to correlate alerts against MISP threat intelligence. To speed up triage safely, I added an AI investigation assistant in Streamlit that summarizes incidents and recommends next steps—while strictly requiring human analyst approval before any remediation."*
