# System Architecture Documentation

## 1. Design Goals

This SOC home lab is engineered around four real-world architectural principles:
1. **Defense-in-Depth Telemetry:** Combine host-based logs (HIDS via Wazuh agents), network packet alerts (NIDS via Suricata), and cloud control-plane logs (AWS CloudTrail/GuardDuty/VPC Flow Logs).
2. **Resource Efficiency:** Tuned to operate on an **8 GB RAM macOS host** (`x86_64`) by capping Wazuh Indexer JVM heap (`-Xms512m -Xmx1024m`) and supporting modular UTM VM execution.
3. **DevSecOps Credential Hygiene:** Zero hardcoded secrets in Git; all API tokens and passwords load via `python-dotenv` from `.env`, with `.gitignore` blocking `.env`, `*.pem`, `*.key`, and generated certificates.
4. **Human-in-the-Loop AI Safety:** The Python AI assistant only reads alerts and produces triage explanations and recommended investigation steps—it never executes automated containment or firewall blocks without explicit analyst approval.

---

## 2. Data Flow Pipeline

```mermaid
flowchart LR
    WIN["Windows Endpoint (Wazuh Agent)"] -->|TCP 1514 TLS| WM["Wazuh Manager"]
    LIN["Ubuntu Endpoint (Wazuh Agent)"] -->|TCP 1514 TLS| WM
    SUR["Suricata IDS (eve.json)"] -->|Syslog / Localfile| WM
    AWS["AWS (CloudTrail, GuardDuty, VPC Flow)"] -->|Least-Privilege IAM| WM

    WM -->|Parsed Alerts| WI["Wazuh Indexer (OpenSearch :9200)"]
    WI --> WD["Wazuh Dashboard (:443)"]
    WM -->|REST API :55000| PY["Python SOC Layer"]

    MISP["MISP Threat Intel"] -->|API Key| CORR["IOC Correlator"]
    PY --> CORR
    CORR --> MITRE["MITRE ATT&CK Mapper"]
    MITRE --> AI["AI Triage Assistant (Human Approval Required)"]
    AI --> ST["Streamlit SOC Dashboard & Incident Reports"]
```

---

## 3. Network Ports & Trust Boundaries

| Port / Protocol | Service | Purpose | Exposure Scope |
| :--- | :--- | :--- | :--- |
| `443/tcp` | Wazuh Dashboard | Analyst web console over HTTPS | Lab host only |
| `1514/tcp` | Wazuh Manager | Encrypted agent event stream | Lab endpoints only |
| `1515/tcp` | Wazuh Authd | Automated agent enrollment | Lab endpoints only |
| `514/udp` | Wazuh Syslog | Suricata & network device syslog | Lab subnet (`172.28.0.0/16`, `127.0.0.1`) |
| `55000/tcp` | Wazuh REST API | JWT-authenticated Python queries | Lab host only |
| `9200/tcp` | Wazuh Indexer | OpenSearch alert query endpoint | Lab host only |
| `8501/tcp` | Streamlit App | Custom SOC dashboard & reporting | Localhost (`127.0.0.1` / lab) |
