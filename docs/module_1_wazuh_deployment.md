# Module 1: Wazuh SIEM Deployment Guide

## 1. What We Are Building & Why (SOC Analyst View)

In a Security Operations Center (SOC), analysts cannot monitor endpoints, cloud accounts, and network sensors one machine at a time. **Wazuh** is our open-source SIEM (Security Information and Event Management) platform that centralizes telemetry into three cooperating components:

1. **Wazuh Manager:** Receives logs from agents and syslog sources, runs decoders and detection rules, triggers alerts, and exposes the REST API on port `55000`.
2. **Wazuh Indexer (OpenSearch):** Stores and indexes parsed alerts so analysts and Python tools can search them fast (port `9200`).
3. **Wazuh Dashboard:** Web UI on HTTPS (`443`) for alert triage, compliance views, and agent health monitoring.

We support **two reproducible deployment paths**:
- **Path A (Primary on 8 GB Intel Mac):** Native installation inside an **Ubuntu 24.04 LTS UTM VM** (`4 GB RAM`).
- **Path B (Containerized Alternative):** Docker Compose stack (`deploy/docker-compose.wazuh.yml`).

---

## 2. Path A: Ubuntu 24.04 LTS VM in UTM (Recommended for 8 GB Intel Mac)

### Step 1: Create the VM in UTM
1. Download **Ubuntu Server 24.04 LTS (`amd64`)** from `https://ubuntu.com/download/server`.
2. Open **UTM** → **Create a New Virtual Machine** → **Virtualize** → **Linux**.
3. Assign **4096 MB RAM**, **2–4 CPU cores**, **40 GB disk**, and **Shared Network** (or **Bridged**).
4. During Ubuntu installation, enable **OpenSSH Server** and set hostname `wazuh-siem`.

### Step 2: Install Wazuh Stack Inside the VM
Copy `deploy/utm-ubuntu/setup_wazuh_vm.sh` to your VM (or review and run it after `scp`):

```bash
scp deploy/utm-ubuntu/setup_wazuh_vm.sh socadmin@<WAZUH_VM_IP>:~/
ssh socadmin@<WAZUH_VM_IP>
chmod +x setup_wazuh_vm.sh
sudo ./setup_wazuh_vm.sh
```

What this script does:
- Installs **Wazuh Indexer**, **Wazuh Manager**, and **Wazuh Dashboard** (`v4.9`).
- Caps Indexer JVM heap at `-Xms512m -Xmx1024m` (`/etc/wazuh-indexer/jvm.options.d/soc-lab-heap.options`) so a 4 GB VM runs smoothly without crashing.
- Opens required lab ports (`443`, `1514`, `1515`, `514/udp`, `55000`, `9200`) via `ufw`.

### Step 3: Apply Centralized Log Collection Config
Back up the default manager config on the VM and copy our lab-tuned `configs/wazuh_manager/ossec.conf`:

```bash
sudo cp /var/ossec/etc/ossec.conf /var/ossec/etc/ossec.conf.bak
# Copy configs/wazuh_manager/ossec.conf -> /var/ossec/etc/ossec.conf, then:
sudo /var/ossec/bin/wazuh-control info
sudo systemctl restart wazuh-manager
```

---

## 3. Path B: Docker Compose Deployment (Alternative)

### Step 1: Generate TLS Certificates
`deploy/generate-certs.sh` creates a Root CA and SAN certificates for `wazuh.indexer`, `filebeat`, and `wazuh.dashboard` with Subject DN `OU=SOC,O=WazuhLab,C=US`:

```bash
chmod +x deploy/generate-certs.sh
./deploy/generate-certs.sh
```

> **Configuration Note:** `deploy/config/indexer/wazuh-indexer.yml` must match `CN=admin,OU=SOC,O=WazuhLab,C=US` and `CN=wazuh.indexer,OU=SOC,O=WazuhLab,C=US` in `admin_dn` and `nodes_dn`.

### Step 2: Configure `.env` & Launch
```bash
cp .env.example .env
# Edit .env with your lab passwords (never commit .env!)
docker compose -f deploy/docker-compose.wazuh.yml up -d
docker ps --filter "name=wazuh"
```

---

## 4. Centralized Log Collection Explained (`configs/wazuh_manager/ossec.conf`)

Our central configuration enables three ingestion channels:
1. **Agent Events (`1514/tcp`):** Encrypted channel where Windows and Linux Wazuh agents stream authentication, process, and system logs.
2. **Agent Enrollment (`1515/tcp`):** Automated registration service (`authd`) for onboarding Module 2 endpoints.
3. **Syslog Receiver (`514/udp`):** Accepts syslog telemetry from network sensors and lab devices.

---

## 5. Verification & Expected Results

### A. Unit & Config Verification (Runs Offline on Mac)
```bash
.venv/bin/pytest tests/test_module1_wazuh_unit.py -v
```

### B. Live Wazuh API Verification
Update `WAZUH_API_HOST` and `WAZUH_API_PASSWORD` in your local `.env`, then run:

```bash
.venv/bin/python tests/test_wazuh_api.py
```

Expected output when connected to your running Wazuh Manager:
```text
============================================================
🔍 WAZUH SIEM REST API HEALTH CHECK (MODULE 1)
============================================================
[+] Wazuh Manager Node Status:
    - Name:        wazuh.manager
    - Version:     v4.9.0
    - Max Agents:  100000

[+] Wazuh Agent Summary:
    - Total Agents:  1
    - Active Agents: 1
✅ HEALTH CHECK PASSED: Wazuh Manager REST API is operational!
============================================================
```

### C. Dashboard Verification & Portfolio Screenshots
1. Open `https://<WAZUH_VM_IP>` (or `https://localhost` for Docker) and sign in with your lab `admin` credentials.
2. Capture **sanitized screenshots** (blur/redact any real LAN IPs or passwords) and save them in `assets/screenshots/`:
   - `01_wazuh_dashboard_home.png` — Wazuh Dashboard main overview
   - `02_wazuh_api_health_check.png` — Terminal output of `tests/test_wazuh_api.py`
