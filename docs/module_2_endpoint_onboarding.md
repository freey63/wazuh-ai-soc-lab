# Module 2: Endpoint Onboarding Guide (Linux & Windows)

## 1. What We Are Building & Why (SOC Analyst View)

A SIEM without endpoints is blind. Most real-world intrusions start on a user workstation or server—so a SOC needs **Host-Based Intrusion Detection (HIDS)** telemetry from both Linux and Windows:

- **Linux (`ubuntu-endpoint-01`):**
  - `/var/log/auth.log`: Records SSH logins, failed passwords, `sudo` privilege escalation, and PAM errors.
  - `/var/log/syslog`: Tracks system daemons, kernel warnings, and service restarts.
  - **File Integrity Monitoring (`<syscheck>`):** Alerts when sensitive files in `/etc`, `/usr/bin`, or `/usr/sbin` change.
- **Windows (`win-endpoint-01`):**
  - **Security (`eventchannel`):** Captures logon success (`4624`), failed logons (`4625`), admin privilege assignment (`4672`), and new user creation (`4720`).
  - **System & Application:** Captures new Windows service installations (`7045`) and crashes.
  - **PowerShell Operational (`4104`):** Records full PowerShell script blocks—essential for detecting encoded or obfuscated attacker scripts in Module 4.

---

## 2. Memory Management Tip on an 8 GB Mac (UTM)

Running Wazuh SIEM + Ubuntu Endpoint + Windows Endpoint simultaneously on an 8 GB Mac will exceed physical RAM. Instead:
1. Keep your **`wazuh-siem` VM** running at **3.5–4 GB RAM**.
2. Onboard and test **`ubuntu-endpoint-01`** (`1 GB` RAM in UTM) first, then power it down.
3. Onboard and test **`win-endpoint-01`** (`2.5–3 GB` RAM in UTM) next.
*(Because Wazuh retains agent history, both enrolled agents remain visible in Wazuh Dashboard and `/agents`.)*

---

## 3. Onboarding the Linux Endpoint (`ubuntu-endpoint-01`)

Inside your authorized Ubuntu VM:

```bash
scp -r configs/endpoints/linux socadmin@<LINUX_VM_IP>:~/
ssh socadmin@<LINUX_VM_IP>
cd ~/linux
export WAZUH_MANAGER_IP="<YOUR_WAZUH_VM_IP>"
export WAZUH_AGENT_NAME="ubuntu-endpoint-01"
chmod +x install_linux_agent.sh
sudo -E ./install_linux_agent.sh
```

### Safe Telemetry Test (Authorized Lab VM Only)
Generate a harmless authentication failure on your own VM to verify `/var/log/auth.log` flows to Wazuh:
```bash
ssh invaliduser@127.0.0.1
```
Inside Wazuh Dashboard → **Threat Hunting** / **Security Events**, look for `sshd: authentication failed` from `ubuntu-endpoint-01`.

---

## 4. Onboarding the Windows Endpoint (`win-endpoint-01`)

Copy `configs/endpoints/windows/` onto your authorized Windows VM, open **PowerShell as Administrator**, and run:

```powershell
cd C:\path\to\windows
.\install_windows_agent.ps1 -WazuhManagerIP "<YOUR_WAZUH_VM_IP>" -AgentName "win-endpoint-01"
```

### Safe Telemetry Test (Authorized Lab VM Only)
Run a benign PowerShell test command to confirm Event ID `4104` is captured:
```powershell
Write-Output "SOC-Lab-PowerShell-Telemetry-Test"
```
Then attempt one failed local logon (or `runas /user:invaliduser cmd`) to trigger Event ID `4625`.

---

## 5. Verification & Expected Results

### A. Offline Unit & Config Tests
```bash
.venv/bin/pytest tests/test_module2_endpoints_unit.py -v
```

### B. Synthetic Demo Check (No Live VMs Needed)
```bash
.venv/bin/python tests/verify_agents.py --demo
```

### C. Live Endpoint Connectivity Check
```bash
.venv/bin/python tests/verify_agents.py
```

Expected output:
```text
========================================================================
WAZUH ENDPOINT ONBOARDING CHECK (MODULE 2) - LIVE WAZUH API
========================================================================
ID    NAME                   OS                       STATUS       IP
------------------------------------------------------------------------
000   wazuh-siem             Ubuntu 24.04             active       127.0.0.1
001   ubuntu-endpoint-01     Ubuntu 24.04             active       192.168.64.11
002   win-endpoint-01        Microsoft Windows 11 Pro active       192.168.64.12
------------------------------------------------------------------------
Active Windows Agents: ['win-endpoint-01']
Active Linux Agents:   ['ubuntu-endpoint-01']
[PASS] Both Windows and Linux endpoints are active and reporting!
========================================================================
```

### Sanitized Screenshots to Capture (`assets/screenshots/`)
- `03_wazuh_endpoints_active.png` — Wazuh Dashboard **Endpoints** tab showing both `ubuntu-endpoint-01` and `win-endpoint-01` as `Active` (with real host IPs redacted).
