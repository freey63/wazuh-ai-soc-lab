# Module 5: Suricata IDS Integration Guide

## 1. What We Are Building & Why (SOC Analyst View)

Endpoint agents (Module 2) tell you what happened *inside* a computer (logons, commands, files). **Suricata IDS** adds **Network Intrusion Detection (NIDS)**—inspecting packets on the wire to catch port scans, suspicious DNS queries, malicious HTTP user-agents, and outbound command-and-control (C2) connections—even before an attacker logs in!

Suricata outputs structured JSON logs to `/var/log/suricata/eve.json`. Wazuh includes built-in Suricata decoders and rules (`86600`–`86604`) that automatically parse `eve.json` into searchable SIEM alerts.

---

## 2. Architecture Options on an 8 GB Mac Lab

- **Option 1 (Simplest on 8 GB Mac):** Install Suricata directly on **`ubuntu-endpoint-01`** (or on `wazuh-siem` VM). If installed on `ubuntu-endpoint-01`, merge [`configs/suricata/wazuh_suricata_localfile.xml`](../configs/suricata/wazuh_suricata_localfile.xml) into `/var/ossec/etc/ossec.conf` on that endpoint so the Wazuh agent streams `eve.json` to the Wazuh Manager.
- **Option 2 (Manager Host Monitoring):** `configs/wazuh_manager/ossec.conf` already monitors `/var/log/suricata/eve.json` directly if Suricata runs on the `wazuh-siem` VM.

---

## 3. Installation Steps (Authorized Lab VM Only)

```bash
scp -r configs/suricata socadmin@<LINUX_LAB_VM_IP>:~/
ssh socadmin@<LINUX_LAB_VM_IP>
cd ~/suricata
chmod +x install_suricata.sh
sudo ./install_suricata.sh
```

Custom lab signatures installed in `/etc/suricata/rules/local-soc-lab.rules`:
- `9000001`: TCP SYN port scan threshold (`15` SYNs in `10s`)
- `9000002`: Automated HTTP scanner User-Agent (`Nmap`)
- `9000003`: Outbound connection to common test C2 ports (`4444`, `1337`)
- `9000004`: ICMP ping sweep threshold (`10` echo requests in `10s`)

---

## 4. Safe Authorized Testing & Expected Results

> **Ethics & Authorization Rule:** Only run `nmap` or `curl` tests against **your own lab VM IP** inside your private UTM network.

### Live Lab Verification (Against Your Own VM)
1. From your Mac or second lab VM, run a quick SYN/connect scan against your own lab VM's IP:
   ```bash
   nmap -p 20-30 <YOUR_SURICATA_VM_IP>
   ```
2. Verify Suricata logged the alert locally:
   ```bash
   sudo tail -n 10 /var/log/suricata/fast.log
   ```
3. Verify Wazuh ingested `eve.json` and raised Rule `86601` (*Suricata: Alert*) in Wazuh Dashboard → **Threat Hunting** (filter `data.alert.signature_id: 9000001`).

### Offline Verification (Runs on Your Mac)
```bash
.venv/bin/pytest tests/test_module5_suricata_unit.py -v
.venv/bin/python tests/verify_suricata.py --demo
```
