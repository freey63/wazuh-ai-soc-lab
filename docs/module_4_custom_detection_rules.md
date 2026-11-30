# Module 4: Custom Detection Rules Guide

## 1. What We Are Building & Why (SOC Analyst View)

Default SIEM rules catch generic events, but **Detection Engineering** means tuning custom rules for the threats your organization cares about most. In [`configs/wazuh_manager/local_rules.xml`](../configs/wazuh_manager/local_rules.xml), we authored custom Wazuh rules (`100110`–`100141`, inside Wazuh's `100000+` custom rule space) mapped directly to **MITRE ATT&CK**:

| Rule ID | Category | Severity | What It Detects | MITRE ATT&CK |
| :--- | :--- | :---: | :--- | :--- |
| `100110` | Brute-Force | `10` | 6+ SSH auth failures (`5716`) from same IP in 60s | `T1110.001` |
| `100111` | Brute-Force | `10` | 6+ Windows Event `4625` failures (`60122`) in 60s | `T1110.001` |
| `100120` | Suspicious PowerShell | `12` | Encoded/hidden PowerShell (`-EncodedCommand`, `-WindowStyle Hidden`, `-ExecutionPolicy Bypass`) | `T1059.001`, `T1027` |
| `100121` | Suspicious PowerShell | `12` | Download cradles / `IEX` / `Net.WebClient` / `DownloadString` | `T1059.001`, `T1105` |
| `100130` | Privilege Escalation | `10` | Linux `user NOT in sudoers` or `sudo` auth failure | `T1548.003` |
| `100131` | Privilege Escalation | `12` | Suspicious `usermod -aG sudo` or SUID `chmod u+s` | `T1548.001`, `T1548.003` |
| `100132` | Privilege Escalation | `11` | Windows Event `4728`/`4732`/`4756` privileged group add | `T1098` |
| `100140` | Unauthorized Access | `10` | SSH `Invalid user` or `Failed password for root` | `T1078`, `T1110` |
| `100141` | Unauthorized Access | `10` | AWS `ConsoleLogin: Failure` or `AccessDenied` | `T1078` |

---

## 2. Deploying & Testing Rules Safely on Wazuh Manager

1. Back up `/var/ossec/etc/rules/local_rules.xml` on your Wazuh VM before updating it:
   ```bash
   sudo cp /var/ossec/etc/rules/local_rules.xml /var/ossec/etc/rules/local_rules.xml.bak
   ```
2. Copy `configs/wazuh_manager/local_rules.xml` to `/var/ossec/etc/rules/local_rules.xml` and verify XML compilation with `wazuh-logtest`:
   ```bash
   sudo /var/ossec/bin/wazuh-logtest
   ```
3. Paste a test log (from your own lab VM, e.g. an SSH invalid-user log line) into `wazuh-logtest` to confirm Phase 3 outputs the matching custom rule ID, then restart:
   ```bash
   sudo systemctl restart wazuh-manager
   ```

### Harmless Lab Verification Tests (Authorized VMs Only)
- **SSH Brute-Force / Unauthorized Access:** Attempt 6 failed SSH logins to a dummy user `invalid_lab_user` on your own Ubuntu endpoint VM.
- **Suspicious PowerShell (Benign Payload):** On your Windows VM, encode `"Write-Output 'SOC-Lab-Test'"` in Base64 and run:
  ```powershell
  powershell.exe -NoProfile -EncodedCommand VwByAGkAdABlAC0ATwB1AHQAcAB1AHQAIAAiAFMATwBDAC0ATABhAGIALQBUAGUAcwB0ACIA
  ```
- **Linux `sudo` Escalation Alert:** Log in as a non-sudo test user on your Ubuntu VM and run `sudo id` once (triggers `user NOT in sudoers`).

---

## 3. Offline Verification & Expected Results

```bash
.venv/bin/pytest tests/test_module4_rules_unit.py -v
.venv/bin/python tests/verify_custom_rules.py --demo
```

Expected output shows `Structure & MITRE Audit: PASS` and all 8 synthetic test cases matching their expected rules (with the benign PowerShell test returning `rule=None`).
