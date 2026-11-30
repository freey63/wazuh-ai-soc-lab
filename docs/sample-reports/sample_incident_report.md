# SOC Incident Investigation Report

- **Organization:** Homelab Cyber Defense Center
- **Prepared By:** SOC Analyst Tier-1
- **Generated At:** 2026-11-29 08:55:26 UTC
- **Telemetry Mode:** Synthetic Demo Mode
- **Auto-Remediation Executed:** `False` *(Human-in-the-Loop Enforced)*

---

## 1. Executive Summary

**Incident Title:** Multi-Vector SOC Incident (6 High/Critical Alerts, 6 Confirmed IOC Hits)

Analyzed 8 Wazuh alerts across 3 endpoint(s) (ubuntu-endpoint-01, wazuh-siem, win-endpoint-01). Detected 6 High/Critical events and 6 MISP IOC matches spanning 8 MITRE ATT&CK techniques. No automated remediation was executed; analyst review and approval are required for any containment action.

### Key Metrics
| Metric | Value |
| :--- | :---: |
| Total Alerts Analyzed | 8 |
| Critical Severity Alerts | 4 |
| High Severity Alerts | 2 |
| Medium Severity Alerts | 1 |
| Low Severity Alerts | 1 |
| Active Monitored Endpoints | 3 / 3 |
| Confirmed MISP IOC Hits | 7 (IP: 3, Domain: 2, Hash: 2) |

---

## 2. Connected Endpoints Status

| Agent ID | Hostname | Operating System | Status | Lab IP |
| :--- | :--- | :--- | :--- | :--- |
| 000 | wazuh-siem | Ubuntu 24.04 | active | 127.0.0.1 |
| 001 | ubuntu-endpoint-01 | Ubuntu 24.04 | active | 192.168.64.11 |
| 002 | win-endpoint-01 | Microsoft Windows 11 Pro 10.0 | active | 192.168.64.12 |

---

## 3. Confirmed MISP IOC Correlation Hits

| Alert ID | Endpoint | Type | Matched Indicator | MISP Event |
| :--- | :--- | :--- | :--- | :--- |
| alert-001 | ubuntu-endpoint-01 | ip | `198.51.100.42` | #1001 (Network activity) |
| alert-002 | win-endpoint-01 | domain | `c2-test-indicator.example.invalid` | #1002 (Network activity) |
| alert-003 | win-endpoint-01 | hash | `000000000000000000000000000000000000000000000000000000000000dead` | #1004 (Payload delivery) |
| alert-003 | win-endpoint-01 | hash | `deadbeefdeadbeefdeadbeefdeadbeef` | #1004 (Payload delivery) |
| alert-004 | ubuntu-endpoint-01 | ip | `203.0.113.77` | #1002 (Network activity) |
| alert-005 | ubuntu-endpoint-01 | domain | `phish-sim.example.invalid` | #1003 (Payload delivery) |
| alert-007 | wazuh-siem | ip | `198.51.100.42` | #1001 (Network activity) |

---

## 4. MITRE ATT&CK Techniques Observed

| Technique ID & Name | Alert Count |
| :--- | :---: |
| T1078 - Valid Accounts | 2 |
| T1110.001 - Brute Force: Password Guessing | 1 |
| T1059.001 - Command and Scripting Interpreter: PowerShell | 1 |
| T1027 - Obfuscated Files or Information | 1 |
| T1105 - Ingress Tool Transfer | 1 |
| T1071.001 - Application Layer Protocol: Web Protocols | 1 |
| T1071.004 - Application Layer Protocol: DNS | 1 |
| T1548.003 - Abuse Elevation Control Mechanism: Sudo and Sudo Caching | 1 |

---

## 5. AI-Assisted Triage Findings & Recommended Steps

### [alert-001] ubuntu-endpoint-01 — Severity: **Critical**
- **Summary:** On host 'ubuntu-endpoint-01', Wazuh triggered Rule 100110 (Custom SOC: SSH brute-force attack detected (6+ failed logins in 60s from 198.51.100.42)). Multiple failed authentication attempts from the same source IP indicate automated password guessing against SSH or Windows login services. Threat Intel matched known MISP indicator(s): ip:198.51.100.42.
- **MITRE ATT&CK:** T1110.001 (Brute Force: Password Guessing)
- **Recommended Analyst Checks:**
  - Verify raw telemetry for alert 'alert-001' on endpoint 'ubuntu-endpoint-01' in Wazuh Dashboard.
  - Confirm failed vs. successful logins (Event 4624/4625 or sshd) and verify source IP reputation.
  - Cross-check matched MISP IOC(s) (ip:198.51.100.42) against proxy, DNS, and firewall logs.
  - Confirm with system owner whether activity was authorized before proposing containment.

### [alert-002] win-endpoint-01 — Severity: **Critical**
- **Summary:** On host 'win-endpoint-01', Wazuh triggered Rule 100120 (Custom SOC: Suspicious encoded or hidden PowerShell execution detected). PowerShell was invoked with suspicious flags (such as hidden windows, bypassed execution policy, or download commands) often used to run payloads. Threat Intel matched known MISP indicator(s): domain:c2-test-indicator.example.invalid.
- **MITRE ATT&CK:** T1059.001 (Command and Scripting Interpreter: PowerShell), T1027 (Obfuscated Files or Information)
- **Recommended Analyst Checks:**
  - Verify raw telemetry for alert 'alert-002' on endpoint 'win-endpoint-01' in Wazuh Dashboard.
  - Inspect full ScriptBlockText (Event ID 4104), parent process, and any contacted URLs.
  - Decode the Base64 or obfuscated payload safely in a read-only viewer before taking action.
  - Cross-check matched MISP IOC(s) (domain:c2-test-indicator.example.invalid) against proxy, DNS, and firewall logs.
  - Confirm with system owner whether activity was authorized before proposing containment.

### [alert-003] win-endpoint-01 — Severity: **High**
- **Summary:** On host 'win-endpoint-01', Wazuh triggered Rule 554 (File added to the system.). A file or secondary script appears to have been downloaded or dropped onto an endpoint from an external source. Threat Intel matched known MISP indicator(s): hash:000000000000000000000000000000000000000000000000000000000000dead, hash:deadbeefdeadbeefdeadbeefdeadbeef.
- **MITRE ATT&CK:** T1105 (Ingress Tool Transfer)
- **Recommended Analyst Checks:**
  - Verify raw telemetry for alert 'alert-003' on endpoint 'win-endpoint-01' in Wazuh Dashboard.
  - Verify file path, SHA-256 hash against MISP, and network connections around the file write.
  - Cross-check matched MISP IOC(s) (hash:000000000000000000000000000000000000000000000000000000000000dead, hash:deadbeefdeadbeefdeadbeefdeadbeef) against proxy, DNS, and firewall logs.
  - Confirm with system owner whether activity was authorized before proposing containment.

### [alert-004] ubuntu-endpoint-01 — Severity: **Critical**
- **Summary:** On host 'ubuntu-endpoint-01', Wazuh triggered Rule 86601 (Suricata: Alert - SOC-LAB Suspicious Outbound Connection to Test C2 Port). Suspicious outbound network traffic or C2-port communication was detected leaving an internal host. Threat Intel matched known MISP indicator(s): ip:203.0.113.77.
- **MITRE ATT&CK:** T1071.001 (Application Layer Protocol: Web Protocols)
- **Recommended Analyst Checks:**
  - Verify raw telemetry for alert 'alert-004' on endpoint 'ubuntu-endpoint-01' in Wazuh Dashboard.
  - Check destination IP/port in Suricata and MISP, plus which local process opened the socket.
  - Cross-check matched MISP IOC(s) (ip:203.0.113.77) against proxy, DNS, and firewall logs.
  - Confirm with system owner whether activity was authorized before proposing containment.

### [alert-005] ubuntu-endpoint-01 — Severity: **Medium**
- **Summary:** On host 'ubuntu-endpoint-01', Wazuh triggered Rule 86602 (Suricata: DNS query observed for external domain). An endpoint queried a suspicious or known-malicious domain via DNS, often the first step before downloading malware or beaconing to C2. Threat Intel matched known MISP indicator(s): domain:phish-sim.example.invalid.
- **MITRE ATT&CK:** T1071.004 (Application Layer Protocol: DNS)
- **Recommended Analyst Checks:**
  - Verify raw telemetry for alert 'alert-005' on endpoint 'ubuntu-endpoint-01' in Wazuh Dashboard.
  - Correlate the queried domain with MISP and inspect follow-up HTTP/TLS connections.
  - Cross-check matched MISP IOC(s) (domain:phish-sim.example.invalid) against proxy, DNS, and firewall logs.
  - Confirm with system owner whether activity was authorized before proposing containment.

### [alert-006] ubuntu-endpoint-01 — Severity: **High**
- **Summary:** On host 'ubuntu-endpoint-01', Wazuh triggered Rule 100130 (Custom SOC: Unauthorized sudo privilege escalation attempt on Linux host). A user attempted to run privileged commands via sudo or modify sudo group membership, potentially attempting unauthorized root escalation.
- **MITRE ATT&CK:** T1548.003 (Abuse Elevation Control Mechanism: Sudo and Sudo Caching)
- **Recommended Analyst Checks:**
  - Verify raw telemetry for alert 'alert-006' on endpoint 'ubuntu-endpoint-01' in Wazuh Dashboard.
  - Verify whether the user is authorized for sudo and inspect the exact COMMAND attempted.
  - Confirm with system owner whether activity was authorized before proposing containment.

### [alert-007] wazuh-siem — Severity: **Critical**
- **Summary:** On host 'wazuh-siem', Wazuh triggered Rule 100141 (Custom SOC: Unauthorized AWS console login or denied API access detected). Authentication activity targeted valid, root, or cloud console accounts; attackers frequently test or reuse credentials to blend in as legitimate users. Threat Intel matched known MISP indicator(s): ip:198.51.100.42.
- **MITRE ATT&CK:** T1078 (Valid Accounts)
- **Recommended Analyst Checks:**
  - Verify raw telemetry for alert 'alert-007' on endpoint 'wazuh-siem' in Wazuh Dashboard.
  - Check source IP, geolocation/ASN, MFA status, and unusual login timing.
  - Cross-check matched MISP IOC(s) (ip:198.51.100.42) against proxy, DNS, and firewall logs.
  - Confirm with system owner whether activity was authorized before proposing containment.

---

## 6. Human Analyst Approval Audit Log

- **APPROVED** (`alert-002`) by **SOC Analyst Tier-1** at 2026-11-29T08:55:26.203339+00:00: Block c2-test-indicator.example.invalid at DNS/firewall — *Justification:* Verified MISP C2 indicator during authorized lab simulation.
