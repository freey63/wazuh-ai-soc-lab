# Module 8: MITRE ATT&CK Mapping Guide

## 1. What We Are Building & Why (SOC Analyst View)

**MITRE ATT&CK** is the universal vocabulary cybersecurity teams use to describe attacker behavior:
- **Tactics** = *Why* an attacker is doing something (e.g., *Credential Access*, *Execution*, *Privilege Escalation*, *Command and Control*).
- **Techniques** = *How* they do it (e.g., `T1110.001` Password Guessing, `T1059.001` PowerShell, `T1548.003` Sudo Abuse).

Our [`mitre_mapper/mapper.py`](../mitre_mapper/mapper.py) module enriches alerts using:
1. Explicit `<mitre><id>` tags from our Wazuh rules (`configs/wazuh_manager/local_rules.xml`),
2. Suricata signature IDs (`9000001` → `T1046` Network Service Discovery), and
3. Wazuh rule ID / rule group fallbacks (`syscheck` → `T1105`, `dns` → `T1071.004`).

Each mapped alert gets a **plain-English explanation** and **analyst focus checklist** so beginner Tier-1 analysts immediately understand what happened.

---

## 2. Verification & Expected Results

### A. Offline Unit Tests
```bash
.venv/bin/pytest tests/test_module8_mitre_unit.py -v
```

### B. Synthetic Demo Mapping
```bash
.venv/bin/python tests/verify_mitre_mapping.py --demo
```

### C. Live Wazuh Indexer Mapping
```bash
.venv/bin/python tests/verify_mitre_mapping.py
```
