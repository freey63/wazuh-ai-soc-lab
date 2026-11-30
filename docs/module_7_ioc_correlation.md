# Module 7: IOC Correlation Guide (Wazuh Alerts × MISP)

## 1. What We Are Building & Why (SOC Analyst View)

A Tier-1 SOC analyst sees hundreds of alerts daily. **IOC Correlation** separates noise from confirmed threats by automatically cross-referencing fields inside Wazuh alerts against known malicious indicators retrieved from MISP:
- **IPs:** SSH attacker `srcip`, Suricata `dest_ip`, AWS `sourceIPAddress`.
- **Domains:** Suricata DNS `rrname`, URLs inside PowerShell `scriptBlockText`.
- **File Hashes:** Wazuh File Integrity Monitoring (`syscheck.sha256_after`, `syscheck.md5_after`) and endpoint process hashes.

Notice a subtle engineering detail in [`threat_intel/ioc_correlator.py`](../threat_intel/ioc_correlator.py): `extract_observables()` intentionally skips `agent.ip` so the protected endpoint's own IP metadata doesn't create false-positive matches when inspecting telemetry fields.

---

## 2. Verification & Expected Results

### A. Offline Unit Tests
```bash
.venv/bin/pytest tests/test_module7_correlation_unit.py -v
```

### B. Synthetic Demo Correlation
```bash
.venv/bin/python tests/verify_ioc_correlation.py --demo
```

Expected output shows 8 alerts scanned, with IP, domain, and hash hits identified across SSH, PowerShell, FIM, Suricata, and AWS telemetry (while benign/non-IOC alerts remain unmatched).

### C. Live Correlation (Wazuh Indexer + MISP)
```bash
.venv/bin/python tests/verify_ioc_correlation.py
```
