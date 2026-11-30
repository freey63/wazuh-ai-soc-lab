# Module 6: MISP Threat Intelligence Integration Guide

## 1. What We Are Building & Why (SOC Analyst View)

A SIEM tells you *what* happened on your systems; **Threat Intelligence (TI)** tells you *who* or *what* is known to be malicious worldwide. **MISP (Malware Information Sharing Platform)** is the industry-standard open-source threat intelligence platform used by SOC teams to store and share **Indicators of Compromise (IOCs)**:
- **Malicious IPs** (`ip-src`, `ip-dst`, `ip-src|port`) — known scanners, botnets, or C2 servers.
- **Malicious Domains** (`domain`, `hostname`) — phishing or C2 callback domains.
- **File Hashes** (`md5`, `sha1`, `sha256`) — known malware payload fingerprints.

---

## 2. Secure API Authentication Design

Our Python client ([`threat_intel/misp_client.py`](../threat_intel/misp_client.py)) enforces strict DevSecOps practices:
1. Reads `MISP_URL`, `MISP_API_KEY`, and `MISP_VERIFY_SSL` exclusively from `.env` (never committed to Git).
2. Refuses startup if `MISP_API_KEY` is missing or left as `YOUR_MISP_AUTH_KEY_HERE`.
3. Redacts the token in `__repr__()` so keys never appear in debug logs or tracebacks.
4. Saves normalized IOCs to `threat_intel/cache/misp_iocs_cache.json`, which is already ignored by `.gitignore`.

---

## 3. Configuring MISP

1. Deploy MISP using [`deploy/misp/docker-compose.misp.yml`](../deploy/misp/docker-compose.misp.yml) on a Docker host/VM (recommended `>= 3 GB` RAM; on an 8 GB Mac, run MISP only during sync or use the synthetic feed for local testing).
2. In the MISP Web UI, go to **Global Actions → My Profile → Auth Keys → Add authentication key**.
3. Copy the generated key into your local `.env`:
   ```env
   MISP_URL=https://localhost:8443
   MISP_API_KEY=<your-generated-misp-auth-key>
   MISP_VERIFY_SSL=false
   ```

---

## 4. Verification & Expected Results

### A. Offline Unit Tests
```bash
.venv/bin/pytest tests/test_module6_misp_unit.py -v
```

### B. Synthetic Demo Mode (No Live MISP Required)
```bash
.venv/bin/python tests/verify_misp.py --demo
```

### C. Live MISP Retrieval
```bash
.venv/bin/python tests/verify_misp.py
```
