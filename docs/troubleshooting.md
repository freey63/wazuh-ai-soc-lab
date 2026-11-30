# Troubleshooting & Engineering Lessons Learned

Recording real problems and fixes demonstrates genuine hands-on debugging to SOC hiring managers.

---

## Issue 1: Wazuh Indexer Fails OpenSearch Security Initialization (Cert DN Mismatch)
- **Symptom:** `wazuh-indexer` logs `AuthenticationException` or fails to initialize the security index during first startup.
- **Root Cause:** `deploy/generate-certs.sh` issued certificates with Subject `/C=US/O=WazuhLab/OU=SOC/CN=...`, while `deploy/config/indexer/wazuh-indexer.yml` originally listed `OU=Wazuh,O=Wazuh,L=California,C=US` in `admin_dn` and `nodes_dn`.
- **Verification:** Checked certificate RFC2253 subject via `openssl x509 -in deploy/certs/admin.pem -noout -subject -nameopt RFC2253`.
- **Fix:** Updated `admin_dn` and `nodes_dn` in `deploy/config/indexer/wazuh-indexer.yml` to `"CN=admin,OU=SOC,O=WazuhLab,C=US"` and `"CN=wazuh.indexer,OU=SOC,O=WazuhLab,C=US"`.

---

## Issue 2: Hardcoded Credential in `opensearch_dashboards.yml`
- **Symptom:** Static password stored inside a tracked configuration file.
- **Fix:** Replaced plaintext credentials in `deploy/config/dashboard/opensearch_dashboards.yml` with `${INDEXER_USERNAME}` and `${INDEXER_PASSWORD}` passed from `.env` via Docker Compose.

---

## Issue 3: Running Wazuh on an 8 GB RAM Intel Mac (`x86_64`)
- **Symptom:** Default Wazuh Indexer JVM heap settings can exhaust memory on an 8 GB Mac, causing OOM kills or heavy macOS swap.
- **Fix:**
  - Chose a dedicated **Ubuntu 24.04 LTS UTM VM** (`4 GB` RAM) to eliminate Docker Desktop background overhead.
  - Tuned Wazuh Indexer JVM heap to `-Xms512m -Xmx1024m` (`/etc/wazuh-indexer/jvm.options.d/soc-lab-heap.options`).
  - Planned endpoint testing sequentially rather than running Wazuh + Ubuntu + Windows simultaneously at full RAM.

---

## Issue 4: UTM Bridged Networking Fails to Obtain DHCP IP on Wi-Fi
- **Symptom:** Ubuntu VM boots without an IPv4 address when UTM Network Mode is set to `Bridged` over some home Wi-Fi routers.
- **Fix:** Switch the UTM VM Network Mode to **Shared Network**, reboot the VM, and verify connectivity with `ip -4 addr show`.
