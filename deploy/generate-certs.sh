#!/usr/bin/env bash
# ==============================================================================
# WAZUH SOC LAB - AUTOMATED CERTIFICATE GENERATOR (DEVSECOPS)
# ==============================================================================
# Generates Root CA and node certificates with Subject Alternative Names (SAN)
# for Wazuh Indexer, Filebeat (Manager), and Wazuh Dashboard.
# ==============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CERTS_DIR="${SCRIPT_DIR}/certs"
mkdir -p "${CERTS_DIR}"
cd "${CERTS_DIR}"

echo "[*] Initializing Wazuh Lab PKI in ${CERTS_DIR}..."

# 1. Generate Root CA
echo "[+] Generating Root CA..."
openssl req -x509 -new -nodes -newkey rsa:2048 -keyout root-ca.key -out root-ca.pem -days 3650 \
  -subj "/C=US/O=WazuhLab/OU=SOC/CN=Wazuh-Lab-RootCA"

# Helper function to generate signed cert with SAN
generate_node_cert() {
  local NODE_NAME="$1"
  local CN="$2"
  local SANS="$3"

  echo "[+] Generating certificate for ${NODE_NAME} (CN: ${CN})..."

  openssl genrsa -out "${NODE_NAME}-key.pem" 2048

  cat > "${NODE_NAME}.ext" <<EOF
authorityKeyIdentifier=keyid,issuer
basicConstraints=CA:FALSE
keyUsage = digitalSignature, nonRepudiation, keyEncipherment, dataEncipherment
subjectAltName = ${SANS}
EOF

  openssl req -new -key "${NODE_NAME}-key.pem" -out "${NODE_NAME}.csr" \
    -subj "/C=US/O=WazuhLab/OU=SOC/CN=${CN}"

  openssl x509 -req -in "${NODE_NAME}.csr" -CA root-ca.pem -CAkey root-ca.key -CAcreateserial \
    -out "${NODE_NAME}.pem" -days 1825 -extfile "${NODE_NAME}.ext"

  rm -f "${NODE_NAME}.csr" "${NODE_NAME}.ext"
  chmod 600 "${NODE_NAME}-key.pem"
  chmod 644 "${NODE_NAME}.pem"
}

# 2. Admin Cert (For securityadmin script in Indexer)
generate_node_cert "admin" "admin" "DNS:admin,IP:127.0.0.1"

# 3. Wazuh Indexer Cert
generate_node_cert "wazuh.indexer" "wazuh.indexer" "DNS:wazuh.indexer,IP:172.28.0.2,IP:127.0.0.1,DNS:localhost"

# 4. Filebeat / Manager Cert
generate_node_cert "filebeat" "wazuh.manager" "DNS:wazuh.manager,IP:172.28.0.3,IP:127.0.0.1,DNS:localhost"

# 5. Wazuh Dashboard Cert
generate_node_cert "wazuh.dashboard" "wazuh.dashboard" "DNS:wazuh.dashboard,IP:172.28.0.4,IP:127.0.0.1,DNS:localhost"

chmod 600 root-ca.key
chmod 644 root-ca.pem

echo "[✓] All certificates successfully generated with valid SANs in ${CERTS_DIR}"
ls -la "${CERTS_DIR}"
