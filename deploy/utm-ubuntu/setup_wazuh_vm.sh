#!/usr/bin/env bash
# ==============================================================================
# MODULE 1: WAZUH SIEM DEPLOYMENT SCRIPT FOR UBUNTU 24.04 LTS (UTM VM)
# ==============================================================================
# Tuned for a 4 GB RAM Ubuntu Server VM running on an 8 GB Intel Mac host.
# Installs: Wazuh Indexer + Wazuh Manager + Wazuh Dashboard (v4.9)
#
# USAGE (inside your Ubuntu VM, after reviewing this script):
#   chmod +x setup_wazuh_vm.sh
#   sudo ./setup_wazuh_vm.sh
# ==============================================================================

set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "[!] Please run as root or with sudo: sudo $0"
  exit 1
fi

WAZUH_VERSION="4.9"
WAZUH_WORK_DIR="/tmp/wazuh-install"

echo "============================================================"
echo "  AI-POWERED SOC LAB - MODULE 1: WAZUH SIEM VM INSTALLER"
echo "============================================================"

echo "[1/5] Updating OS packages and installing prerequisites..."
apt-get update -y
apt-get install -y curl tar gnupg apt-transport-https ufw

echo "[2/5] Downloading official Wazuh ${WAZUH_VERSION} installation assistant..."
mkdir -p "${WAZUH_WORK_DIR}"
cd "${WAZUH_WORK_DIR}"
curl -sO "https://packages.wazuh.com/${WAZUH_VERSION}/wazuh-install.sh"
chmod +x wazuh-install.sh

echo "[3/5] Running Wazuh all-in-one installer (Indexer, Manager, Dashboard)..."
echo "      NOTE: Passwords will be saved to ${WAZUH_WORK_DIR}/wazuh-install-files.tar"
./wazuh-install.sh -a

echo "[4/5] Tuning Wazuh Indexer JVM heap for 4 GB VM (-Xms512m -Xmx1024m)..."
mkdir -p /etc/wazuh-indexer/jvm.options.d
cat > /etc/wazuh-indexer/jvm.options.d/soc-lab-heap.options <<'EOF'
# Tuned for 4 GB RAM UTM VM on 8 GB Mac host
-Xms512m
-Xmx1024m
EOF
systemctl restart wazuh-indexer

echo "[5/5] Configuring UFW firewall rules for SOC lab ports..."
ufw allow 22/tcp comment "SSH management"
ufw allow 443/tcp comment "Wazuh Dashboard HTTPS"
ufw allow 1514/tcp comment "Wazuh Agent events"
ufw allow 1515/tcp comment "Wazuh Agent enrollment"
ufw allow 514/udp comment "Syslog / Suricata ingestion"
ufw allow 55000/tcp comment "Wazuh REST API"
ufw allow 9200/tcp comment "Wazuh Indexer API (lab host)"
ufw --force enable

echo "------------------------------------------------------------"
echo "[+] Service Status Check:"
systemctl is-active wazuh-indexer wazuh-manager wazuh-dashboard

echo "[+] Extracting generated dashboard/API credentials (keep private!):"
tar -O -xvf "${WAZUH_WORK_DIR}/wazuh-install-files.tar" wazuh-install-files/wazuh-passwords.txt || true
echo "============================================================"
echo "Next: Copy your VM IP ('ip -4 addr show') into your Mac .env"
echo "and run: .venv/bin/python tests/test_wazuh_api.py"
echo "============================================================"
