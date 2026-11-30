#!/usr/bin/env bash
# ==============================================================================
# MODULE 5: SURICATA IDS INSTALLER FOR UBUNTU 24.04 LTS (AUTHORIZED LAB VM)
# ==============================================================================
# Installs Suricata, pulls Emerging Threats Open rules via suricata-update,
# installs custom SOC lab signatures, validates with 'suricata -T', and
# enables the service so Wazuh ingests /var/log/suricata/eve.json.
# ==============================================================================

set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "[!] Run as root or with sudo: sudo $0"
  exit 1
fi

IFACE="${SURICATA_IFACE:-$(ip route show default | awk '/default/ {print $5; exit}')}"
IFACE="${IFACE:-eth0}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo "============================================================"
echo "  MODULE 5: INSTALLING SURICATA IDS ON INTERFACE: ${IFACE}"
echo "============================================================"

echo "[1/5] Installing Suricata and rule updater..."
apt-get update -y
apt-get install -y suricata suricata-update jq

echo "[2/5] Updating Emerging Threats Open ruleset..."
suricata-update

echo "[3/5] Backing up suricata.yaml and applying SOC lab config..."
if [[ -f /etc/suricata/suricata.yaml ]]; then
  cp /etc/suricata/suricata.yaml "/etc/suricata/suricata.yaml.bak.$(date +%Y%m%d%H%M%S)"
fi

mkdir -p /etc/suricata/rules
if [[ -f "${SCRIPT_DIR}/local-soc-lab.rules" ]]; then
  cp "${SCRIPT_DIR}/local-soc-lab.rules" /etc/suricata/rules/local-soc-lab.rules
fi

if [[ -f "${SCRIPT_DIR}/suricata.yaml" ]]; then
  sed "s/interface: eth0/interface: ${IFACE}/g" "${SCRIPT_DIR}/suricata.yaml" > /etc/suricata/suricata.yaml
fi

echo "[4/5] Testing Suricata configuration syntax (suricata -T)..."
suricata -T -c /etc/suricata/suricata.yaml -v

echo "[5/5] Enabling and starting suricata service..."
systemctl enable suricata
systemctl restart suricata
systemctl --no-pager status suricata || true

echo "============================================================"
echo "[+] Suricata active! Alerts write to /var/log/suricata/eve.json"
echo "    Ensure Wazuh ossec.conf includes /var/log/suricata/eve.json"
echo "    and restart wazuh-manager or wazuh-agent."
echo "============================================================"
