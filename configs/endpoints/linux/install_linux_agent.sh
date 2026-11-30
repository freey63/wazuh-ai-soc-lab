#!/usr/bin/env bash
# ==============================================================================
# MODULE 2: LINUX WAZUH AGENT ONBOARDING SCRIPT (Ubuntu 22.04 / 24.04)
# ==============================================================================
# Installs Wazuh Agent 4.9.0, backs up existing ossec.conf, applies the SOC lab
# Linux endpoint config (auth.log + syslog + FIM), and verifies connectivity.
#
# USAGE (inside your authorized Linux endpoint VM):
#   export WAZUH_MANAGER_IP="192.168.64.X"
#   export WAZUH_AGENT_NAME="ubuntu-endpoint-01"   # optional
#   sudo -E ./install_linux_agent.sh
# ==============================================================================

set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "[!] Run as root or with sudo -E: sudo -E $0"
  exit 1
fi

if [[ -z "${WAZUH_MANAGER_IP:-}" ]]; then
  echo "[!] WAZUH_MANAGER_IP is required. Example: export WAZUH_MANAGER_IP=192.168.64.5"
  exit 1
fi

WAZUH_AGENT_VERSION="4.9.0-1"
AGENT_NAME="${WAZUH_AGENT_NAME:-$(hostname)}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TEMPLATE_CONF="${SCRIPT_DIR}/ossec.conf"
TARGET_CONF="/var/ossec/etc/ossec.conf"

echo "============================================================"
echo "  MODULE 2: INSTALLING WAZUH LINUX AGENT (${AGENT_NAME})"
echo "  Target Wazuh Manager: ${WAZUH_MANAGER_IP}"
echo "============================================================"

echo "[1/5] Installing prerequisite packages and Wazuh GPG key..."
apt-get update -y
apt-get install -y curl gnupg apt-transport-https lsb-release

curl -s https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --no-default-keyring \
  --keyring gnupg-ring:/usr/share/keyrings/wazuh.gpg --import
chmod 644 /usr/share/keyrings/wazuh.gpg

echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" \
  > /etc/apt/sources.list.d/wazuh.list

echo "[2/5] Installing wazuh-agent (${WAZUH_AGENT_VERSION})..."
apt-get update -y
WAZUH_MANAGER="${WAZUH_MANAGER_IP}" WAZUH_AGENT_NAME="${AGENT_NAME}" \
  apt-get install -y "wazuh-agent=${WAZUH_AGENT_VERSION}"

echo "[3/5] Backing up default ossec.conf and applying SOC lab config..."
if [[ -f "${TARGET_CONF}" ]]; then
  cp "${TARGET_CONF}" "${TARGET_CONF}.bak.$(date +%Y%m%d%H%M%S)"
fi

if [[ -f "${TEMPLATE_CONF}" ]]; then
  sed -e "s/WAZUH_MANAGER_IP/${WAZUH_MANAGER_IP}/g" \
      -e "s/ubuntu-endpoint-01/${AGENT_NAME}/g" \
      "${TEMPLATE_CONF}" > "${TARGET_CONF}"
  chown root:wazuh "${TARGET_CONF}"
  chmod 640 "${TARGET_CONF}"
else
  echo "[!] Template ${TEMPLATE_CONF} not found; keeping package-generated config."
fi

echo "[4/5] Enabling and starting wazuh-agent service..."
systemctl daemon-reload
systemctl enable wazuh-agent
systemctl restart wazuh-agent

echo "[5/5] Verifying agent service & manager connection status..."
systemctl --no-pager status wazuh-agent || true
if [[ -f /var/ossec/var/run/wazuh-agentd.state ]]; then
  cat /var/ossec/var/run/wazuh-agentd.state
fi

echo "============================================================"
echo "[+] Done! Verify on your Mac with:"
echo "    .venv/bin/python tests/verify_agents.py"
echo "============================================================"
