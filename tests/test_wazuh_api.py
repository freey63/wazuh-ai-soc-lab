"""
Wazuh SIEM API Verification & Health Check Script
=================================================
DevSecOps Test Script for Module 1.
Authenticates against Wazuh Manager REST API (Port 55000), retrieves a JWT token,
and checks Manager status, version, and agent connection count.
"""

import os
import sys
import json
import logging
from typing import Optional, Dict, Any
import urllib3
import requests
from dotenv import load_dotenv

# Suppress insecure HTTPS warnings for self-signed lab certificates
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# Configure structured logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger("WazuhAPITest")

# Load environment variables
load_dotenv()

WAZUH_API_HOST = os.getenv("WAZUH_API_HOST", "localhost")
WAZUH_API_PORT = int(os.getenv("WAZUH_API_PORT", 55000))
WAZUH_API_USER = os.getenv("WAZUH_API_USER", "wazuh-wui")
WAZUH_API_PASSWORD = os.getenv("WAZUH_API_PASSWORD", "SecretPassword123!")
BASE_URL = f"https://{WAZUH_API_HOST}:{WAZUH_API_PORT}"


class WazuhAPIClient:
    """Production-grade client for the Wazuh REST API."""

    def __init__(self, base_url: str, username: str, password: str):
        self.base_url = base_url.rstrip("/")
        self.username = username
        self.password = password
        self.token: Optional[str] = None
        self.session = requests.Session()
        self.session.verify = False  # Self-signed certificate in lab

    def authenticate(self) -> bool:
        """Authenticates with the Wazuh API and obtains a JWT token."""
        auth_url = f"{self.base_url}/security/user/authenticate"
        logger.info(f"Connecting to Wazuh API endpoint: {auth_url}")

        try:
            response = self.session.post(
                auth_url,
                auth=(self.username, self.password),
                timeout=10,
            )
            if response.status_code == 200:
                data = response.json()
                self.token = data.get("data", {}).get("token")
                self.session.headers.update({"Authorization": f"Bearer {self.token}"})
                logger.info("Successfully authenticated. JWT token acquired.")
                return True
            else:
                logger.error(
                    f"Authentication failed [Status {response.status_code}]: {response.text}"
                )
                return False
        except requests.exceptions.ConnectionError:
            logger.error(
                f"Could not connect to Wazuh API at {self.base_url}. "
                "Ensure the 'wazuh-manager' container is running and port 55000 is open."
            )
            return False
        except Exception as e:
            logger.error(f"Unexpected error during authentication: {e}")
            return False

    def get_manager_info(self) -> Optional[Dict[str, Any]]:
        """Retrieves Wazuh Manager version and node information."""
        if not self.token:
            logger.error("Client is not authenticated.")
            return None

        url = f"{self.base_url}/manager/info"
        try:
            response = self.session.get(url, timeout=10)
            if response.status_code == 200:
                return response.json().get("data", {}).get("affected_items", [{}])[0]
            logger.error(f"Failed to fetch manager info: {response.text}")
            return None
        except Exception as e:
            logger.error(f"Error querying manager info: {e}")
            return None

    def get_agents_summary(self) -> Optional[Dict[str, Any]]:
        """Retrieves summary count of connected agents."""
        if not self.token:
            logger.error("Client is not authenticated.")
            return None

        url = f"{self.base_url}/agents/summary/status"
        try:
            response = self.session.get(url, timeout=10)
            if response.status_code == 200:
                return response.json().get("data", {})
            logger.error(f"Failed to fetch agent summary: {response.text}")
            return None
        except Exception as e:
            logger.error(f"Error querying agent summary: {e}")
            return None


def run_health_check() -> bool:
    """Executes full diagnostic check against Wazuh SIEM API."""
    print("=" * 60)
    print("🔍 WAZUH SIEM REST API HEALTH CHECK (MODULE 1)")
    print("=" * 60)

    client = WazuhAPIClient(BASE_URL, WAZUH_API_USER, WAZUH_API_PASSWORD)

    if not client.authenticate():
        print("\n❌ HEALTH CHECK FAILED: Unable to authenticate to Wazuh API.")
        return False

    manager_info = client.get_manager_info()
    if manager_info:
        print("\n[+] Wazuh Manager Node Status:")
        print(f"    - Name:        {manager_info.get('name')}")
        print(f"    - Version:     {manager_info.get('version')}")
        print(f"    - Compilation: {manager_info.get('compilation_date')}")
        print(f"    - Max Agents:  {manager_info.get('max_agents')}")
    else:
        print("\n⚠️ Warning: Could not retrieve detailed manager node info.")

    agent_summary = client.get_agents_summary()
    if agent_summary:
        print("\n[+] Wazuh Agent Summary:")
        print(f"    - Total Agents:  {agent_summary.get('total', 0)}")
        print(f"    - Active Agents: {agent_summary.get('active', 0)}")
        print(f"    - Disconnected:  {agent_summary.get('disconnected', 0)}")
        print(f"    - Never Connected: {agent_summary.get('never_connected', 0)}")

    print("\n✅ HEALTH CHECK PASSED: Wazuh Manager REST API is operational!")
    print("=" * 60)
    return True


if __name__ == "__main__":
    success = run_health_check()
    sys.exit(0 if success else 1)
