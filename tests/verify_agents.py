"""
Module 2: Wazuh Endpoint Connectivity Verification Script
=========================================================
Queries the Wazuh Manager REST API (/agents) to verify that at least one
Windows agent and one Linux agent are registered and currently 'active'.

Supports '--demo' mode with synthetic data so reviewers can test without live VMs.
"""

import argparse
import os
from pathlib import Path
import sys
from typing import Any, Dict, List, Tuple
from dotenv import load_dotenv

REPO_ROOT = str(Path(__file__).resolve().parent.parent)
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from tests.test_wazuh_api import WazuhAPIClient


SYNTHETIC_AGENTS: List[Dict[str, Any]] = [
    {
        "id": "000",
        "name": "wazuh-siem",
        "ip": "127.0.0.1",
        "status": "active",
        "os": {"platform": "ubuntu", "name": "Ubuntu", "version": "24.04"},
        "group": ["default"],
        "lastKeepAlive": "2026-11-25T11:00:00Z",
    },
    {
        "id": "001",
        "name": "ubuntu-endpoint-01",
        "ip": "192.168.64.11",
        "status": "active",
        "os": {"platform": "ubuntu", "name": "Ubuntu", "version": "24.04"},
        "group": ["linux", "soc-lab"],
        "lastKeepAlive": "2026-11-25T11:00:05Z",
    },
    {
        "id": "002",
        "name": "win-endpoint-01",
        "ip": "192.168.64.12",
        "status": "active",
        "os": {"platform": "windows", "name": "Microsoft Windows 11 Pro", "version": "10.0"},
        "group": ["windows", "soc-lab"],
        "lastKeepAlive": "2026-11-25T11:00:07Z",
    },
]

LINUX_PLATFORMS = {"ubuntu", "debian", "centos", "rhel", "fedora", "alpine", "linux", "kali"}


def fetch_agents(client: WazuhAPIClient) -> List[Dict[str, Any]]:
    """Fetch registered agents from the Wazuh Manager REST API."""
    if not client.token:
        raise RuntimeError("WazuhAPIClient must be authenticated before fetching agents.")

    url = f"{client.base_url}/agents?limit=500"
    resp = client.session.get(url, timeout=10)
    resp.raise_for_status()
    return resp.json().get("data", {}).get("affected_items", [])


def evaluate_endpoint_coverage(agents: List[Dict[str, Any]]) -> Tuple[bool, Dict[str, Any]]:
    """
    Check whether at least one Windows agent and one Linux agent (excluding manager 000)
    are currently 'active'.
    """
    endpoints = [a for a in agents if str(a.get("id")) != "000"]
    active_windows: List[Dict[str, Any]] = []
    active_linux: List[Dict[str, Any]] = []

    for agent in endpoints:
        status = str(agent.get("status", "")).lower()
        platform = str(agent.get("os", {}).get("platform", "")).lower()
        os_name = str(agent.get("os", {}).get("name", "")).lower()

        if status != "active":
            continue
        if platform == "windows" or "windows" in os_name:
            active_windows.append(agent)
        elif platform in LINUX_PLATFORMS or "linux" in os_name or "ubuntu" in os_name:
            active_linux.append(agent)

    passed = len(active_windows) >= 1 and len(active_linux) >= 1
    summary = {
        "total_endpoints": len(endpoints),
        "active_windows": [a.get("name") for a in active_windows],
        "active_linux": [a.get("name") for a in active_linux],
        "passed": passed,
    }
    return passed, summary


def print_agent_report(agents: List[Dict[str, Any]], summary: Dict[str, Any], demo: bool) -> None:
    """Display a clean SOC Analyst table of connected Wazuh agents."""
    mode_label = "SYNTHETIC DEMO MODE" if demo else "LIVE WAZUH API"
    print("=" * 72)
    print(f"WAZUH ENDPOINT ONBOARDING CHECK (MODULE 2) - {mode_label}")
    print("=" * 72)
    print(f"{'ID':<5} {'NAME':<22} {'OS':<24} {'STATUS':<12} {'IP'}")
    print("-" * 72)
    for agent in agents:
        os_info = agent.get("os", {})
        os_label = f"{os_info.get('name', 'unknown')} {os_info.get('version', '')}".strip()
        print(
            f"{str(agent.get('id', '?')):<5} "
            f"{str(agent.get('name', '?')):<22} "
            f"{os_label[:23]:<24} "
            f"{str(agent.get('status', '?')):<12} "
            f"{agent.get('ip', 'N/A')}"
        )
    print("-" * 72)
    print(f"Active Windows Agents: {summary['active_windows'] or 'NONE'}")
    print(f"Active Linux Agents:   {summary['active_linux'] or 'NONE'}")
    if summary["passed"]:
        print("[PASS] Both Windows and Linux endpoints are active and reporting!")
    else:
        print("[FAIL] Missing at least one active Windows and one active Linux endpoint.")
    print("=" * 72)


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify Module 2 Wazuh endpoint connectivity.")
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Run using sanitized synthetic agent telemetry (no live Wazuh required).",
    )
    args = parser.parse_args()

    if args.demo:
        agents = SYNTHETIC_AGENTS
    else:
        load_dotenv()
        host = os.getenv("WAZUH_API_HOST", "localhost")
        port = int(os.getenv("WAZUH_API_PORT", 55000))
        user = os.getenv("WAZUH_API_USER", "wazuh-wui")
        password = os.getenv("WAZUH_API_PASSWORD", "")
        if not password:
            print("[!] WAZUH_API_PASSWORD is not set in .env")
            return 1

        client = WazuhAPIClient(f"https://{host}:{port}", user, password)
        if not client.authenticate():
            return 1
        agents = fetch_agents(client)

    passed, summary = evaluate_endpoint_coverage(agents)
    print_agent_report(agents, summary, demo=args.demo)
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
