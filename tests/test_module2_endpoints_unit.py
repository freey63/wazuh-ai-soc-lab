"""
Offline Unit & Configuration Tests for Module 2 (Endpoint Onboarding).

Validates:
1. Linux and Windows agent ossec.conf templates are valid XML with required
   communication (1514), enrollment (1515), and auth/system log channels.
2. verify_agents.evaluate_endpoint_coverage accurately verifies active Windows
   and Linux endpoints and rejects disconnected or partial onboarding.
3. fetch_agents queries /agents cleanly with mocked Wazuh REST API responses.
"""

from pathlib import Path
from unittest.mock import MagicMock
import xml.etree.ElementTree as ET

from tests.test_wazuh_api import WazuhAPIClient
from tests.verify_agents import (
    SYNTHETIC_AGENTS,
    evaluate_endpoint_coverage,
    fetch_agents,
)


REPO_ROOT = Path(__file__).resolve().parent.parent


def test_linux_agent_ossec_conf_valid_and_collects_auth_and_syslog():
    """Verify Linux agent XML monitors auth.log, syslog, and uses 1514/1515."""
    conf_path = REPO_ROOT / "configs" / "endpoints" / "linux" / "ossec.conf"
    tree = ET.parse(conf_path)
    root = tree.getroot()

    assert root.findtext("./client/server/port") == "1514"
    assert root.findtext("./enrollment/enabled") == "yes"
    assert root.findtext("./enrollment/port") == "1515"

    locations = [lf.findtext("location") for lf in root.findall("./localfile")]
    assert "/var/log/auth.log" in locations
    assert "/var/log/syslog" in locations


def test_windows_agent_ossec_conf_valid_and_collects_eventchannels():
    """Verify Windows agent XML monitors Security, System, and PowerShell logs."""
    conf_path = REPO_ROOT / "configs" / "endpoints" / "windows" / "ossec.conf"
    tree = ET.parse(conf_path)
    root = tree.getroot()

    assert root.findtext("./client/server/port") == "1514"
    assert root.findtext("./enrollment/enabled") == "yes"
    assert root.findtext("./enrollment/port") == "1515"

    localfiles = {
        lf.findtext("location"): lf.findtext("log_format")
        for lf in root.findall("./localfile")
    }
    assert localfiles.get("Security") == "eventchannel"
    assert localfiles.get("System") == "eventchannel"
    assert localfiles.get("Microsoft-Windows-PowerShell/Operational") == "eventchannel"


def test_evaluate_endpoint_coverage_passes_with_synthetic_agents():
    """Synthetic demo set has active Windows and Linux endpoints (excluding 000)."""
    passed, summary = evaluate_endpoint_coverage(SYNTHETIC_AGENTS)
    assert passed is True
    assert summary["total_endpoints"] == 2
    assert summary["active_windows"] == ["win-endpoint-01"]
    assert summary["active_linux"] == ["ubuntu-endpoint-01"]


def test_evaluate_endpoint_coverage_fails_when_agent_disconnected():
    """Coverage check must fail if the Windows agent is disconnected."""
    degraded = [
        SYNTHETIC_AGENTS[0],
        SYNTHETIC_AGENTS[1],
        {**SYNTHETIC_AGENTS[2], "status": "disconnected"},
    ]
    passed, summary = evaluate_endpoint_coverage(degraded)
    assert passed is False
    assert summary["active_windows"] == []
    assert summary["active_linux"] == ["ubuntu-endpoint-01"]


def test_fetch_agents_queries_wazuh_api():
    """Verify fetch_agents parses affected_items from Wazuh /agents endpoint."""
    client = WazuhAPIClient("https://127.0.0.1:55000", "wazuh-wui", "test-pass")
    client.token = "jwt-token"

    mock_resp = MagicMock(status_code=200)
    mock_resp.json.return_value = {"data": {"affected_items": SYNTHETIC_AGENTS}}
    client.session.get = MagicMock(return_value=mock_resp)

    agents = fetch_agents(client)
    assert len(agents) == 3
    assert agents[1]["name"] == "ubuntu-endpoint-01"
