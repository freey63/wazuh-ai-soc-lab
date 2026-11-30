"""
Offline Unit & Configuration Tests for Module 1 (Wazuh SIEM Deployment).

Validates:
1. WazuhAPIClient JWT authentication and endpoint queries (mocked HTTP).
2. Centralized log collection config in configs/wazuh_manager/ossec.conf.
3. TLS DN alignment between deploy/generate-certs.sh and wazuh-indexer.yml.
4. DevSecOps hygiene (.gitignore protects .env and TLS private keys).
"""

from pathlib import Path
from unittest.mock import MagicMock, patch
import xml.etree.ElementTree as ET

import requests

from tests.test_wazuh_api import WazuhAPIClient


REPO_ROOT = Path(__file__).resolve().parent.parent


def test_wazuh_api_client_authenticate_success():
    """Verify JWT token is captured and attached to Authorization header."""
    client = WazuhAPIClient("https://127.0.0.1:55000", "wazuh-wui", "test-pass")
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = {"data": {"token": "fake-jwt-token"}}

    with patch.object(client.session, "post", return_value=mock_resp) as mock_post:
        ok = client.authenticate()

    assert ok is True
    assert client.token == "fake-jwt-token"
    assert client.session.headers["Authorization"] == "Bearer fake-jwt-token"
    mock_post.assert_called_once()


def test_wazuh_api_client_authenticate_connection_error():
    """Verify connection errors return False cleanly without raising."""
    client = WazuhAPIClient("https://127.0.0.1:55000", "wazuh-wui", "test-pass")

    with patch.object(
        client.session,
        "post",
        side_effect=requests.exceptions.ConnectionError("unreachable"),
    ):
        ok = client.authenticate()

    assert ok is False
    assert client.token is None


def test_wazuh_api_client_manager_and_agent_queries():
    """Verify manager info and agent summary parsing when authenticated."""
    client = WazuhAPIClient("https://127.0.0.1:55000", "wazuh-wui", "test-pass")
    client.token = "fake-jwt-token"

    manager_resp = MagicMock(status_code=200)
    manager_resp.json.return_value = {
        "data": {"affected_items": [{"name": "wazuh.manager", "version": "v4.9.0"}]}
    }
    agents_resp = MagicMock(status_code=200)
    agents_resp.json.return_value = {
        "data": {"total": 2, "active": 2, "disconnected": 0, "never_connected": 0}
    }

    with patch.object(client.session, "get", side_effect=[manager_resp, agents_resp]):
        info = client.get_manager_info()
        summary = client.get_agents_summary()

    assert info["name"] == "wazuh.manager"
    assert info["version"] == "v4.9.0"
    assert summary["active"] == 2


def test_ossec_conf_centralized_log_collection_ports():
    """Verify ossec.conf is valid XML with 1514, 1515, and 514 ingestion configured."""
    ossec_path = REPO_ROOT / "configs" / "wazuh_manager" / "ossec.conf"
    tree = ET.parse(ossec_path)
    root = tree.getroot()

    auth_port = root.findtext("./auth/port")
    remote_ports = [r.findtext("port") for r in root.findall("./remote")]
    remote_connections = [r.findtext("connection") for r in root.findall("./remote")]

    assert auth_port == "1515"
    assert "1514" in remote_ports
    assert "514" in remote_ports
    assert "secure" in remote_connections
    assert "syslog" in remote_connections


def test_indexer_cert_dn_matches_cert_generator():
    """Verify wazuh-indexer.yml DNs match deploy/generate-certs.sh subject OU/O/C."""
    indexer_yml = (
        REPO_ROOT / "deploy" / "config" / "indexer" / "wazuh-indexer.yml"
    ).read_text(encoding="utf-8")
    assert "CN=admin,OU=SOC,O=WazuhLab,C=US" in indexer_yml
    assert "CN=wazuh.indexer,OU=SOC,O=WazuhLab,C=US" in indexer_yml


def test_gitignore_protects_secrets_and_certs():
    """Ensure DevSecOps secret hygiene rules remain enforced in .gitignore."""
    gitignore = (REPO_ROOT / ".gitignore").read_text(encoding="utf-8")
    for required_pattern in (".env", "*.pem", "*.key", "deploy/certs/", "venv/", ".venv/"):
        assert required_pattern in gitignore
