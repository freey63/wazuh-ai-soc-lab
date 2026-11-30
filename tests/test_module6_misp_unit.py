"""
Offline Unit Tests for Module 6 (MISP Threat Intelligence Integration).
"""

import json
from pathlib import Path
from unittest.mock import MagicMock
import pytest

from threat_intel.misp_client import (
    MISPClient,
    load_synthetic_iocs,
    save_ioc_cache,
)


REPO_ROOT = Path(__file__).resolve().parent.parent
SYNTHETIC_PATH = REPO_ROOT / "data" / "synthetic" / "misp_iocs_sample.json"


def test_misp_client_rejects_placeholder_or_missing_api_key():
    """DevSecOps check: MISPClient must reject empty or placeholder auth keys."""
    with pytest.raises(ValueError):
        MISPClient("https://localhost:8443", "YOUR_MISP_AUTH_KEY_HERE")
    with pytest.raises(ValueError):
        MISPClient("https://localhost:8443", "")


def test_misp_client_masks_api_key_in_repr():
    """Ensure API keys never leak via repr() or string formatting."""
    client = MISPClient("https://localhost:8443", "super-secret-lab-token-12345")
    assert "super-secret-lab-token-12345" not in repr(client)
    assert "***REDACTED***" in repr(client)
    assert client.session.headers["Authorization"] == "super-secret-lab-token-12345"


def test_misp_client_retrieves_and_normalizes_ips_domains_and_hashes():
    """Verify IP|port stripping, domain/hash lowercasing, and deduplication."""
    client = MISPClient("https://localhost:8443", "valid-test-token")

    ip_resp = MagicMock(status_code=200)
    ip_resp.json.return_value = {
        "response": {
            "Attribute": [
                {"type": "ip-src|port", "value": "198.51.100.42|4444", "event_id": "1"},
                {"type": "ip-src", "value": "198.51.100.42", "event_id": "2"},
            ]
        }
    }
    domain_resp = MagicMock(status_code=200)
    domain_resp.json.return_value = {
        "response": {
            "Attribute": [
                {"type": "domain", "value": "Evil-Test.Example.INVALID", "event_id": "3"}
            ]
        }
    }
    hash_resp = MagicMock(status_code=200)
    hash_resp.json.return_value = {
        "response": {
            "Attribute": [
                {"type": "sha256", "value": "AABBCCDD" * 8, "event_id": "4"}
            ]
        }
    }

    client.session.post = MagicMock(side_effect=[ip_resp, domain_resp, hash_resp])
    bundle = client.fetch_all_indicators()

    assert [i.value for i in bundle.ips] == ["198.51.100.42"]
    assert [d.value for d in bundle.domains] == ["evil-test.example.invalid"]
    assert [h.value for h in bundle.hashes] == [("aabbccdd" * 8)]


def test_load_synthetic_iocs_and_save_cache(tmp_path):
    """Verify synthetic IOC feed loads all 3 types and saves valid JSON cache."""
    bundle = load_synthetic_iocs(SYNTHETIC_PATH)
    assert len(bundle.ips) >= 2
    assert len(bundle.domains) >= 2
    assert len(bundle.hashes) >= 2

    cache_file = save_ioc_cache(bundle, tmp_path / "misp_cache.json")
    loaded = json.loads(cache_file.read_text(encoding="utf-8"))
    assert loaded["counts"]["ips"] == len(bundle.ips)
    assert loaded["counts"]["domains"] == len(bundle.domains)
    assert loaded["counts"]["hashes"] == len(bundle.hashes)
