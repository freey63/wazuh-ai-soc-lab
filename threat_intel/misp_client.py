"""
Module 6: MISP Threat Intelligence REST API Client
==================================================
Retrieves malicious IPs, domains, and file hashes from a MISP instance using
secure API key authentication loaded from environment variables.

Security controls:
- Rejects missing or placeholder API keys.
- Never logs or prints raw MISP API keys.
- Supports sanitized synthetic IOC feeds for safe offline demos and tests.
"""

from dataclasses import dataclass, field
from datetime import datetime, timezone
import json
import os
from pathlib import Path
from typing import Any, Dict, List, Optional
import urllib3
import requests


urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

PLACEHOLDER_KEYS = {"", "YOUR_MISP_AUTH_KEY_HERE", "changeme", "replace-me"}

IP_ATTR_TYPES = ("ip-src", "ip-dst", "ip-src|port", "ip-dst|port")
DOMAIN_ATTR_TYPES = ("domain", "hostname")
HASH_ATTR_TYPES = ("md5", "sha1", "sha256")


@dataclass
class IOCIndicator:
    """Normalized Indicator of Compromise retrieved from MISP."""

    indicator_type: str  # "ip", "domain", or "hash"
    value: str
    attribute_type: str
    event_id: str = ""
    category: str = ""
    comment: str = ""
    to_ids: bool = True

    def to_dict(self) -> Dict[str, Any]:
        return {
            "indicator_type": self.indicator_type,
            "value": self.value,
            "attribute_type": self.attribute_type,
            "event_id": self.event_id,
            "category": self.category,
            "comment": self.comment,
            "to_ids": self.to_ids,
        }


@dataclass
class IOCBundle:
    """Structured collection of normalized threat intelligence indicators."""

    ips: List[IOCIndicator] = field(default_factory=list)
    domains: List[IOCIndicator] = field(default_factory=list)
    hashes: List[IOCIndicator] = field(default_factory=list)
    source: str = "misp_api"
    retrieved_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "source": self.source,
            "retrieved_at": self.retrieved_at,
            "counts": {
                "ips": len(self.ips),
                "domains": len(self.domains),
                "hashes": len(self.hashes),
            },
            "ips": [i.to_dict() for i in self.ips],
            "domains": [d.to_dict() for d in self.domains],
            "hashes": [h.to_dict() for h in self.hashes],
        }


class MISPClient:
    """Authenticated REST client for MISP /attributes/restSearch."""

    def __init__(
        self,
        base_url: str,
        api_key: str,
        verify_ssl: bool = False,
        timeout: int = 15,
    ) -> None:
        if not base_url or not base_url.startswith(("http://", "https://")):
            raise ValueError("MISP_URL must start with http:// or https://")
        if not api_key or api_key.strip() in PLACEHOLDER_KEYS:
            raise ValueError(
                "Valid MISP_API_KEY is required in environment variables (.env)."
            )

        self.base_url = base_url.rstrip("/")
        self._api_key = api_key.strip()
        self.verify_ssl = verify_ssl
        self.timeout = timeout

        self.session = requests.Session()
        self.session.verify = self.verify_ssl
        self.session.headers.update(
            {
                "Authorization": self._api_key,
                "Accept": "application/json",
                "Content-Type": "application/json",
            }
        )

    def __repr__(self) -> str:
        return f"MISPClient(base_url={self.base_url!r}, api_key='***REDACTED***')"

    @classmethod
    def from_env(cls) -> "MISPClient":
        """Instantiate MISPClient from environment variables."""
        url = os.getenv("MISP_URL", "")
        key = os.getenv("MISP_API_KEY", "")
        verify_ssl = os.getenv("MISP_VERIFY_SSL", "false").lower() == "true"
        return cls(base_url=url, api_key=key, verify_ssl=verify_ssl)

    def _search_attributes(
        self, attr_types: tuple, limit: int = 200, to_ids: bool = True
    ) -> List[Dict[str, Any]]:
        """Query MISP /attributes/restSearch for specific indicator attribute types."""
        url = f"{self.base_url}/attributes/restSearch"
        payload = {
            "returnFormat": "json",
            "type": list(attr_types),
            "to_ids": to_ids,
            "limit": limit,
        }
        response = self.session.post(url, json=payload, timeout=self.timeout)
        response.raise_for_status()
        data = response.json()
        return data.get("response", {}).get("Attribute", [])

    @staticmethod
    def _normalize_value(indicator_type: str, raw_value: str) -> str:
        value = raw_value.strip()
        if indicator_type == "ip" and "|" in value:
            value = value.split("|", 1)[0].strip()
        if indicator_type in ("domain", "hash"):
            value = value.lower()
        return value

    def _to_indicators(
        self, indicator_type: str, raw_attrs: List[Dict[str, Any]]
    ) -> List[IOCIndicator]:
        seen = set()
        indicators: List[IOCIndicator] = []
        for attr in raw_attrs:
            raw_val = str(attr.get("value", ""))
            norm_val = self._normalize_value(indicator_type, raw_val)
            if not norm_val or norm_val in seen:
                continue
            seen.add(norm_val)
            indicators.append(
                IOCIndicator(
                    indicator_type=indicator_type,
                    value=norm_val,
                    attribute_type=str(attr.get("type", indicator_type)),
                    event_id=str(attr.get("event_id", "")),
                    category=str(attr.get("category", "")),
                    comment=str(attr.get("comment", "")),
                    to_ids=bool(attr.get("to_ids", True)),
                )
            )
        return indicators

    def fetch_malicious_ips(self, limit: int = 200) -> List[IOCIndicator]:
        raw = self._search_attributes(IP_ATTR_TYPES, limit=limit)
        return self._to_indicators("ip", raw)

    def fetch_malicious_domains(self, limit: int = 200) -> List[IOCIndicator]:
        raw = self._search_attributes(DOMAIN_ATTR_TYPES, limit=limit)
        return self._to_indicators("domain", raw)

    def fetch_malicious_hashes(self, limit: int = 200) -> List[IOCIndicator]:
        raw = self._search_attributes(HASH_ATTR_TYPES, limit=limit)
        return self._to_indicators("hash", raw)

    def fetch_all_indicators(self, limit_per_type: int = 200) -> IOCBundle:
        """Retrieve malicious IPs, domains, and file hashes in one bundle."""
        return IOCBundle(
            ips=self.fetch_malicious_ips(limit=limit_per_type),
            domains=self.fetch_malicious_domains(limit=limit_per_type),
            hashes=self.fetch_malicious_hashes(limit=limit_per_type),
            source="misp_api",
        )


def load_synthetic_iocs(sample_path: Path) -> IOCBundle:
    """Load sanitized synthetic IOC indicators for offline testing and demos."""
    raw = json.loads(sample_path.read_text(encoding="utf-8"))
    return IOCBundle(
        ips=[IOCIndicator(**item) for item in raw.get("ips", [])],
        domains=[IOCIndicator(**item) for item in raw.get("domains", [])],
        hashes=[IOCIndicator(**item) for item in raw.get("hashes", [])],
        source="synthetic_demo_feed",
    )


def save_ioc_cache(bundle: IOCBundle, cache_path: Path) -> Path:
    """Persist retrieved IOCs to a gitignored JSON cache file."""
    cache_path.parent.mkdir(parents=True, exist_ok=True)
    cache_path.write_text(json.dumps(bundle.to_dict(), indent=2), encoding="utf-8")
    return cache_path
