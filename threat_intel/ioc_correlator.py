"""
Module 7: Automated IOC Correlation Engine (Wazuh Alerts x MISP Indicators)
===========================================================================
Extracts IPs, domains, and file hashes (MD5/SHA1/SHA256) from Wazuh alerts
and correlates them against normalized MISP Threat Intelligence indicators.
"""

from dataclasses import dataclass, field
import os
import re
from typing import Any, Dict, List, Set
import urllib3
import requests

from threat_intel.misp_client import IOCBundle, IOCIndicator


urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b")
DOMAIN_RE = re.compile(
    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+(?:[a-zA-Z]{2,24})\b"
)
SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
SHA1_RE = re.compile(r"\b[a-fA-F0-9]{40}\b")
MD5_RE = re.compile(r"\b[a-fA-F0-9]{32}\b")


@dataclass
class CorrelationMatch:
    """Represents a confirmed hit between a Wazuh alert and a MISP IOC."""

    alert_id: str
    timestamp: str
    agent_name: str
    rule_id: str
    rule_level: int
    rule_description: str
    indicator_type: str  # "ip", "domain", "hash"
    matched_value: str
    misp_event_id: str
    misp_category: str
    misp_comment: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "alert_id": self.alert_id,
            "timestamp": self.timestamp,
            "agent_name": self.agent_name,
            "rule_id": self.rule_id,
            "rule_level": self.rule_level,
            "rule_description": self.rule_description,
            "indicator_type": self.indicator_type,
            "matched_value": self.matched_value,
            "misp_event_id": self.misp_event_id,
            "misp_category": self.misp_category,
            "misp_comment": self.misp_comment,
        }


@dataclass
class CorrelationReport:
    """Summary report of IOC correlation across a batch of Wazuh alerts."""

    total_alerts_scanned: int
    matches: List[CorrelationMatch] = field(default_factory=list)

    @property
    def matched_alert_ids(self) -> Set[str]:
        return {m.alert_id for m in self.matches}

    def counts_by_type(self) -> Dict[str, int]:
        counts = {"ip": 0, "domain": 0, "hash": 0}
        for match in self.matches:
            if match.indicator_type in counts:
                counts[match.indicator_type] += 1
        return counts

    def to_dict(self) -> Dict[str, Any]:
        return {
            "total_alerts_scanned": self.total_alerts_scanned,
            "total_ioc_matches": len(self.matches),
            "unique_matched_alerts": len(self.matched_alert_ids),
            "counts_by_type": self.counts_by_type(),
            "matches": [m.to_dict() for m in self.matches],
        }


def _iter_strings(obj: Any) -> List[str]:
    """Recursively collect string values from nested alert dictionaries/lists."""
    strings: List[str] = []
    if isinstance(obj, str):
        strings.append(obj)
    elif isinstance(obj, dict):
        for value in obj.values():
            strings.extend(_iter_strings(value))
    elif isinstance(obj, list):
        for item in obj:
            strings.extend(_iter_strings(item))
    return strings


def extract_observables(alert: Dict[str, Any]) -> Dict[str, Set[str]]:
    """Extract candidate IPv4, domain, and hash observables from a Wazuh alert."""
    ips: Set[str] = set()
    domains: Set[str] = set()
    hashes: Set[str] = set()

    # Scan alert telemetry fields (skip agent metadata IP so host IP isn't confused with attacker IOCs)
    telemetry_sections = [
        alert.get("data"),
        alert.get("syscheck"),
        alert.get("full_log"),
    ]
    for text in _iter_strings(telemetry_sections):
        for ip in IPV4_RE.findall(text):
            ips.add(ip)
        for dom in DOMAIN_RE.findall(text):
            domains.add(dom.lower())
        for h in SHA256_RE.findall(text):
            hashes.add(h.lower())
        for h in SHA1_RE.findall(text):
            hashes.add(h.lower())
        for h in MD5_RE.findall(text):
            hashes.add(h.lower())

    return {"ips": ips, "domains": domains, "hashes": hashes}


class IOCCorrelator:
    """Correlates Wazuh alerts against a MISP IOCBundle."""

    def __init__(self, bundle: IOCBundle) -> None:
        self.ip_index: Dict[str, IOCIndicator] = {i.value: i for i in bundle.ips}
        self.domain_index: Dict[str, IOCIndicator] = {
            d.value.lower(): d for d in bundle.domains
        }
        self.hash_index: Dict[str, IOCIndicator] = {
            h.value.lower(): h for h in bundle.hashes
        }

    def correlate_alert(self, alert: Dict[str, Any]) -> List[CorrelationMatch]:
        """Return all MISP IOC matches found in a single Wazuh alert."""
        observables = extract_observables(alert)
        matches: List[CorrelationMatch] = []

        rule = alert.get("rule", {})
        agent = alert.get("agent", {})
        alert_id = str(alert.get("id", "unknown"))
        timestamp = str(alert.get("timestamp", ""))
        agent_name = str(agent.get("name", "unknown"))
        rule_id = str(rule.get("id", ""))
        rule_level = int(rule.get("level", 0))
        rule_desc = str(rule.get("description", ""))

        for ip in sorted(observables["ips"]):
            if ip in self.ip_index:
                ioc = self.ip_index[ip]
                matches.append(
                    CorrelationMatch(
                        alert_id=alert_id,
                        timestamp=timestamp,
                        agent_name=agent_name,
                        rule_id=rule_id,
                        rule_level=rule_level,
                        rule_description=rule_desc,
                        indicator_type="ip",
                        matched_value=ip,
                        misp_event_id=ioc.event_id,
                        misp_category=ioc.category,
                        misp_comment=ioc.comment,
                    )
                )

        for dom in sorted(observables["domains"]):
            if dom in self.domain_index:
                ioc = self.domain_index[dom]
                matches.append(
                    CorrelationMatch(
                        alert_id=alert_id,
                        timestamp=timestamp,
                        agent_name=agent_name,
                        rule_id=rule_id,
                        rule_level=rule_level,
                        rule_description=rule_desc,
                        indicator_type="domain",
                        matched_value=dom,
                        misp_event_id=ioc.event_id,
                        misp_category=ioc.category,
                        misp_comment=ioc.comment,
                    )
                )

        for digest in sorted(observables["hashes"]):
            if digest in self.hash_index:
                ioc = self.hash_index[digest]
                matches.append(
                    CorrelationMatch(
                        alert_id=alert_id,
                        timestamp=timestamp,
                        agent_name=agent_name,
                        rule_id=rule_id,
                        rule_level=rule_level,
                        rule_description=rule_desc,
                        indicator_type="hash",
                        matched_value=digest,
                        misp_event_id=ioc.event_id,
                        misp_category=ioc.category,
                        misp_comment=ioc.comment,
                    )
                )

        return matches

    def correlate_alerts(self, alerts: List[Dict[str, Any]]) -> CorrelationReport:
        """Correlate a list of Wazuh alerts and produce an aggregated CorrelationReport."""
        all_matches: List[CorrelationMatch] = []
        for alert in alerts:
            all_matches.extend(self.correlate_alert(alert))
        return CorrelationReport(
            total_alerts_scanned=len(alerts),
            matches=all_matches,
        )


def fetch_wazuh_alerts_from_indexer(size: int = 100) -> List[Dict[str, Any]]:
    """Query recent alerts from Wazuh Indexer (OpenSearch) using .env credentials."""
    host = os.getenv("WAZUH_INDEXER_HOST", "localhost")
    port = int(os.getenv("WAZUH_INDEXER_PORT", 9200))
    user = os.getenv("WAZUH_INDEXER_USER", "admin")
    password = os.getenv("WAZUH_INDEXER_PASSWORD", "")
    verify_ssl = os.getenv("WAZUH_VERIFY_SSL", "false").lower() == "true"

    url = f"https://{host}:{port}/wazuh-alerts-*/_search"
    query = {
        "size": size,
        "sort": [{"timestamp": {"order": "desc"}}],
        "query": {"match_all": {}},
    }
    resp = requests.post(
        url,
        auth=(user, password),
        json=query,
        verify=verify_ssl,
        timeout=15,
    )
    resp.raise_for_status()
    hits = resp.json().get("hits", {}).get("hits", [])
    return [hit.get("_source", {}) for hit in hits]


def format_correlation_report(report: CorrelationReport) -> str:
    """Format correlation findings as a readable SOC Analyst CLI report."""
    counts = report.counts_by_type()
    lines = [
        "=" * 78,
        "IOC CORRELATION REPORT (MODULE 7: WAZUH ALERTS x MISP INDICATORS)",
        "=" * 78,
        (
            f"Alerts Scanned: {report.total_alerts_scanned} | "
            f"Matched Alerts: {len(report.matched_alert_ids)} | "
            f"Total IOC Hits: {len(report.matches)}"
        ),
        f"Breakdown -> IPs: {counts['ip']} | Domains: {counts['domain']} | Hashes: {counts['hash']}",
        "-" * 78,
    ]
    if not report.matches:
        lines.append("No IOC matches found in scanned alerts.")
    else:
        lines.append(f"{'ALERT':<10} {'TYPE':<7} {'AGENT':<20} {'RULE':<7} {'MATCHED INDICATOR'}")
        lines.append("-" * 78)
        for m in report.matches:
            lines.append(
                f"{m.alert_id:<10} {m.indicator_type:<7} {m.agent_name:<20} "
                f"{m.rule_id:<7} {m.matched_value} (MISP Event #{m.misp_event_id})"
            )
    lines.append("=" * 78)
    return "\n".join(lines)
