"""
Module 8: MITRE ATT&CK Alert Mapper & Explainer
===============================================
Maps Wazuh, Suricata, Windows, Linux, and AWS alerts to ATT&CK techniques,
displays technique IDs and tactics, and explains detected behaviors clearly.
"""

from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Dict, List

from mitre_mapper.attack_catalog import (
    ATTACK_TECHNIQUES,
    GROUP_TO_TECHNIQUES,
    RULE_TO_TECHNIQUES,
)


@dataclass
class MappedTechnique:
    """Enriched MITRE ATT&CK technique attached to a security alert."""

    technique_id: str
    name: str
    tactic: str
    plain_explanation: str
    analyst_focus: str
    mapping_source: str

    def to_dict(self) -> Dict[str, str]:
        return {
            "technique_id": self.technique_id,
            "name": self.name,
            "tactic": self.tactic,
            "plain_explanation": self.plain_explanation,
            "analyst_focus": self.analyst_focus,
            "mapping_source": self.mapping_source,
        }


@dataclass
class MitreSummary:
    """Aggregated MITRE ATT&CK breakdown across a batch of alerts."""

    total_alerts: int
    mapped_alerts: int
    technique_counts: Dict[str, int] = field(default_factory=dict)
    tactic_counts: Dict[str, int] = field(default_factory=dict)
    enriched_alerts: List[Dict[str, Any]] = field(default_factory=list)


class MitreMapper:
    """Maps security alerts to MITRE ATT&CK techniques with plain explanations."""

    def __init__(self, catalog: Dict[str, Dict[str, str]] = ATTACK_TECHNIQUES) -> None:
        self.catalog = catalog

    def _build_entry(self, tid: str, source: str) -> MappedTechnique:
        meta = self.catalog.get(
            tid,
            {
                "name": f"ATT&CK Technique {tid}",
                "tactic": "Unknown",
                "plain_explanation": f"Alert mapped to MITRE ATT&CK technique {tid}.",
                "analyst_focus": "Review raw alert telemetry and affected endpoint logs.",
            },
        )
        return MappedTechnique(
            technique_id=tid,
            name=meta["name"],
            tactic=meta["tactic"],
            plain_explanation=meta["plain_explanation"],
            analyst_focus=meta["analyst_focus"],
            mapping_source=source,
        )

    def map_alert(self, alert: Dict[str, Any]) -> List[MappedTechnique]:
        """Determine MITRE ATT&CK techniques for one Wazuh alert."""
        rule = alert.get("rule", {})
        rule_id = str(rule.get("id", ""))
        groups = [str(g) for g in rule.get("groups", [])]
        explicit_ids = [str(t) for t in rule.get("mitre", {}).get("id", []) if t]
        suricata_sid = str(alert.get("data", {}).get("alert", {}).get("signature_id", ""))
        desc = str(rule.get("description", "")).lower()

        candidates: List[tuple] = []

        for tid in explicit_ids:
            candidates.append((tid, "wazuh_rule_mitre"))

        if not candidates and suricata_sid in RULE_TO_TECHNIQUES:
            for tid in RULE_TO_TECHNIQUES[suricata_sid]:
                candidates.append((tid, "suricata_sid"))

        if not candidates and rule_id in RULE_TO_TECHNIQUES:
            for tid in RULE_TO_TECHNIQUES[rule_id]:
                candidates.append((tid, "rule_id_catalog"))

        if not candidates:
            for group in groups:
                for tid in GROUP_TO_TECHNIQUES.get(group, []):
                    candidates.append((tid, f"group:{group}"))

        if not candidates and "port scan" in desc:
            candidates.append(("T1046", "keyword:port_scan"))

        seen = set()
        results: List[MappedTechnique] = []
        for tid, source in candidates:
            if tid in seen:
                continue
            seen.add(tid)
            results.append(self._build_entry(tid, source))
        return results

    def map_alerts(self, alerts: List[Dict[str, Any]]) -> MitreSummary:
        """Enrich a list of alerts and compute technique/tactic statistics."""
        tech_counter: Counter = Counter()
        tactic_counter: Counter = Counter()
        enriched: List[Dict[str, Any]] = []
        mapped_count = 0

        for alert in alerts:
            mapped = self.map_alert(alert)
            if mapped:
                mapped_count += 1
            for item in mapped:
                tech_counter[f"{item.technique_id} - {item.name}"] += 1
                tactic_counter[item.tactic] += 1

            alert_copy = dict(alert)
            alert_copy["mitre_enriched"] = [m.to_dict() for m in mapped]
            enriched.append(alert_copy)

        return MitreSummary(
            total_alerts=len(alerts),
            mapped_alerts=mapped_count,
            technique_counts=dict(tech_counter.most_common()),
            tactic_counts=dict(tactic_counter.most_common()),
            enriched_alerts=enriched,
        )


def format_mitre_summary(summary: MitreSummary) -> str:
    """Format MITRE ATT&CK enrichment results for CLI display."""
    lines = [
        "=" * 78,
        "MITRE ATT&CK MAPPING & ACTIVITY EXPLANATION (MODULE 8)",
        "=" * 78,
        f"Alerts Analyzed: {summary.total_alerts} | Alerts Mapped to ATT&CK: {summary.mapped_alerts}",
        "-" * 78,
    ]
    for alert in summary.enriched_alerts:
        aid = alert.get("id", "unknown")
        rule = alert.get("rule", {})
        rid = rule.get("id", "?")
        agent = alert.get("agent", {}).get("name", "unknown")
        lines.append(f"[{aid}] Agent={agent} | Rule={rid} | {rule.get('description', '')}")
        for m in alert.get("mitre_enriched", []):
            lines.append(f"    -> {m['technique_id']} ({m['name']}) | Tactic: {m['tactic']}")
            lines.append(f"       Why it matters: {m['plain_explanation']}")
    lines.append("=" * 78)
    return "\n".join(lines)
