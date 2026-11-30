"""
Module 9: AI-Assisted SOC Investigation Assistant (Human-in-the-Loop)
======================================================================
Reads Wazuh alerts via authorized APIs, enriches them with MISP IOC matches
and MITRE ATT&CK context, explains alerts in plain English, summarizes
security incidents, and recommends investigation steps.

SAFETY POLICY:
- NEVER executes automatic remediation (no host isolation, firewall changes,
  or Wazuh active-response calls).
- Requires explicit human analyst approval for every containment decision.
"""

from dataclasses import dataclass, field
from datetime import datetime, timezone
import json
import os
from typing import Any, Dict, List, Optional
import requests

from mitre_mapper.mapper import MitreMapper
from threat_intel.ioc_correlator import (
    CorrelationMatch,
    IOCCorrelator,
    fetch_wazuh_alerts_from_indexer,
)
from threat_intel.misp_client import IOCBundle


PLACEHOLDER_LLM_KEYS = {
    "",
    "sk-your-openai-api-key-here",
    "your-gemini-api-key-here",
}


@dataclass
class AlertInvestigation:
    """Plain-English triage explanation for a single Wazuh alert."""

    alert_id: str
    agent_name: str
    rule_id: str
    severity_label: str
    plain_english_explanation: str
    mitre_techniques: List[str]
    ioc_matches: List[str]
    recommended_investigation_steps: List[str]
    proposed_containment_options: List[str]
    requires_human_approval: bool = True
    auto_remediation_executed: bool = False
    provider_used: str = "mock"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "alert_id": self.alert_id,
            "agent_name": self.agent_name,
            "rule_id": self.rule_id,
            "severity_label": self.severity_label,
            "plain_english_explanation": self.plain_english_explanation,
            "mitre_techniques": self.mitre_techniques,
            "ioc_matches": self.ioc_matches,
            "recommended_investigation_steps": self.recommended_investigation_steps,
            "proposed_containment_options": self.proposed_containment_options,
            "requires_human_approval": self.requires_human_approval,
            "auto_remediation_executed": self.auto_remediation_executed,
            "provider_used": self.provider_used,
        }


@dataclass
class IncidentSummary:
    """High-level summary across correlated security alerts."""

    incident_title: str
    total_alerts: int
    critical_or_high_alerts: int
    affected_endpoints: List[str]
    matched_iocs: List[str]
    mitre_techniques: List[str]
    executive_summary: str
    recommended_next_steps: List[str]
    requires_human_approval: bool = True
    auto_remediation_executed: bool = False
    generated_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "incident_title": self.incident_title,
            "total_alerts": self.total_alerts,
            "critical_or_high_alerts": self.critical_or_high_alerts,
            "affected_endpoints": self.affected_endpoints,
            "matched_iocs": self.matched_iocs,
            "mitre_techniques": self.mitre_techniques,
            "executive_summary": self.executive_summary,
            "recommended_next_steps": self.recommended_next_steps,
            "requires_human_approval": self.requires_human_approval,
            "auto_remediation_executed": self.auto_remediation_executed,
            "generated_at": self.generated_at,
        }


@dataclass
class HumanDecisionRecord:
    """Audit record proving an analyst reviewed and approved/rejected an action."""

    alert_or_incident_id: str
    proposed_action: str
    decision: str  # "APPROVED" or "REJECTED"
    analyst_name: str
    justification: str
    recorded_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )


def severity_from_rule_level(level: int, has_ioc_match: bool = False) -> str:
    """Map Wazuh rule level (0-15) to SOC severity, elevating confirmed IOC hits."""
    effective = min(15, level + (2 if has_ioc_match else 0))
    if effective >= 12:
        return "Critical"
    if effective >= 9:
        return "High"
    if effective >= 5:
        return "Medium"
    return "Low"


def enforce_human_approval_gate(decision_record: Optional[HumanDecisionRecord]) -> None:
    """
    Safety guardrail: blocks any containment workflow unless a human analyst
    explicitly recorded an APPROVED decision.
    """
    if decision_record is None or decision_record.decision != "APPROVED":
        raise PermissionError(
            "Automatic remediation is strictly disabled. Explicit human analyst "
            "approval (decision='APPROVED') is required before any response action."
        )


def record_analyst_decision(
    target_id: str,
    proposed_action: str,
    decision: str,
    analyst_name: str,
    justification: str,
) -> HumanDecisionRecord:
    """Validate and record a human SOC analyst's containment decision."""
    normalized = decision.strip().upper()
    if normalized not in ("APPROVED", "REJECTED"):
        raise ValueError("Decision must be 'APPROVED' or 'REJECTED'.")
    if not analyst_name.strip():
        raise ValueError("analyst_name is required for audit logging.")
    if not justification.strip():
        raise ValueError("justification is required for audit logging.")

    return HumanDecisionRecord(
        alert_or_incident_id=target_id,
        proposed_action=proposed_action.strip(),
        decision=normalized,
        analyst_name=analyst_name.strip(),
        justification=justification.strip(),
    )


class AISOCInvestigator:
    """Human-in-the-loop AI triage assistant for Wazuh SOC alerts."""

    def __init__(
        self,
        provider: Optional[str] = None,
        ioc_bundle: Optional[IOCBundle] = None,
        timeout: int = 20,
    ) -> None:
        raw_provider = (provider or os.getenv("LLM_PROVIDER", "mock")).strip().lower()
        self.requested_provider = raw_provider
        self.timeout = timeout
        self.mitre_mapper = MitreMapper()
        self.correlator = IOCCorrelator(ioc_bundle) if ioc_bundle else None

        self.openai_key = os.getenv("OPENAI_API_KEY", "").strip()
        self.openai_model = os.getenv("OPENAI_MODEL", "gpt-4o-mini").strip()
        self.gemini_key = os.getenv("GEMINI_API_KEY", "").strip()
        self.gemini_model = os.getenv("GEMINI_MODEL", "gemini-1.5-flash").strip()

        self.active_provider = self._resolve_provider()

    def _resolve_provider(self) -> str:
        if self.requested_provider == "openai" and self.openai_key not in PLACEHOLDER_LLM_KEYS:
            return "openai"
        if self.requested_provider == "gemini" and self.gemini_key not in PLACEHOLDER_LLM_KEYS:
            return "gemini"
        return "mock"

    @staticmethod
    def fetch_authorized_alerts(limit: int = 50) -> List[Dict[str, Any]]:
        """Read alerts via authorized Wazuh Indexer API (never modifies state)."""
        return fetch_wazuh_alerts_from_indexer(size=limit)

    def _call_llm_explanation(self, prompt_context: Dict[str, Any]) -> Optional[str]:
        """Optionally enrich explanation text via configured OpenAI or Gemini API."""
        system_msg = (
            "You are a Senior SOC Analyst mentor. Explain the security alert in "
            "2-3 simple sentences for a beginner analyst. Never recommend automatic "
            "remediation; emphasize human verification."
        )
        user_msg = json.dumps(prompt_context, indent=2)

        if self.active_provider == "openai":
            resp = requests.post(
                "https://api.openai.com/v1/chat/completions",
                headers={
                    "Authorization": f"Bearer {self.openai_key}",
                    "Content-Type": "application/json",
                },
                json={
                    "model": self.openai_model,
                    "messages": [
                        {"role": "system", "content": system_msg},
                        {"role": "user", "content": user_msg},
                    ],
                    "temperature": 0.2,
                },
                timeout=self.timeout,
            )
            resp.raise_for_status()
            return resp.json()["choices"][0]["message"]["content"].strip()

        if self.active_provider == "gemini":
            url = (
                f"https://generativelanguage.googleapis.com/v1beta/models/"
                f"{self.gemini_model}:generateContent"
            )
            resp = requests.post(
                url,
                headers={"x-goog-api-key": self.gemini_key, "Content-Type": "application/json"},
                json={
                    "contents": [{"parts": [{"text": f"{system_msg}\n\n{user_msg}"}]}]
                },
                timeout=self.timeout,
            )
            resp.raise_for_status()
            candidates = resp.json().get("candidates", [])
            if candidates:
                return candidates[0]["content"]["parts"][0]["text"].strip()

        return None

    def explain_alert(self, alert: Dict[str, Any]) -> AlertInvestigation:
        """Explain one Wazuh alert in simple language with recommended triage steps."""
        rule = alert.get("rule", {})
        agent = alert.get("agent", {})
        alert_id = str(alert.get("id", "unknown"))
        agent_name = str(agent.get("name", "unknown"))
        rule_id = str(rule.get("id", "unknown"))
        rule_level = int(rule.get("level", 0))
        rule_desc = str(rule.get("description", "Security event observed"))

        mapped_mitre = self.mitre_mapper.map_alert(alert)
        ioc_hits: List[CorrelationMatch] = (
            self.correlator.correlate_alert(alert) if self.correlator else []
        )

        severity = severity_from_rule_level(rule_level, has_ioc_match=bool(ioc_hits))
        mitre_labels = [f"{m.technique_id} ({m.name})" for m in mapped_mitre]
        ioc_labels = [f"{m.indicator_type}:{m.matched_value}" for m in ioc_hits]

        steps = [
            f"Verify raw telemetry for alert '{alert_id}' on endpoint '{agent_name}' in Wazuh Dashboard.",
        ]
        for m in mapped_mitre:
            if m.analyst_focus not in steps:
                steps.append(m.analyst_focus)
        if ioc_hits:
            steps.append(
                f"Cross-check matched MISP IOC(s) ({', '.join(ioc_labels)}) against proxy, DNS, and firewall logs."
            )
        steps.append(
            "Confirm with system owner whether activity was authorized before proposing containment."
        )

        containment_options = [
            f"[Requires Human Approval] Review whether to block IOC(s) or isolate '{agent_name}'."
        ]
        if ioc_hits:
            containment_options = [
                f"[Requires Human Approval] Block malicious indicator '{m.matched_value}' at firewall/DNS."
                for m in ioc_hits
            ]

        llm_text = None
        if self.active_provider in ("openai", "gemini"):
            llm_text = self._call_llm_explanation(
                {
                    "agent": agent_name,
                    "rule": rule_desc,
                    "severity": severity,
                    "mitre": mitre_labels,
                    "iocs": ioc_labels,
                }
            )

        if llm_text:
            plain_explanation = llm_text
        else:
            mitre_note = (
                mapped_mitre[0].plain_explanation
                if mapped_mitre
                else "Wazuh flagged an event matching a monitored security rule."
            )
            ioc_note = (
                f" Threat Intel matched known MISP indicator(s): {', '.join(ioc_labels)}."
                if ioc_labels
                else ""
            )
            plain_explanation = (
                f"On host '{agent_name}', Wazuh triggered Rule {rule_id} ({rule_desc}). "
                f"{mitre_note}{ioc_note}"
            )

        return AlertInvestigation(
            alert_id=alert_id,
            agent_name=agent_name,
            rule_id=rule_id,
            severity_label=severity,
            plain_english_explanation=plain_explanation,
            mitre_techniques=mitre_labels,
            ioc_matches=ioc_labels,
            recommended_investigation_steps=steps,
            proposed_containment_options=containment_options,
            requires_human_approval=True,
            auto_remediation_executed=False,
            provider_used=self.active_provider,
        )

    def summarize_incident(self, alerts: List[Dict[str, Any]]) -> IncidentSummary:
        """Summarize multiple alerts into a single SOC incident briefing."""
        investigations = [self.explain_alert(a) for a in alerts]
        high_or_crit = [
            i for i in investigations if i.severity_label in ("Critical", "High")
        ]
        endpoints = sorted({i.agent_name for i in investigations if i.agent_name != "unknown"})
        all_iocs = sorted({ioc for inv in investigations for ioc in inv.ioc_matches})
        all_mitre = sorted({m for inv in investigations for m in inv.mitre_techniques})

        title = (
            f"Multi-Vector SOC Incident ({len(high_or_crit)} High/Critical Alerts, "
            f"{len(all_iocs)} Confirmed IOC Hits)"
            if all_iocs or high_or_crit
            else "Routine SOC Telemetry Review"
        )
        exec_summary = (
            f"Analyzed {len(alerts)} Wazuh alerts across {len(endpoints)} endpoint(s) "
            f"({', '.join(endpoints) or 'none'}). Detected {len(high_or_crit)} High/Critical "
            f"events and {len(all_iocs)} MISP IOC matches spanning {len(all_mitre)} MITRE "
            f"ATT&CK techniques. No automated remediation was executed; analyst review and "
            f"approval are required for any containment action."
        )

        next_steps = [
            "1. Triage Critical/High alerts with confirmed MISP IOC matches first.",
            "2. Inspect Windows Event 4104 (PowerShell), Linux auth.log, and Suricata eve.json evidence.",
            "3. Escalate validated findings to Tier-2 / Incident Commander for human-approved containment.",
        ]

        return IncidentSummary(
            incident_title=title,
            total_alerts=len(alerts),
            critical_or_high_alerts=len(high_or_crit),
            affected_endpoints=endpoints,
            matched_iocs=all_iocs,
            mitre_techniques=all_mitre,
            executive_summary=exec_summary,
            recommended_next_steps=next_steps,
            requires_human_approval=True,
            auto_remediation_executed=False,
        )
