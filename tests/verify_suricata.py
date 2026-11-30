"""
Module 5: Suricata IDS Configuration & Eve.json Forwarding Auditor
==================================================================
Validates:
1. configs/suricata/suricata.yaml enables eve-log -> eve.json and HOME_NET.
2. configs/suricata/local-soc-lab.rules defines valid alert signatures with
   unique SIDs and revision numbers.
3. Both Wazuh Manager ossec.conf and wazuh_suricata_localfile.xml ingest
   /var/log/suricata/eve.json in JSON format.
4. Synthetic eve.json sample parses cleanly for offline testing and demos.
"""

import argparse
import json
from pathlib import Path
import re
import sys
from typing import Any, Dict, List, Tuple
import xml.etree.ElementTree as ET


REPO_ROOT = Path(__file__).resolve().parent.parent
SURICATA_YAML = REPO_ROOT / "configs" / "suricata" / "suricata.yaml"
SURICATA_RULES = REPO_ROOT / "configs" / "suricata" / "local-soc-lab.rules"
SURICATA_LOCALFILE_XML = REPO_ROOT / "configs" / "suricata" / "wazuh_suricata_localfile.xml"
WAZUH_OSSEC_CONF = REPO_ROOT / "configs" / "wazuh_manager" / "ossec.conf"
SYNTHETIC_EVE = REPO_ROOT / "data" / "synthetic" / "suricata_eve_sample.json"

RULE_PATTERN = re.compile(
    r"^alert\s+(tcp|udp|icmp|http|dns|tls|ip)\s+\S+\s+\S+\s+->\s+\S+\s+\S+\s+\(.*\bsid:(\d+);\s*rev:(\d+);.*\)$"
)


def audit_suricata_yaml(yaml_path: Path) -> Tuple[bool, List[str]]:
    """Verify key Suricata directives for HOME_NET, eve-log, and custom rules."""
    text = yaml_path.read_text(encoding="utf-8")
    errors: List[str] = []

    for required in ("HOME_NET:", "eve-log:", "enabled: yes", "filename: eve.json", "local-soc-lab.rules"):
        if required not in text:
            errors.append(f"suricata.yaml missing required setting: '{required}'")

    return len(errors) == 0, errors


def audit_suricata_rules(rules_path: Path) -> Tuple[bool, List[str], List[int]]:
    """Validate custom Suricata rules syntax and unique SIDs."""
    errors: List[str] = []
    sids: List[int] = []

    for line_no, raw_line in enumerate(rules_path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        match = RULE_PATTERN.match(line)
        if not match:
            errors.append(f"Line {line_no}: invalid Suricata rule syntax -> {line[:60]}")
            continue
        sid = int(match.group(2))
        if sid in sids:
            errors.append(f"Line {line_no}: duplicate SID {sid}")
        sids.append(sid)

    if len(sids) < 3:
        errors.append("Expected at least 3 custom Suricata detection rules.")

    return len(errors) == 0, errors, sids


def audit_wazuh_suricata_forwarding(xml_path: Path) -> Tuple[bool, List[str]]:
    """Verify XML defines <localfile> JSON ingestion for /var/log/suricata/eve.json."""
    errors: List[str] = []
    root = ET.parse(xml_path).getroot()
    matches = [
        lf for lf in root.findall("./localfile")
        if lf.findtext("location") == "/var/log/suricata/eve.json"
        and lf.findtext("log_format") == "json"
    ]
    if not matches:
        errors.append(f"{xml_path.name} missing JSON <localfile> for /var/log/suricata/eve.json.")
    return len(errors) == 0, errors


def main() -> int:
    parser = argparse.ArgumentParser(description="Audit Module 5 Suricata IDS integration.")
    parser.add_argument("--demo", action="store_true", help="Print synthetic eve.json alert summary.")
    args = parser.parse_args()

    yaml_ok, yaml_errs = audit_suricata_yaml(SURICATA_YAML)
    rules_ok, rules_errs, sids = audit_suricata_rules(SURICATA_RULES)
    fwd_ok, fwd_errs = audit_wazuh_suricata_forwarding(SURICATA_LOCALFILE_XML)
    mgr_ok, mgr_errs = audit_wazuh_suricata_forwarding(WAZUH_OSSEC_CONF)
    events = json.loads(SYNTHETIC_EVE.read_text(encoding="utf-8"))

    print("=" * 72)
    print("SURICATA IDS & WAZUH FORWARDING AUDIT (MODULE 5)")
    print("=" * 72)
    print(f"suricata.yaml check:         {'PASS' if yaml_ok else 'FAIL'}")
    print(f"local-soc-lab.rules check:   {'PASS' if rules_ok else 'FAIL'} (SIDs: {sids})")
    print(f"Suricata XML snippet check:  {'PASS' if fwd_ok else 'FAIL'}")
    print(f"Manager ossec.conf check:    {'PASS' if mgr_ok else 'FAIL'}")
    for err in yaml_errs + rules_errs + fwd_errs + mgr_errs:
        print(f"  - {err}")

    if args.demo:
        alerts = [e for e in events if e.get("event_type") == "alert"]
        print("-" * 72)
        print(f"Synthetic eve.json Events: {len(events)} total | {len(alerts)} IDS alerts")
        for ev in alerts:
            a = ev["alert"]
            print(
                f"  - SID {a['signature_id']}: {a['signature']} "
                f"({ev['src_ip']}:{ev['src_port']} -> {ev['dest_ip']}:{ev['dest_port']})"
            )
    print("=" * 72)

    all_ok = yaml_ok and rules_ok and fwd_ok and mgr_ok and len(events) > 0
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
