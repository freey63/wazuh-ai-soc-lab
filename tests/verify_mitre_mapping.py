"""
Module 8: MITRE ATT&CK Mapping Verification Script
=================================================
Maps Wazuh alerts to MITRE ATT&CK techniques, displays technique IDs and
tactics, and explains detected adversary activities in plain English.
"""

import argparse
import json
from pathlib import Path
import sys
from dotenv import load_dotenv


REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from mitre_mapper.mapper import MitreMapper, format_mitre_summary
from threat_intel.ioc_correlator import fetch_wazuh_alerts_from_indexer


SYNTHETIC_ALERTS = REPO_ROOT / "data" / "synthetic" / "wazuh_alerts_sample.json"


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify Module 8 MITRE ATT&CK mapping.")
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Map sanitized synthetic Wazuh alerts to MITRE ATT&CK.",
    )
    args = parser.parse_args()

    if args.demo:
        alerts = json.loads(SYNTHETIC_ALERTS.read_text(encoding="utf-8"))
    else:
        load_dotenv()
        try:
            alerts = fetch_wazuh_alerts_from_indexer(size=100)
        except Exception as exc:
            print(f"[!] Live Wazuh Indexer query failed: {exc}")
            return 1

    summary = MitreMapper().map_alerts(alerts)
    print(format_mitre_summary(summary))
    return 0 if summary.mapped_alerts > 0 else 1


if __name__ == "__main__":
    sys.exit(main())
