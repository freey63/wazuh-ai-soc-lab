"""
Module 7: IOC Correlation CLI Verification Script
=================================================
Correlates Wazuh alerts against MISP IOCs and displays matched IPs,
domains, and file hashes. Supports '--demo' using synthetic datasets.
"""

import argparse
import json
from pathlib import Path
import sys
from dotenv import load_dotenv


REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from threat_intel.ioc_correlator import (
    IOCCorrelator,
    fetch_wazuh_alerts_from_indexer,
    format_correlation_report,
)
from threat_intel.misp_client import MISPClient, load_synthetic_iocs


SYNTHETIC_ALERTS = REPO_ROOT / "data" / "synthetic" / "wazuh_alerts_sample.json"
SYNTHETIC_IOCS = REPO_ROOT / "data" / "synthetic" / "misp_iocs_sample.json"


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify Module 7 IOC correlation.")
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Correlate synthetic Wazuh alerts against synthetic MISP IOCs.",
    )
    args = parser.parse_args()

    if args.demo:
        alerts = json.loads(SYNTHETIC_ALERTS.read_text(encoding="utf-8"))
        bundle = load_synthetic_iocs(SYNTHETIC_IOCS)
    else:
        load_dotenv()
        try:
            alerts = fetch_wazuh_alerts_from_indexer(size=100)
            bundle = MISPClient.from_env().fetch_all_indicators()
        except Exception as exc:
            print(f"[!] Live IOC correlation failed: {exc}")
            return 1

    correlator = IOCCorrelator(bundle)
    report = correlator.correlate_alerts(alerts)
    print(format_correlation_report(report))
    return 0


if __name__ == "__main__":
    sys.exit(main())
