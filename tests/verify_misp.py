"""
Module 6: MISP Integration Verification Script
=============================================
Fetches malicious IPs, domains, and file hashes from MISP using .env
credentials, or loads sanitized synthetic IOCs in '--demo' mode.
"""

import argparse
from pathlib import Path
import sys
from dotenv import load_dotenv


REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from threat_intel.misp_client import (
    MISPClient,
    load_synthetic_iocs,
    save_ioc_cache,
)


SYNTHETIC_SAMPLE = REPO_ROOT / "data" / "synthetic" / "misp_iocs_sample.json"
DEFAULT_CACHE_PATH = REPO_ROOT / "threat_intel" / "cache" / "misp_iocs_cache.json"


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify Module 6 MISP IOC retrieval.")
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Use sanitized synthetic MISP IOCs instead of a live MISP server.",
    )
    args = parser.parse_args()

    if args.demo:
        bundle = load_synthetic_iocs(SYNTHETIC_SAMPLE)
    else:
        load_dotenv()
        try:
            client = MISPClient.from_env()
            bundle = client.fetch_all_indicators()
        except Exception as exc:
            print(f"[!] MISP retrieval failed: {exc}")
            return 1

    cache_file = save_ioc_cache(bundle, DEFAULT_CACHE_PATH)

    print("=" * 72)
    print(f"MISP THREAT INTELLIGENCE VERIFICATION (MODULE 6) - {bundle.source}")
    print("=" * 72)
    print(f"Malicious IPs:     {len(bundle.ips)}")
    for item in bundle.ips:
        print(f"  - [{item.attribute_type}] {item.value} ({item.comment})")
    print(f"Malicious Domains: {len(bundle.domains)}")
    for item in bundle.domains:
        print(f"  - [{item.attribute_type}] {item.value} ({item.comment})")
    print(f"Malicious Hashes:  {len(bundle.hashes)}")
    for item in bundle.hashes:
        print(f"  - [{item.attribute_type}] {item.value} ({item.comment})")
    print("-" * 72)
    print(f"[+] Cached normalized IOCs to: {cache_file}")
    print("=" * 72)
    return 0


if __name__ == "__main__":
    sys.exit(main())
