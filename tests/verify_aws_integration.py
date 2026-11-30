"""
Module 3: AWS Integration Security & Configuration Auditor
=========================================================
Validates:
1. Least-privilege IAM policy (no wildcard '*' actions, no S3 write/delete,
   no broad IAM mutation permissions).
2. Wazuh aws-s3 wodle XML configuration (covers cloudtrail, guardduty, vpcflow;
   keeps remove_from_bucket='no'; contains zero hardcoded AWS keys).
3. Synthetic AWS telemetry fixtures for safe public demonstrations.
"""

import argparse
import json
from pathlib import Path
import re
import sys
from typing import Any, Dict, List, Tuple
import xml.etree.ElementTree as ET


REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_POLICY_PATH = REPO_ROOT / "configs" / "aws" / "wazuh-soc-least-privilege-policy.json"
DEFAULT_WODLE_PATH = REPO_ROOT / "configs" / "aws" / "wazuh_aws_wodle.xml"
DEFAULT_SYNTHETIC_PATH = REPO_ROOT / "data" / "synthetic" / "aws_sample_events.json"

FORBIDDEN_ACTIONS = {
    "*",
    "s3:*",
    "s3:PutObject",
    "s3:DeleteObject",
    "s3:DeleteBucket",
    "iam:*",
    "ec2:*",
    "guardduty:*",
}


def audit_iam_policy(policy: Dict[str, Any]) -> Tuple[bool, List[str]]:
    """Verify the IAM policy follows strict read-only least-privilege rules."""
    errors: List[str] = []
    statements = policy.get("Statement", [])
    if not statements:
        return False, ["IAM policy contains no Statement entries."]

    for idx, stmt in enumerate(statements):
        if stmt.get("Effect") != "Allow":
            continue
        actions = stmt.get("Action", [])
        if isinstance(actions, str):
            actions = [actions]
        for action in actions:
            if action in FORBIDDEN_ACTIONS or action.endswith(":*"):
                errors.append(f"Statement {idx}: overly broad or mutating action '{action}'")
            if action.startswith("s3:") and any(
                verb in action for verb in ("Put", "Delete", "Create", "Update")
            ):
                errors.append(f"Statement {idx}: S3 write/delete action not allowed '{action}'")

        resources = stmt.get("Resource", [])
        if isinstance(resources, str):
            resources = [resources]
        if any(a.startswith("s3:") for a in actions) and "*" in resources:
            errors.append(f"Statement {idx}: S3 actions must be scoped to specific bucket ARNs.")

    return len(errors) == 0, errors


def audit_wazuh_aws_wodle(xml_path: Path) -> Tuple[bool, List[str]]:
    """Verify Wazuh aws-s3 wodle covers all 3 services safely with zero hardcoded keys."""
    errors: List[str] = []
    raw_text = xml_path.read_text(encoding="utf-8")

    if re.search(r"AKIA[0-9A-Z]{16}", raw_text):
        errors.append("Hardcoded AWS access key pattern (AKIA...) detected in XML!")
    if "<access_key>" in raw_text or "<secret_key>" in raw_text:
        errors.append("Inline <access_key>/<secret_key> tags should not be stored in XML.")

    root = ET.fromstring(raw_text)
    wodle = root.find("./wodle[@name='aws-s3']")
    if wodle is None:
        return False, errors + ["Missing <wodle name='aws-s3'> block."]

    if wodle.findtext("disabled") != "no":
        errors.append("aws-s3 wodle must have <disabled>no</disabled>.")

    buckets = wodle.findall("bucket")
    bucket_types = {b.attrib.get("type") for b in buckets}
    for required_type in ("cloudtrail", "guardduty", "vpcflow"):
        if required_type not in bucket_types:
            errors.append(f"Missing <bucket type='{required_type}'> configuration.")

    for bucket in buckets:
        if bucket.findtext("remove_from_bucket") != "no":
            errors.append(
                f"Bucket '{bucket.attrib.get('type')}' must set <remove_from_bucket>no</remove_from_bucket>."
            )

    return len(errors) == 0, errors


def validate_synthetic_telemetry(data: Dict[str, Any]) -> Tuple[bool, List[str]]:
    """Validate synthetic CloudTrail, GuardDuty, and VPC Flow Log demo records."""
    errors: List[str] = []
    if not data.get("cloudtrail_events"):
        errors.append("Missing synthetic cloudtrail_events.")
    if not data.get("guardduty_findings"):
        errors.append("Missing synthetic guardduty_findings.")
    if not data.get("vpc_flow_logs"):
        errors.append("Missing synthetic vpc_flow_logs.")
    return len(errors) == 0, errors


def main() -> int:
    parser = argparse.ArgumentParser(description="Audit Module 3 AWS SOC integration.")
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Validate configs and display synthetic AWS telemetry summary.",
    )
    args = parser.parse_args()

    policy = json.loads(DEFAULT_POLICY_PATH.read_text(encoding="utf-8"))
    policy_ok, policy_errors = audit_iam_policy(policy)
    xml_ok, xml_errors = audit_wazuh_aws_wodle(DEFAULT_WODLE_PATH)
    synth = json.loads(DEFAULT_SYNTHETIC_PATH.read_text(encoding="utf-8"))
    synth_ok, synth_errors = validate_synthetic_telemetry(synth)

    print("=" * 70)
    print("AWS INTEGRATION AUDIT & DEMO VERIFICATION (MODULE 3)")
    print("=" * 70)
    print(f"Least-Privilege IAM Policy: {'PASS' if policy_ok else 'FAIL'}")
    for err in policy_errors:
        print(f"  - {err}")
    print(f"Wazuh aws-s3 Wodle XML:     {'PASS' if xml_ok else 'FAIL'}")
    for err in xml_errors:
        print(f"  - {err}")
    print(f"Synthetic AWS Telemetry:    {'PASS' if synth_ok else 'FAIL'}")
    for err in synth_errors:
        print(f"  - {err}")

    if args.demo and synth_ok:
        ct = synth["cloudtrail_events"][0]
        gd = synth["guardduty_findings"][0]
        vf = synth["vpc_flow_logs"][0]
        print("-" * 70)
        print("[+] Sample Synthetic AWS Events:")
        print(f"    - CloudTrail: {ct['eventName']} ({ct['responseElements']['ConsoleLogin']}) from {ct['sourceIPAddress']}")
        print(f"    - GuardDuty:  {gd['type']} (Severity {gd['severity']})")
        print(f"    - VPC Flow:   {vf['action']} {vf['srcaddr']} -> {vf['dstaddr']}:{vf['dstport']}")
    print("=" * 70)

    return 0 if (policy_ok and xml_ok and synth_ok) else 1


if __name__ == "__main__":
    sys.exit(main())
