"""
Offline Unit & Security Audit Tests for Module 3 (AWS Integration).
"""

import json
from pathlib import Path

from tests.verify_aws_integration import (
    DEFAULT_POLICY_PATH,
    DEFAULT_SYNTHETIC_PATH,
    DEFAULT_WODLE_PATH,
    audit_iam_policy,
    audit_wazuh_aws_wodle,
    validate_synthetic_telemetry,
)


def test_least_privilege_iam_policy_passes_audit():
    """Verify the repo IAM policy is strictly read-only and bucket-scoped."""
    policy = json.loads(DEFAULT_POLICY_PATH.read_text(encoding="utf-8"))
    ok, errors = audit_iam_policy(policy)
    assert ok is True, f"Unexpected IAM audit errors: {errors}"


def test_iam_audit_rejects_wildcard_and_delete_permissions():
    """Ensure overly permissive policies are caught by the security auditor."""
    bad_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["s3:*", "s3:DeleteObject"], "Resource": "*"}
        ],
    }
    ok, errors = audit_iam_policy(bad_policy)
    assert ok is False
    assert len(errors) >= 2


def test_wazuh_aws_wodle_xml_covers_all_three_services_safely():
    """Verify CloudTrail, GuardDuty, and VPC Flow Logs are configured with no secrets."""
    ok, errors = audit_wazuh_aws_wodle(DEFAULT_WODLE_PATH)
    assert ok is True, f"Unexpected XML audit errors: {errors}"


def test_synthetic_aws_events_valid():
    """Verify synthetic CloudTrail, GuardDuty, and VPC Flow Log demo fixtures."""
    data = json.loads(DEFAULT_SYNTHETIC_PATH.read_text(encoding="utf-8"))
    ok, errors = validate_synthetic_telemetry(data)
    assert ok is True, f"Unexpected synthetic data errors: {errors}"
