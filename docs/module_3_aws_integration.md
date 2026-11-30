# Module 3: AWS Integration Guide (CloudTrail, GuardDuty & VPC Flow Logs)

## 1. What We Are Building & Why (SOC Analyst View)

Cloud attacks look different from workstation malware—attackers target IAM keys, console logins, security groups, and exposed ports. To monitor an AWS environment in a SOC, we ingest three core telemetry streams into Wazuh:

1. **AWS CloudTrail (Control Plane):** Records *who* called *what* AWS API, *when*, and *from which IP* (e.g., failed `ConsoleLogin`, `CreateAccessKey`, `AuthorizeSecurityGroupIngress`).
2. **AWS GuardDuty (Cloud Threat Detection):** AWS's managed threat detector analyzing CloudTrail, VPC Flow, and DNS logs for anomalies (e.g., `Recon:EC2/PortProbeUnprotectedPort`).
3. **VPC Flow Logs (Network Metadata):** Logs `ACCEPT`/`REJECT` metadata for IP traffic entering and leaving your VPC network interfaces.

---

## 2. Least-Privilege IAM Design

Instead of attaching `AdministratorAccess` or `AmazonS3FullAccess`, [`configs/aws/wazuh-soc-least-privilege-policy.json`](../configs/aws/wazuh-soc-least-privilege-policy.json) grants **only**:
- `s3:GetObject`, `s3:ListBucket`, and `s3:GetBucketLocation` scoped specifically to your three lab S3 buckets.
- Read-only `guardduty:List*` and `guardduty:Get*` permissions.
- **No** `s3:PutObject`, **no** `s3:DeleteObject`, and **no** IAM modification rights.

### Setup Steps (Authorized AWS Account Only)
1. Create a dedicated IAM user (e.g., `wazuh-soc-reader`) with **programmatic access only** (no console password) and attach `wazuh-soc-least-privilege-policy.json` (replacing `YOUR_*_BUCKET` with your real bucket names).
2. Configure the AWS profile on your **Wazuh Manager VM** (`wazuh` user / root profile `wazuh-soc-lab`) — **never hardcode keys inside `ossec.conf` or commit `.env`**.
3. Configure CloudTrail, GuardDuty S3 export, and VPC Flow Logs to deliver into their respective lab S3 buckets.
4. Back up `/var/ossec/etc/ossec.conf` on your Wazuh VM, append the `<wodle name="aws-s3">` block from [`configs/aws/wazuh_aws_wodle.xml`](../configs/aws/wazuh_aws_wodle.xml), and restart `wazuh-manager`:
   ```bash
   sudo cp /var/ossec/etc/ossec.conf /var/ossec/etc/ossec.conf.bak.module3
   sudo systemctl restart wazuh-manager
   ```

---

## 3. Cost Awareness & Controls

AWS security services are **not completely free** outside limited free-tier allowances. Always review [`docs/aws-cost-guide.md`](aws-cost-guide.md) before enabling CloudTrail, GuardDuty, and VPC Flow Logs, set an AWS Billing Alert (`$5`), and disable services when finished testing.

---

## 4. Verification & Expected Results

### A. Offline Security Audit & Unit Tests
```bash
.venv/bin/pytest tests/test_module3_aws_unit.py -v
.venv/bin/python tests/verify_aws_integration.py --demo
```

### B. Live Wazuh AWS Wodle Verification (Inside Wazuh VM)
Check Wazuh Manager logs for `aws-s3` ingestion:
```bash
sudo grep -i "aws-s3" /var/ossec/logs/ossec.log | tail -n 20
```
Expected log lines show successful S3 polling without `AccessDenied` errors, and CloudTrail/GuardDuty/VPC Flow events appearing in Wazuh Dashboard.
