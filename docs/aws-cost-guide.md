# AWS Cost Guide & Budget Controls (Module 3)

Running cloud security telemetry in a personal AWS account can generate unexpected charges if left running. Follow this guide to understand potential costs and keep your lab spend near zero.

---

## 1. Potential Cost Breakdown by Service

| AWS Service | Free Tier / Trial | Where Costs Can Occur | Lab Cost-Control Action |
| :--- | :--- | :--- | :--- |
| **AWS CloudTrail** | First trail of **management events** in each region is free | Additional trails, **Data Events** (S3 object-level / Lambda), or Insights | Create **only 1** management-event trail; leave Data Events & Insights **OFF** |
| **AWS GuardDuty** | **30-day free trial** for new accounts | After 30 days: billed per GB of CloudTrail, VPC Flow, and DNS logs analyzed | Monitor trial end date; **suspend/disable GuardDuty** immediately after capturing lab findings |
| **VPC Flow Logs** | No permanent free tier for log delivery | Charged per GB ingested to S3 or CloudWatch Logs | Enable **only** on a single small test VPC/subnet during active testing; disable afterward |
| **Amazon S3** | 5 GB standard storage (12-month Free Tier for new accounts) | Storage accumulation & `GET`/`LIST` API requests from frequent polling | Set Wazuh `<interval>10m</interval>` and add an **S3 Lifecycle Rule** to expire objects after **7 days** |
| **AWS KMS (Optional)** | Free tier on some AWS-managed keys | Customer-managed CMK monthly fee (`$1/month` per key) + API calls | Use default SSE-S3 where possible (note: GuardDuty S3 export requires KMS—delete custom keys if unused, noting KMS key deletion has a 7–30 day waiting period) |

*(Exact prices vary by AWS Region; always verify current rates on the official AWS Pricing pages before enabling services.)*

---

## 2. Mandatory Safety Checklist Before Enabling AWS Lab Resources

1. **Create an AWS Billing Alarm / AWS Budget:** Set a `$5 USD` monthly threshold alert in AWS Billing & Cost Management.
2. **Keep Testing Scoped to One Region (`us-east-1`):** Avoid multi-region GuardDuty/Flow Logs unless required.
3. **Teardown After Lab Verification:**
   - Stop VPC Flow Logs on your test VPC.
   - Disable/Suspend GuardDuty once your sample findings are verified in Wazuh.
   - Empty and delete temporary test S3 buckets if no longer needed (keep synthetic sample JSON in `data/synthetic/` for your GitHub demo!).
