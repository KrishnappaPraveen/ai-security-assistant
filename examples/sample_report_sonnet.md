# AWS Security Findings Report

Generated 2026-12-17 20:59 UTC from `sample_findings.json`. Showing the top 10 of 15 active findings.

> **How to read this report.** Findings are ranked by fixed, documented rules, not by AI. The explanations and fix steps were drafted by `us.anthropic.claude-sonnet-4-6` on Amazon Bedrock. Review every command before you run it.

## Summary

| # | Score | Severity | Finding | Resource |
|---|------:|----------|---------|----------|
| 1 | 100 | CRITICAL | S3 bucket is publicly readable through its bucket policy | `acme-customer-exports` |
| 2 | 100 | CRITICAL | S3 bucket is publicly readable through its ACL | `acme-payroll-archive` |
| 3 | 85 | HIGH | RDS instance is publicly accessible | `orders-db` |
| 4 | 70 | HIGH | Security group allows SSH (port 22) from 0.0.0.0/0 | `sg-0a1b2c3d4e5f00001` |
| 5 | 65 | CRITICAL | Root account does not have MFA enabled | `111122223333` |
| 6 | 55 | HIGH | S3 bucket is publicly readable through its bucket policy | `acme-marketing-site` |
| 7 | 45 | HIGH | Security group allows RDP (port 3389) from 0.0.0.0/0 | `sg-0a1b2c3d4e5f00004` |
| 8 | 35 | HIGH | IAM access key has not been rotated in over 90 days | `AKIAIOSFODNN7EXAMPLE` |
| 9 | 35 | HIGH | CloudTrail trail is not logging | `org-trail` |
| 10 | 30 | MEDIUM | EBS default encryption is not enabled | `111122223333` |

---

## 1. S3 bucket is publicly readable through its bucket policy

**Score:** 100/100 · **Severity:** CRITICAL · **Resource:** `arn:aws:s3:::acme-customer-exports` (AwsS3Bucket, us-east-1)

**Why it ranks here:** CRITICAL severity (+50), exposed to the internet (+20), production resource (+15), holds sensitive data (+15)

### For leadership

A storage bucket named "acme-customer-exports" that holds confidential customer data is currently readable by anyone on the internet — no login or password required. If discovered by a malicious actor, this could result in a large-scale customer data breach, significant reputational damage, and potential legal liability.

### For engineers

The bucket policy on `acme-customer-exports` contains a statement that grants `s3:GetObject` to `Principal: "*"`, meaning any unauthenticated request can download objects. This is a production bucket tagged `DataClassification: confidential` containing nightly customer data exports, making the exposure critical. Before removing the public statement, confirm which principals legitimately need access by reviewing S3 server access logs (must be enabled on the bucket) or CloudTrail data events (requires explicitly enabling S3 data events in your CloudTrail trail) to identify real read traffic. Also verify no downstream systems or partners rely on anonymous public access before revoking it.

### How to fix

1. Identify the current bucket policy and save a backup: `aws s3api get-bucket-policy --bucket acme-customer-exports --query Policy --output text > acme-customer-exports-policy-backup.json`
2. Edit the saved policy file to remove any statement where `Principal` is `"*"` or `{"AWS": "*"}` and `Effect` is `"Allow"`. Replace anonymous access with a least-privilege statement scoped to specific IAM roles or AWS account IDs (use placeholder `<AUTHORIZED_PRINCIPAL_ARN>` for each legitimate consumer), then apply the updated policy: `aws s3api put-bucket-policy --bucket acme-customer-exports --policy file://acme-customer-exports-policy-backup.json`
3. Enable S3 Block Public Access at the bucket level to prevent any future policy or ACL from re-exposing the bucket: `aws s3api put-public-access-block --bucket acme-customer-exports --public-access-block-configuration 'BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true'`
4. Verify Block Public Access is active on the bucket: `aws s3api get-public-access-block --bucket acme-customer-exports`
5. Confirm the bucket is no longer publicly accessible: `aws s3api get-bucket-policy-status --bucket acme-customer-exports` — the `IsPublic` field should return `false`.
6. Review S3 server access logs or CloudTrail S3 data events (ensure data events are enabled in your trail) for any suspicious `GetObject` activity that may have occurred before this fix, to assess whether data was already accessed by unauthorized parties.

---

## 2. S3 bucket is publicly readable through its ACL

**Score:** 100/100 · **Severity:** CRITICAL · **Resource:** `arn:aws:s3:::acme-payroll-archive` (AwsS3Bucket, us-east-1)

**Why it ranks here:** CRITICAL severity (+50), exposed to the internet (+20), production resource (+15), holds sensitive data (+15)

### For leadership

The company's production payroll archive stored in AWS is fully readable by anyone on the internet, with no login required. This means any person or automated system could download confidential payroll data right now. A breach of this data could expose employee salaries and personal information, leading to serious legal, financial, and reputational harm.

### For engineers

The bucket ACL on acme-payroll-archive contains a grant of READ permission to the AllUsers (http://acs.amazonaws.com/groups/global/AllUsers) group, which is the AWS ACL equivalent of unauthenticated public internet access. This allows any unauthenticated HTTP request to list and download objects. Before remediating, confirm which applications or users rely on this bucket by reviewing S3 server access logs (must be enabled on the bucket) or CloudTrail data events (requires data event logging to be turned on for S3) to ensure no legitimate workload depends on public read. Also verify that Object Ownership is not set to "BucketOwnerEnforced" already, as that would disable ACLs entirely — if it is, the ACL grant may be a ghost and Block Public Access is the primary control to fix.

### How to fix

1. Enable S3 Block Public Access on the bucket to immediately stop public ACL grants from taking effect: aws s3api put-public-access-block --bucket acme-payroll-archive --public-access-block-configuration 'BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true'
2. Set Object Ownership to BucketOwnerEnforced, which disables ACLs entirely and prevents any future ACL-based public grants: aws s3api put-bucket-ownership-controls --bucket acme-payroll-archive --ownership-controls 'Rules=[{ObjectOwnership=BucketOwnerEnforced}]'
3. Verify the public ACL grant is gone by checking the current ACL (expect only the bucket owner): aws s3api get-bucket-acl --bucket acme-payroll-archive
4. Confirm Block Public Access settings are active: aws s3api get-public-access-block --bucket acme-payroll-archive
5. Review S3 server access logs (or CloudTrail S3 data events if enabled) for the bucket to check whether any unexpected external IPs accessed objects during the exposure window, and escalate to your incident response process if sensitive data was accessed.

---

## 3. RDS instance is publicly accessible

**Score:** 85/100 · **Severity:** HIGH · **Resource:** `arn:aws:rds:us-east-1:111122223333:db:orders-db` (AwsRdsDbInstance, us-east-1)

**Why it ranks here:** HIGH severity (+35), exposed to the internet (+20), production resource (+15), holds sensitive data (+15)

> No AI explanation for this finding: fix_steps[5] exceeds 500 characters

### How to fix

Set PubliclyAccessible to false and reach the database from inside the VPC.

---

## 4. Security group allows SSH (port 22) from 0.0.0.0/0

**Score:** 70/100 · **Severity:** HIGH · **Resource:** `arn:aws:ec2:us-east-1:111122223333:security-group/sg-0a1b2c3d4e5f00001` (AwsEc2SecurityGroup, us-east-1)

**Why it ranks here:** HIGH severity (+35), exposed to the internet (+20), production resource (+15)

### For leadership

A production web server is configured to accept remote login connections (SSH) from anywhere on the internet, meaning any attacker worldwide can attempt to break in. If they succeed — through a stolen password, a weak credential, or a software vulnerability — they could take full control of the server, steal data, or disrupt the business. This needs to be fixed promptly because the server is live in production.

### For engineers

Security group sg-0a1b2c3d4e5f00001 (tagged "web-server", env: prod) in us-east-1 has an inbound rule allowing TCP port 22 from 0.0.0.0/0, exposing SSH to the entire internet. This dramatically increases the attack surface for brute-force, credential-stuffing, and exploit attempts against the SSH daemon. Before changing the rule, confirm which IPs or bastion hosts legitimately need SSH access by reviewing VPC Flow Logs (filter on dstPort=22 and the ENIs attached to instances in this SG) and check whether AWS Systems Manager (SSM) Agent is already installed and running on the attached instances, as Session Manager could eliminate the need for SSH entirely. Also verify no automated pipelines (CI/CD, config management) rely on direct SSH to this SG.

### How to fix

1. Add a new, narrower inbound rule that restricts SSH to your known admin IP range before removing the open rule:

aws ec2 authorize-security-group-ingress \
  --group-id sg-0a1b2c3d4e5f00001 \
  --protocol tcp \
  --port 22 \
  --cidr <ADMIN_IP_RANGE>

Replace <ADMIN_IP_RANGE> with your actual admin CIDR (e.g. 203.0.113.10/32 for a single IP).
2. Confirm the new rule is in place:

aws ec2 describe-security-groups \
  --group-ids sg-0a1b2c3d4e5f00001 \
  --query 'SecurityGroups[0].IpPermissions'
3. Remove the overly permissive 0.0.0.0/0 rule:

aws ec2 revoke-security-group-ingress \
  --group-id sg-0a1b2c3d4e5f00001 \
  --protocol tcp \
  --port 22 \
  --cidr 0.0.0.0/0
4. If the attached instances have SSM Agent installed and an appropriate IAM instance profile, consider disabling SSH entirely and using Session Manager instead. Verify SSM connectivity first:

aws ssm describe-instance-information \
  --filters 'Key=tag:Name,Values=web-server'
5. If switching to Session Manager, after confirming access works, remove the SSH inbound rule entirely (step 3 above) and optionally remove port 22 from the instance's network ACL as an additional layer of defence.

---

## 5. Root account does not have MFA enabled

**Score:** 65/100 · **Severity:** CRITICAL · **Resource:** `AWS::::Account:111122223333` (AwsAccount, us-east-1)

**Why it ranks here:** CRITICAL severity (+50), affects the whole account (+15)

### For leadership

The most powerful login in your AWS account — the "root" account that has unlimited access to everything — is not protected by a second verification step (MFA). If an attacker obtains the root password through phishing, a data breach, or credential stuffing, they could immediately take full control of the entire AWS account, delete data, run up costs, or lock out your team with no way to stop them.

### For engineers

The root user for account 111122223333 has no MFA device enrolled. The root user bypasses all IAM policies and SCPs, so a compromised root credential gives an attacker unrestricted access to every service and resource in the account — including the ability to delete CloudTrail logs, remove other IAM users, and close the account. Before enabling MFA, confirm that no automated pipelines or Lambda functions are authenticating as root (they should not be; root programmatic keys should not exist). Check IAM credential report and CloudTrail management events filtered on userIdentity.type = "Root" to verify root is not actively used for day-to-day operations.

### How to fix

1. Sign in to the AWS Management Console as the root user (using the account email address and password) at https://console.aws.amazon.com.
2. Navigate to the top-right account menu → 'Security credentials'. If prompted, choose 'Continue to Security credentials'.
3. Under the 'Multi-factor authentication (MFA)' section, click 'Assign MFA device'.
4. Choose your MFA type: select 'Authenticator app' for a virtual MFA device (e.g., Google Authenticator, Authy) or 'Hardware TOTP token' / 'FIDO security key' for a physical device. AWS recommends a hardware device for root.
5. Follow the on-screen wizard to register the device: scan the QR code (virtual) or enter the serial number (hardware), then enter two consecutive OTP codes to confirm sync.
6. After activation, verify the MFA device appears as 'Assigned' in the Security credentials page, then store the physical device or backup codes in a secure, access-controlled location (e.g., a company safe or secrets vault).

---

## 6. S3 bucket is publicly readable through its bucket policy

**Score:** 55/100 · **Severity:** HIGH · **Resource:** `arn:aws:s3:::acme-marketing-site` (AwsS3Bucket, us-east-1)

**Why it ranks here:** HIGH severity (+35), exposed to the internet (+20), production resource (+15), data is classified as public (-15)

> No AI explanation for this finding: fix_steps[2] exceeds 500 characters

### How to fix

If public access is intended, serve the site through CloudFront with origin access control and keep the bucket private.

---

## 7. Security group allows RDP (port 3389) from 0.0.0.0/0

**Score:** 45/100 · **Severity:** HIGH · **Resource:** `arn:aws:ec2:us-east-1:111122223333:security-group/sg-0a1b2c3d4e5f00004` (AwsEc2SecurityGroup, us-east-1)

**Why it ranks here:** HIGH severity (+35), exposed to the internet (+20), non-production resource (-10)

### For leadership

A temporary development security group called "temp-debug" is configured to allow remote desktop connections to any server using it from anywhere on the internet. This means an attacker anywhere in the world could attempt to log in directly to those servers by guessing or stealing credentials. While this is a non-production environment, a compromised development server can still be used as a foothold to reach other internal systems or sensitive data.

### For engineers

Security group sg-0a1b2c3d4e5f00004 ("temp-debug") in us-east-1 has an inbound rule permitting TCP port 3389 (RDP) from 0.0.0.0/0, exposing any attached EC2 instances to brute-force and credential-stuffing attacks from the entire internet. Before modifying the rule, check which EC2 instances are currently associated with this security group and confirm whether any active RDP sessions or automation depend on it. Also verify whether the group is still needed at all — the "temp-debug" name and dev environment tag suggest it may be a leftover. Check VPC Flow Logs for port 3389 traffic to assess whether the rule is actively being used or has already attracted scanning activity.

### How to fix

1. Identify all EC2 instances currently using this security group and confirm it is safe to modify:
aws ec2 describe-instances --filters 'Name=instance.group-id,Values=sg-0a1b2c3d4e5f00004' --query 'Reservations[*].Instances[*].{ID:InstanceId,State:State.Name}' --region us-east-1
2. Check VPC Flow Logs for any recent inbound traffic on port 3389 to assess active use or scanning. Flow Logs must already be enabled on the VPC or ENI; look for records where dstport=3389 and action=ACCEPT.
3. If RDP access is still needed, add a new inbound rule restricted to your known admin IP range before removing the open rule:
aws ec2 authorize-security-group-ingress --group-id sg-0a1b2c3d4e5f00004 --protocol tcp --port 3389 --cidr <ADMIN_IP_RANGE> --region us-east-1
(Replace <ADMIN_IP_RANGE> with your specific IP or CIDR, e.g. 203.0.113.10/32)
4. Remove the overly permissive 0.0.0.0/0 inbound rule:
aws ec2 revoke-security-group-ingress --group-id sg-0a1b2c3d4e5f00004 --protocol tcp --port 3389 --cidr 0.0.0.0/0 --region us-east-1
5. If the security group is no longer needed (given its 'temp-debug' name), first detach it from all instances, then delete it:
aws ec2 delete-security-group --group-id sg-0a1b2c3d4e5f00004 --region us-east-1

---

## 8. IAM access key has not been rotated in over 90 days

**Score:** 35/100 · **Severity:** HIGH · **Resource:** `AKIAIOSFODNN7EXAMPLE` (AwsIamAccessKey, us-east-1)

**Why it ranks here:** HIGH severity (+35)

### For leadership

An automated credential used by our software deployment system has not been changed in over 400 days, far exceeding the 90-day limit. If this credential were stolen or leaked, an attacker could use it to deploy or modify software on our behalf without detection. Rotating it regularly limits how long a stolen credential remains useful.

### For engineers

IAM access key AKIAIOSFODNN7EXAMPLE, belonging to the IAM user `deploy-bot` (tagged as owned by `ci-pipeline`), was created 412 days ago and remains active. Long-lived static credentials are a high-value target; if exposed via a code repository, logs, or environment variable leak, they provide persistent access until explicitly revoked. Before rotating, confirm exactly which CI/CD pipeline jobs and systems consume this key — check CloudTrail (filter on `userIdentity.accessKeyId = AKIAIOSFODNN7EXAMPLE`) to see recent API calls and identify all callers. Also check whether an IAM role with a trust policy for the CI system could replace this key entirely, which is the preferred long-term fix.

### How to fix

1. Create a new access key for the user: aws iam create-access-key --user-name deploy-bot
2. Update the CI pipeline secret store (e.g., GitHub Actions secrets, Jenkins credentials, or AWS Secrets Manager) with the new key ID and secret before touching the old key.
3. Verify the pipeline runs successfully end-to-end using the new key.
4. Deactivate the old key (do NOT delete yet — this lets you roll back if something breaks): aws iam update-access-key --user-name deploy-bot --access-key-id AKIAIOSFODNN7EXAMPLE --status Inactive
5. Monitor CloudTrail for 24–48 hours to confirm no systems are still calling with the old key: filter on userIdentity.accessKeyId = AKIAIOSFODNN7EXAMPLE and look for any AuthFailure or successful calls.
6. Once confirmed unused, delete the old key: aws iam delete-access-key --user-name deploy-bot --access-key-id AKIAIOSFODNN7EXAMPLE — then evaluate replacing the key entirely with an IAM role assumed by the CI system to eliminate long-lived credentials.

---

## 9. CloudTrail trail is not logging

**Score:** 35/100 · **Severity:** HIGH · **Resource:** `arn:aws:cloudtrail:us-east-1:111122223333:trail/org-trail` (AwsCloudTrailTrail, us-east-1)

**Why it ranks here:** HIGH severity (+35)

### For leadership

The company's audit log for cloud activity has been turned off, meaning no record is being kept of who is doing what inside the AWS environment. Without this log, the business cannot detect unauthorized access, investigate security incidents, or demonstrate accountability for system changes. If a breach or insider threat occurred during this period, there would be no evidence trail to understand what happened.

### For engineers

The CloudTrail trail `arn:aws:cloudtrail:us-east-1:111122223333:trail/org-trail` has logging stopped, meaning no API calls are being recorded to S3 or CloudWatch Logs. This is the account's only trail, so there is a complete blind spot for all control-plane activity. Before restarting logging, confirm the destination S3 bucket still exists and has the correct bucket policy for CloudTrail delivery, and verify that any associated CloudWatch Logs log group and IAM role are still intact. Also check whether the trail is currently configured as multi-Region and whether log file validation is enabled — the finding recommends both be active.

### How to fix

1. Verify the trail's current configuration, including its S3 bucket, multi-Region setting, and log file validation status: aws cloudtrail get-trail --name arn:aws:cloudtrail:us-east-1:111122223333:trail/org-trail --region us-east-1
2. Confirm the destination S3 bucket still exists and has a valid CloudTrail bucket policy before restarting logging: aws s3api get-bucket-policy --bucket <TRAIL_S3_BUCKET_NAME> (replace <TRAIL_S3_BUCKET_NAME> with the bucket name returned in the previous step)
3. If multi-Region logging is not enabled, update the trail to enable it: aws cloudtrail update-trail --name arn:aws:cloudtrail:us-east-1:111122223333:trail/org-trail --is-multi-region-trail --enable-log-file-validation --region us-east-1
4. If multi-Region is already enabled but log file validation is off, enable validation only: aws cloudtrail update-trail --name arn:aws:cloudtrail:us-east-1:111122223333:trail/org-trail --enable-log-file-validation --region us-east-1
5. Start logging on the trail: aws cloudtrail start-logging --name arn:aws:cloudtrail:us-east-1:111122223333:trail/org-trail --region us-east-1
6. Confirm logging is now active and check the latest delivery status: aws cloudtrail get-trail-status --name arn:aws:cloudtrail:us-east-1:111122223333:trail/org-trail --region us-east-1

---

## 10. EBS default encryption is not enabled

**Score:** 30/100 · **Severity:** MEDIUM · **Resource:** `AWS::::Account:111122223333` (AwsAccount, us-east-1)

**Why it ranks here:** MEDIUM severity (+15), affects the whole account (+15)

### For leadership

Any new storage volumes created on our cloud servers in the US East (N. Virginia) region are not automatically encrypted, meaning sensitive data written to those disks could be exposed if the underlying hardware is ever accessed without authorization. This is an account-wide gap — every new volume created by any team or service in this region is affected. Enabling default encryption ensures all future storage is protected without requiring developers to remember to turn it on each time.

### For engineers

EBS default encryption is disabled for account 111122223333 in us-east-1, meaning any newly created EBS volumes (including root volumes from AMI launches) will be unencrypted unless the requester explicitly specifies encryption at creation time. This is a region-level setting, not per-volume, so it affects all future volumes across all services and teams using this account and region. Importantly, this setting does not retroactively encrypt existing volumes — only volumes created after the setting is enabled will be encrypted. Before enabling, confirm which KMS key to use (AWS-managed `aws/ebs` or a customer-managed key); also check whether any existing automation or AMI pipelines have hard dependencies on unencrypted volumes, as encrypted volumes cannot be attached to instance types that don't support encryption (though all current-generation instance types do).

### How to fix

1. Check the current default encryption status for the region: aws ec2 get-ebs-default-kms-key-id --region us-east-1 && aws ec2 get-ebs-encryption-by-default --region us-east-1
2. Decide which KMS key to use. To use the AWS-managed EBS key (aws/ebs), no key change is needed. To use a customer-managed key, set it first: aws ec2 modify-ebs-default-kms-key-id --kms-key-id <YOUR_CMK_KEY_ID_OR_ALIAS> --region us-east-1  (replace <YOUR_CMK_KEY_ID_OR_ALIAS> with your key ID or alias, e.g. alias/my-ebs-key)
3. Enable EBS default encryption for the region: aws ec2 enable-ebs-encryption-by-default --region us-east-1
4. Confirm the setting is active: aws ec2 get-ebs-encryption-by-default --region us-east-1  (expected output: "EbsEncryptionByDefault": true)
5. Verify that any existing unencrypted volumes that hold sensitive data are identified — check the EC2 console or run: aws ec2 describe-volumes --region us-east-1 --filters Name=encrypted,Values=false --query 'Volumes[*].{ID:VolumeId,State:State,Instance:Attachments[0].InstanceId}'  Then create encrypted snapshots and replacement volumes for any that require it.
6. Note: this change is account- and region-scoped by design because the finding is about this region-wide setting. It does not affect other regions — repeat these steps in each region where the finding is raised.
