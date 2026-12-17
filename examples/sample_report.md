# AWS Security Findings Report

Generated 2026-12-17 20:57 UTC from `sample_findings.json`. Showing the top 10 of 15 active findings.

> **How to read this report.** Findings are ranked by fixed, documented rules, not by AI. The explanations and fix steps were drafted by `us.anthropic.claude-haiku-4-5-20251001-v1:0` on Amazon Bedrock. Review every command before you run it.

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

The S3 bucket "acme-customer-exports" is configured to allow anyone on the internet to download its contents. Since the bucket holds nightly customer data exports marked as confidential, this means customer data is currently exposed to unauthorized access. An attacker could download all customer information without any credentials.

### For engineers

The bucket policy contains a statement that grants the s3:GetObject action to Principal "*", which means any unauthenticated user can read objects in the bucket. This is risky because the bucket contains sensitive customer export data that should only be accessible to authorized internal systems or users. Before fixing this, check CloudTrail for s3:GetObject API calls to see if the public access has been exploited, and verify which internal services or users legitimately need read access so you can replace the overly broad policy with a narrower one that only grants access to those specific principals.

### How to fix

1. Get the current bucket policy for acme-customer-exports and save it: aws s3api get-bucket-policy --bucket acme-customer-exports --region us-east-1 --output text > policy.json
2. Review the policy to identify the public statement (Principal "*" with s3:GetObject) and determine which principals should legitimately have access
3. Create a new policy that grants s3:GetObject only to the specific AWS principals (IAM roles, users, or accounts) that need access, removing the Principal "*" statement
4. Apply the updated policy: aws s3api put-bucket-policy --bucket acme-customer-exports --policy file://policy.json --region us-east-1
5. Enable S3 Block Public Access for the bucket: aws s3api put-public-access-block --bucket acme-customer-exports --public-access-block-configuration 'BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true' --region us-east-1
6. Enable S3 Block Public Access at the account level: aws s3control put-public-access-block --account-id <ACCOUNT_ID> --public-access-block-configuration 'BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true'

---

## 2. S3 bucket is publicly readable through its ACL

**Score:** 100/100 · **Severity:** CRITICAL · **Resource:** `arn:aws:s3:::acme-payroll-archive` (AwsS3Bucket, us-east-1)

**Why it ranks here:** CRITICAL severity (+50), exposed to the internet (+20), production resource (+15), holds sensitive data (+15)

### For leadership

Your S3 bucket containing payroll data is publicly readable on the internet. Anyone with a web browser can download all payroll exports, exposing employee compensation information and creating legal and compliance risk for the company.

### For engineers

The bucket acme-payroll-archive has an ACL that grants READ permission to the AllUsers group, making all objects publicly accessible. This is a critical misconfiguration because the bucket holds sensitive payroll data classified as confidential. Before making changes, verify that no external systems or partners legitimately depend on public read access to this bucket by checking CloudTrail for GetObject calls from unauthenticated principals and reviewing any documented integrations. Then remove the public ACL grant, enforce bucket owner object ownership to prevent objects from being made public via object ACLs, and enable S3 Block Public Access to prevent future public access misconfigurations.

### How to fix

1. Check CloudTrail for unauthenticated GetObject requests to acme-payroll-archive in the past 90 days to confirm no legitimate external access depends on this bucket being public
2. Add a bucket policy that explicitly denies s3:GetObject to Principal '*' as a safety measure: aws s3api put-bucket-policy --bucket acme-payroll-archive --policy '{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::acme-payroll-archive/*"}]}'
3. Remove the public ACL grant: aws s3api put-bucket-acl --bucket acme-payroll-archive --acl private
4. Set Object Ownership to Bucket owner enforced: aws s3api put-bucket-ownership-controls --bucket acme-payroll-archive --ownership-controls '{"Rules":[{"ObjectOwnership":"BucketOwnerEnforced"}]}'
5. Enable S3 Block Public Access on the bucket: aws s3api put-public-access-block --bucket acme-payroll-archive --public-access-block-configuration '{"BlockPublicAcls":true,"IgnorePublicAcls":true,"BlockPublicPolicy":true,"RestrictPublicBuckets":true}'
6. Verify the bucket is no longer public by attempting an unauthenticated request: curl -I https://acme-payroll-archive.s3.amazonaws.com/ and confirm it returns 403 Forbidden

---

## 3. RDS instance is publicly accessible

**Score:** 85/100 · **Severity:** HIGH · **Resource:** `arn:aws:rds:us-east-1:111122223333:db:orders-db` (AwsRdsDbInstance, us-east-1)

**Why it ranks here:** HIGH severity (+35), exposed to the internet (+20), production resource (+15), holds sensitive data (+15)

### For leadership

Your production database containing confidential customer order data is accessible from the internet. Anyone who discovers the database endpoint and guesses valid credentials can read, modify, or delete all orders and customer information in the database.

### For engineers

The RDS instance `orders-db` in us-east-1 has PubliclyAccessible set to true, which assigns it a public IP address and makes it reachable from anywhere on the internet. This is risky because the database holds sensitive data and only network access controls (security groups) and database authentication stand between an attacker and your data. Before disabling public access, verify that all applications connecting to this database are running inside the same VPC or have alternative connectivity (such as a bastion host or VPN), otherwise they will lose access when you make the change.

### How to fix

1. Check your application logs or VPC Flow Logs to confirm that no external systems currently depend on the public endpoint for connectivity
2. Verify that all applications needing database access are deployed in the same VPC as the RDS instance, or have a secure tunnel (bastion, VPN, or AWS Systems Manager Session Manager) configured
3. Run: aws rds modify-db-instance --db-instance-identifier orders-db --no-publicly-accessible --apply-immediately --region us-east-1
4. Wait for the modification to complete by running: aws rds describe-db-instances --db-instance-identifier orders-db --region us-east-1 and checking that ModificationPending is false
5. Test application connectivity to the database endpoint to confirm it still works from inside the VPC
6. Review the security group attached to the RDS instance to ensure it only allows inbound traffic on port 3306 (or your database port) from the application's security group or subnet

---

## 4. Security group allows SSH (port 22) from 0.0.0.0/0

**Score:** 70/100 · **Severity:** HIGH · **Resource:** `arn:aws:ec2:us-east-1:111122223333:security-group/sg-0a1b2c3d4e5f00001` (AwsEc2SecurityGroup, us-east-1)

**Why it ranks here:** HIGH severity (+35), exposed to the internet (+20), production resource (+15)

### For leadership

Your production web server is open to SSH login attempts from anywhere on the internet. An attacker could repeatedly try to guess passwords or exploit SSH vulnerabilities to gain control of the server and access your data or applications.

### For engineers

The security group sg-0a1b2c3d4e5f00001 (web-server) has an inbound rule allowing TCP port 22 from 0.0.0.0/0, which means any IP address on the internet can attempt SSH connections. This is risky because SSH is a common attack vector; compromised credentials or unpatched SSH vulnerabilities could give an attacker shell access to the instance. Before making changes, verify that no automation or on-call processes depend on direct SSH access to this instance, and confirm whether Session Manager or a bastion host is already in use for administration.

### How to fix

1. Identify your admin IP range or CIDR block (for example, your office or VPN subnet)
2. Add a new inbound rule to the security group allowing SSH (port 22) only from your admin IP range: aws ec2 authorize-security-group-ingress --group-id sg-0a1b2c3d4e5f00001 --protocol tcp --port 22 --cidr <ADMIN_IP_RANGE> --region us-east-1
3. Verify the new rule is in place: aws ec2 describe-security-groups --group-ids sg-0a1b2c3d4e5f00001 --region us-east-1
4. Test SSH access from an admin machine within your IP range to confirm it still works
5. Remove the overly permissive rule: aws ec2 revoke-security-group-ingress --group-id sg-0a1b2c3d4e5f00001 --protocol tcp --port 22 --cidr 0.0.0.0/0 --region us-east-1
6. As an alternative or additional layer, consider enabling AWS Systems Manager Session Manager on this instance to eliminate the need for SSH access from the internet

---

## 5. Root account does not have MFA enabled

**Score:** 65/100 · **Severity:** CRITICAL · **Resource:** `AWS::::Account:111122223333` (AwsAccount, us-east-1)

**Why it ranks here:** CRITICAL severity (+50), affects the whole account (+15)

### For leadership

The AWS account's root user—which has complete control over all resources, billing, and security settings—is not protected by multi-factor authentication. If someone gains the root password, they can immediately access everything in the account without needing a second verification step, putting all data, applications, and infrastructure at risk.

### For engineers

The root user for AWS account 111122223333 does not have MFA enabled. The root user has unrestricted permissions across the entire account, including the ability to delete resources, modify security policies, and change billing information. Without MFA, a compromised root password is sufficient for an attacker to gain full account access. Before enabling MFA, verify that you have access to the root account credentials and a method to generate MFA codes (hardware token or authenticator app). Ensure no automation or scripts depend on root user credentials, as MFA will require a code for each login.

### How to fix

1. Sign in to the AWS Management Console as the root user using your account email and password
2. Navigate to the Account menu (top right) and select 'Account'
3. Under 'Security credentials', select 'Multi-factor authentication (MFA)'
4. Choose 'Activate MFA' and select either a hardware MFA device or virtual MFA device (authenticator app)
5. Follow the prompts to scan the QR code or enter the setup key into your authenticator app
6. Enter two consecutive MFA codes to verify the device is working correctly

---

## 6. S3 bucket is publicly readable through its bucket policy

**Score:** 55/100 · **Severity:** HIGH · **Resource:** `arn:aws:s3:::acme-marketing-site` (AwsS3Bucket, us-east-1)

**Why it ranks here:** HIGH severity (+35), exposed to the internet (+20), production resource (+15), data is classified as public (-15)

### For leadership

Your marketing website bucket is configured to let anyone on the internet read files directly from S3. While the data is meant to be public, this approach bypasses your ability to monitor traffic, apply security controls, or prevent abuse. The recommended approach is to serve the content through CloudFront, which gives you visibility and control while still making the site publicly available.

### For engineers

The bucket policy on acme-marketing-site grants s3:GetObject to Principal "*", allowing unauthenticated public access. While the data is tagged as public, direct S3 access bypasses CloudFront's DDoS protection, request logging, and WAF capabilities. Before making changes, verify that no applications or scripts are directly reading from the S3 URL (check CloudTrail S3 data events and S3 server access logs for s3.amazonaws.com requests). Confirm that all traffic should route through CloudFront instead.

### How to fix

1. Create or verify a CloudFront distribution with the S3 bucket as the origin
2. Configure CloudFront with Origin Access Control (OAC) to authenticate requests to S3
3. Update the bucket policy to allow s3:GetObject only from the CloudFront OAC principal
4. Test that your marketing site loads correctly through the CloudFront domain name
5. Update any DNS records or application configurations to point to the CloudFront distribution instead of the S3 bucket URL
6. Remove the Principal "*" from the bucket policy: aws s3api put-bucket-policy --bucket acme-marketing-site --policy '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::cloudfront:user/CloudFront Origin Access Identity <OAC_ID>"},"Action":"s3:GetObject","Resource":"arn:aws:s3:::acme-marketing-site/*"}]}'

---

## 7. Security group allows RDP (port 3389) from 0.0.0.0/0

**Score:** 45/100 · **Severity:** HIGH · **Resource:** `arn:aws:ec2:us-east-1:111122223333:security-group/sg-0a1b2c3d4e5f00004` (AwsEc2SecurityGroup, us-east-1)

**Why it ranks here:** HIGH severity (+35), exposed to the internet (+20), non-production resource (-10)

### For leadership

A security group named "temp-debug" is open to the entire internet on port 3389 (Remote Desktop Protocol). This allows anyone on the internet to attempt to connect to and control any Windows servers using this security group, risking unauthorized access, data theft, or malware installation.

### For engineers

The security group sg-0a1b2c3d4e5f00004 has an inbound rule permitting RDP traffic (TCP port 3389) from 0.0.0.0/0, which means any IPv4 address can initiate a connection. RDP is a remote access protocol that grants interactive control of the operating system, making this rule extremely risky—attackers can brute-force credentials or exploit RDP vulnerabilities to gain shell access. Before removing this rule, verify that no production workloads depend on it by checking the security group's attached instances and any automation that references it. If this is truly a temporary debug resource, the entire security group should be deleted once it is no longer needed.

### How to fix

1. Identify all EC2 instances currently using this security group by running: aws ec2 describe-instances --filters 'Name=instance.group-id,Values=sg-0a1b2c3d4e5f00004' --region us-east-1
2. If instances are still in use, create a new security group with RDP restricted to your admin IP range only: aws ec2 create-security-group --group-name temp-debug-restricted --description 'Restricted RDP access' --region us-east-1
3. Add a new inbound rule to the new security group for RDP from your admin IP: aws ec2 authorize-security-group-ingress --group-id <NEW_SG_ID> --protocol tcp --port 3389 --cidr <ADMIN_IP_RANGE> --region us-east-1
4. Migrate any instances from the old security group to the new one: aws ec2 modify-instance-attribute --instance-id <INSTANCE_ID> --groups <NEW_SG_ID> --region us-east-1
5. Once all instances are migrated, revoke the overly permissive rule: aws ec2 revoke-security-group-ingress --group-id sg-0a1b2c3d4e5f00004 --protocol tcp --port 3389 --cidr 0.0.0.0/0 --region us-east-1
6. If the security group is no longer needed, delete it: aws ec2 delete-security-group --group-id sg-0a1b2c3d4e5f00004 --region us-east-1

---

## 8. IAM access key has not been rotated in over 90 days

**Score:** 35/100 · **Severity:** HIGH · **Resource:** `AKIAIOSFODNN7EXAMPLE` (AwsIamAccessKey, us-east-1)

**Why it ranks here:** HIGH severity (+35)

### For leadership

An automated credential used by the CI/CD pipeline has not been changed in over a year, creating a significant security risk. If this credential is leaked or compromised, an attacker could access your AWS environment and potentially modify infrastructure, steal data, or disrupt services.

### For engineers

The IAM access key AKIAIOSFODNN7EXAMPLE for the deploy-bot user was created 412 days ago and remains active without rotation. Long-lived credentials increase the window of exposure if they are accidentally committed to version control, logged, or exfiltrated. Before rotating this key, verify which applications or CI/CD systems are using it by checking CloudTrail logs for recent API calls from this key, and confirm the deployment pipeline will not break during the transition. Consider whether this key can be replaced with an IAM role and temporary credentials instead, which is more secure.

### How to fix

1. Create a new access key for the deploy-bot user: aws iam create-access-key --user-name deploy-bot
2. Securely provide the new key to the CI/CD pipeline or application that uses it, and update the stored credentials
3. Verify the application is using the new key by checking CloudTrail for successful API calls with the new key ID
4. Deactivate the old key: aws iam update-access-key-status --user-name deploy-bot --access-key-id AKIAIOSFODNN7EXAMPLE --status Inactive
5. Wait 24 hours to confirm no systems are still using the old key
6. Delete the old key: aws iam delete-access-key --user-name deploy-bot --access-key-id AKIAIOSFODNN7EXAMPLE

---

## 9. CloudTrail trail is not logging

**Score:** 35/100 · **Severity:** HIGH · **Resource:** `arn:aws:cloudtrail:us-east-1:111122223333:trail/org-trail` (AwsCloudTrailTrail, us-east-1)

**Why it ranks here:** HIGH severity (+35)

### For leadership

Your AWS account is not recording any API activity because CloudTrail logging is stopped. This means you have no audit trail of who did what in your cloud environment, making it impossible to investigate security incidents, troubleshoot problems, or prove compliance with your policies.

### For engineers

The CloudTrail trail `org-trail` in us-east-1 has logging disabled, so no API calls are being recorded to CloudTrail logs. This is risky because you lose visibility into account activity, cannot detect unauthorized changes, and cannot meet audit or compliance requirements. Before re-enabling logging, verify that the S3 bucket where logs are stored still exists and is accessible, and check that the IAM role has permissions to write to it. Also confirm that the trail's KMS key (if one is configured) is still enabled.

### How to fix

1. Verify the S3 bucket for this trail exists and is accessible: aws s3api head-bucket --bucket <BUCKET_NAME>
2. Check the trail configuration to confirm the S3 bucket and IAM role: aws cloudtrail describe-trails --trail-name org-trail --region us-east-1
3. If the trail is single-Region, update it to multi-Region: aws cloudtrail update-trail --name org-trail --is-multi-region-trail --region us-east-1
4. Enable log file validation: aws cloudtrail update-trail --name org-trail --enable-log-file-validation --region us-east-1
5. Start logging on the trail: aws cloudtrail start-logging --trail-name org-trail --region us-east-1
6. Verify logging is active: aws cloudtrail get-trail-status --trail-name org-trail --region us-east-1 and confirm IsLogging is true

---

## 10. EBS default encryption is not enabled

**Score:** 30/100 · **Severity:** MEDIUM · **Resource:** `AWS::::Account:111122223333` (AwsAccount, us-east-1)

**Why it ranks here:** MEDIUM severity (+15), affects the whole account (+15)

### For leadership

EBS volumes created in this AWS region are not automatically encrypted. This means any new storage volumes attached to servers could expose sensitive data if they are lost, stolen, or accessed by unauthorized parties. Enabling default encryption ensures all future volumes are protected without requiring manual configuration.

### For engineers

EBS default encryption is disabled for the us-east-1 region in account 111122223333. When default encryption is off, new EBS volumes are created unencrypted unless explicitly encrypted at creation time, leaving data at rest unprotected. This is a regional setting that applies to all new volumes created in that region going forward. Before enabling it, verify that no applications or automation scripts depend on unencrypted volumes or have encryption-related conditional logic that might break. Existing unencrypted volumes will not be affected by this change.

### How to fix

1. Open the AWS Management Console and navigate to EC2 > Settings in the us-east-1 region
2. Locate the 'EBS Encryption' setting
3. Click 'Manage' and enable 'EBS Encryption'
4. Select a KMS key for encryption (use the default AWS-managed key if you have no specific requirement)
5. Click 'Update EBS Encryption' to save the change
6. Verify the setting is enabled by returning to EC2 > Settings and confirming EBS Encryption shows as 'Enabled'
