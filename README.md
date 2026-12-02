# Automated AWS S3 Public-Access Remediation Engine

An event-driven Cloud Security Posture Management (CSPM) automation pipeline built on AWS that detects unauthorized modifications to S3 bucket public-access settings in real time and automatically re-locks the bucket within seconds.

## Problem Statement
Misconfigured Amazon S3 buckets with public read/write access remain one of the most common causes of enterprise cloud data breaches. Relying on manual audits leaves a critical exposure window between when a misconfiguration occurs and when a security engineer notices it.

## Architecture & Workflow
```text
[S3 Bucket Modified] 
        │
        ▼
[AWS CloudTrail] (Logs S3 API call)
        │
        ▼
[Amazon EventBridge] (Captures S3 management event in real time)
        │
        ▼
[AWS Lambda (Python / Boto3)] (Executes PutPublicAccessBlock API)
        │
        ▼
[S3 Bucket Re-Locked] (All 4 Block Public Access settings enforced)
```

## AWS Services & Tech Stack
* **Compute:** AWS Lambda (Python 3.15, `boto3`)
* **Detection & Routing:** AWS CloudTrail, Amazon EventBridge
* **Storage & Governance:** Amazon S3 (`BlockPublicAccess`), AWS IAM (Least-Privilege Policy)
* **Monitoring:** Amazon CloudWatch Logs

## Setup & Deployment Guide
1. **Enable CloudTrail:** Create a management trail in AWS CloudTrail to capture S3 API activity.
2. **Deploy Lambda Function:** Create a Python Lambda function using `lambda_function.py` and attach the least-privilege permissions defined in `iam_least_privilege_policy.json`.
3. **Configure EventBridge Trigger:** Add an EventBridge rule listening to `AWS API Call via CloudTrail` events from `aws.s3` targeting the Lambda function.
4. **Verify Remediation:** Disable *Block all public access* on a test S3 bucket; EventBridge triggers Lambda within ~3–5 seconds to automatically restore all four public-access blocks.

## Future Enhancements
* Integrate **Amazon SNS** to dispatch real-time email/Slack alerts containing the bucket name, user identity, and timestamp upon remediation.
* Extend EventBridge rules to detect and revoke overly permissive EC2 Security Group rules (`0.0.0.0/0` on SSH port 22).
