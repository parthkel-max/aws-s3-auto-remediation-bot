# Automated AWS Cloud Security Auto-Remediation Engine (CSPM)

An event-driven Cloud Security Posture Management (CSPM) automation pipeline built on AWS that detects high-risk storage and network misconfigurations in real time, automatically remediates them within seconds, logs forensic records to DynamoDB, and dispatches instant SOC email alerts via SNS.

## Security Guardrails Implemented
1. **S3 Public Access Enforcement:** Detects `PutBucketPublicAccessBlock` and `DeleteBucketPublicAccessBlock` events and automatically restores all four `BlockPublicAccess` settings.
2. **Tag-Based Exception Handling:** Inspects bucket tags (`SecurityException=Approved`) before enforcing remediation so legitimate static-hosting buckets are exempted and logged without disruption.
3. **EC2 Network Firewall Protection:** Detects `AuthorizeSecurityGroupIngress` calls exposing **SSH (Port 22)** or **RDP (Port 3389)** to `0.0.0.0/0` and automatically revokes the insecure inbound rule.
4. **Loop Prevention & Audit Trail:** Filters out self-triggered remediation events (`userIdentity.arn`) to prevent infinite feedback loops, writes immutable incident records to **Amazon DynamoDB**, and publishes real-time alerts via **Amazon SNS**.

## Architecture & Workflow
* **1. Detection:** User modifies S3 public access or opens EC2 Port 22/3389 to `0.0.0.0/0` → **AWS CloudTrail** logs the management API event.
* **2. Routing:** **Amazon EventBridge** matches S3 and EC2 API events in real time and invokes **AWS Lambda**.
* **3. Remediation & Governance:** **Python (`boto3`)** re-locks S3 or revokes the open EC2 ingress rule, writes an immutable audit record to **Amazon DynamoDB**, and sends an instant SOC alert via **Amazon SNS**.

## Proof of Execution
### Event-Driven Architecture in AWS Lambda
![Lambda EventBridge Trigger](lambda-architecture.png)

### Live Auto-Remediation Log (CloudWatch)
![CloudWatch Remediation Success](cloudwatch-remediation-log.png)

## AWS Services & Tech Stack
* **Compute:** AWS Lambda (Python 3.15, `boto3`)
* **Detection & Routing:** AWS CloudTrail, Amazon EventBridge
* **Guardrails:** Amazon S3 (`BlockPublicAccess`), Amazon EC2 (`Security Groups`)
* **Governance & Alerting:** AWS IAM (Least-Privilege JSON Policy), Amazon DynamoDB, Amazon SNS, Amazon CloudWatch Logs

## Setup & Deployment Guide
1. **Enable CloudTrail:** Create a management trail in AWS CloudTrail to capture S3 and EC2 management API events.
2. **Create SNS Topic & DynamoDB Table:** Create an SNS standard topic (`cloud-security-alerts`) with an email subscription and a DynamoDB table (`SecurityAuditLogs`) with partition key `IncidentId` (`String`).
3. **Deploy Lambda Function:** Create a Python Lambda function using `lambda_function.py`, set the `SNS_TOPIC_ARN` environment variable, and attach the permissions defined in `iam_least_privilege_policy.json`.
4. **Configure EventBridge Triggers:** Attach EventBridge rules listening to `AWS API Call via CloudTrail` events for both `aws.s3` and `aws.ec2`.
