# Automated AWS Cloud Security Auto-Remediation Engine (CSPM)

An event-driven Cloud Security Posture Management (CSPM) automation pipeline built on AWS that detects high-risk storage and network misconfigurations in real time, automatically remediates them within seconds, logs immutable forensic records to DynamoDB, dispatches instant SOC email alerts via SNS, and provisions cleanly via **Terraform (Infrastructure as Code)**.

## Security Guardrails Implemented
1. **S3 Public Access Enforcement:** Detects `PutBucketPublicAccessBlock` and `DeleteBucketPublicAccessBlock` events and automatically restores all four `BlockPublicAccess` settings.
2. **Tag-Based Exception Handling:** Inspects bucket tags (`SecurityException=Approved`) before enforcing remediation so legitimate static-hosting buckets are exempted and logged without disruption.
3. **EC2 Network Firewall Protection:** Detects `AuthorizeSecurityGroupIngress` calls exposing **SSH (Port 22)** or **RDP (Port 3389)** to `0.0.0.0/0` and automatically revokes the insecure inbound rule.
4. **Loop Prevention & Audit Trail:** Filters out self-triggered remediation events via EventBridge `"anything-but"` rules and `userIdentity.arn` checks, writes immutable incident records to **Amazon DynamoDB**, and publishes real-time alerts via **Amazon SNS**.

## Architecture & Workflow
* **1. Detection:** User modifies S3 public access or opens EC2 Port 22/3389 to `0.0.0.0/0` → **AWS CloudTrail** logs the management API event.
* **2. Routing:** **Amazon EventBridge** matches S3 and EC2 API events in real time and invokes **AWS Lambda**.
* **3. Remediation & Governance:** **Python (`boto3`)** re-locks S3 or revokes the open EC2 ingress rule, writes an immutable audit record to **Amazon DynamoDB**, and sends an instant SOC alert via **Amazon SNS**.

## Proof of Execution
### Event-Driven Architecture in AWS Lambda
![Lambda EventBridge Trigger](lambda-architecture.png)

### Live Auto-Remediation Log (CloudWatch)
![CloudWatch Remediation Success](cloudwatch-remediation-log.png)

## Infrastructure as Code (Terraform)
All AWS resources—including the Lambda function, EventBridge rules, SNS topic, DynamoDB audit table, and Least-Privilege IAM role—are codified inside `terraform/main.tf`:

```bash
cd terraform
terraform init
terraform plan -var="alert_email=your-email@example.com"
terraform apply -var="alert_email=your-email@example.com"
```

## AWS Services & Tech Stack
* **Infrastructure as Code:** Terraform (`hashicorp/aws`)
* **Compute:** AWS Lambda (Python 3.12, `boto3`)
* **Detection & Routing:** AWS CloudTrail, Amazon EventBridge
* **Guardrails:** Amazon S3 (`BlockPublicAccess`), Amazon EC2 (`Security Groups`)
* **Governance & Alerting:** AWS IAM (Least-Privilege JSON Policy), Amazon DynamoDB, Amazon SNS, Amazon CloudWatch Logs
