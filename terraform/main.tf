terraform {
  required_version = ">= 1.5.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
    archive = {
      source  = "hashicorp/archive"
      version = "~> 2.4"
    }
  }
}

provider "aws" {
  region = var.aws_region
}

variable "aws_region" {
  description = "AWS Region for deploying CSPM auto-remediation engine"
  type        = string
  default     = "ap-southeast-2"
}

variable "alert_email" {
  description = "SOC security alert email endpoint"
  type        = string
}

# 1. Forensic Audit Log Table (DynamoDB)
resource "aws_dynamodb_table" "security_audit_logs" {
  name         = "SecurityAuditLogs"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "IncidentId"

  attribute {
    name = "IncidentId"
    type = "S"
  }
}

# 2. Real-Time SOC Alerting (SNS Topic + Email Subscription)
resource "aws_sns_topic" "security_alerts" {
  name = "cloud-security-alerts"
}

resource "aws_sns_topic_subscription" "email_alert" {
  topic_arn = aws_sns_topic.security_alerts.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

# 3. Least-Privilege IAM Execution Role for Lambda
resource "aws_iam_role" "remediation_lambda_role" {
  name = "cspm-auto-remediation-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Action    = "sts:AssumeRole"
      Effect    = "Allow"
      Principal = { Service = "://amazonaws.com" }
    }]
  })
}

resource "aws_iam_role_policy" "remediation_least_privilege" {
  name   = "cspm-least-privilege-policy"
  role   = aws_iam_role.remediation_lambda_role.id
  policy = file("${path.module}/../iam_least_privilege_policy.json")
}

# 4. Package & Deploy Lambda Function
data "archive_file" "lambda_zip" {
  type        = "zip"
  source_file = "${path.module}/../lambda_function.py"
  output_path = "${path.module}/lambda_function.zip"
}

resource "aws_lambda_function" "cspm_remediator" {
  filename         = data.archive_file.lambda_zip.output_path
  function_name    = "auto-lock-public-s3"
  role             = aws_iam_role.remediation_lambda_role.arn
  handler          = "lambda_function.lambda_handler"
  runtime          = "python3.12"
  source_code_hash = data.archive_file.lambda_zip.output_base64sha256

  environment {
    variables = {
      SNS_TOPIC_ARN = aws_sns_topic.security_alerts.arn
    }
  }
}

# 5. EventBridge Rules (S3 Public Access + EC2 Security Groups)
resource "aws_cloudwatch_event_rule" "s3_public_access_rule" {
  name        = "catch-s3-public-access-change"
  description = "Trigger remediation when S3 Public Access Block is modified"

  event_pattern = jsonencode({
    source      = ["aws.s3"]
    detail-type = ["AWS API Call via CloudTrail"]
    detail = {
      eventName = ["PutBucketPublicAccessBlock", "DeleteBucketPublicAccessBlock"]
      userIdentity = {
        arn = [{ "anything-but" = { prefix = aws_iam_role.remediation_lambda_role.arn } }]
      }
    }
  })
}

resource "aws_cloudwatch_event_rule" "ec2_security_group_rule" {
  name        = "catch-open-ec2-security-group"
  description = "Trigger remediation when EC2 Security Group ingress is modified"

  event_pattern = jsonencode({
    source      = ["aws.ec2"]
    detail-type = ["AWS API Call via CloudTrail"]
    detail = {
      eventName = ["AuthorizeSecurityGroupIngress"]
    }
  })
}

resource "aws_cloudwatch_event_target" "s3_target" {
  rule      = aws_cloudwatch_event_rule.s3_public_access_rule.name
  target_id = "LambdaCSPMRemediatorS3"
  arn       = aws_lambda_function.cspm_remediator.arn
}

resource "aws_cloudwatch_event_target" "ec2_target" {
  rule      = aws_cloudwatch_event_rule.ec2_security_group_rule.name
  target_id = "LambdaCSPMRemediatorEC2"
  arn       = aws_lambda_function.cspm_remediator.arn
}

resource "aws_lambda_permission" "allow_eventbridge_s3" {
  statement_id  = "AllowExecutionFromEventBridgeS3"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.cspm_remediator.function_name
  principal     = "://amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.s3_public_access_rule.arn
}

resource "aws_lambda_permission" "allow_eventbridge_ec2" {
  statement_id  = "AllowExecutionFromEventBridgeEC2"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.cspm_remediator.function_name
  principal     = "://amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.ec2_security_group_rule.arn
}
