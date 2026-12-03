import boto3
import json
import os
import uuid
from datetime import datetime, timezone

s3 = boto3.client('s3')
sns = boto3.client('sns')
dynamodb = boto3.resource('dynamodb')

SNS_TOPIC_ARN = os.environ.get('SNS_TOPIC_ARN')
AUDIT_TABLE = dynamodb.Table('SecurityAuditLogs')

def lambda_handler(event, context):
    detail = event.get('detail', {})
    event_name = detail.get('eventName', '')
    request_params = detail.get('requestParameters') or {}
    bucket_name = request_params.get('bucketName')
    
    # Extract actor ARN first to prevent infinite self-remediation loops!
    user_identity = detail.get('userIdentity', {})
    actor = user_identity.get('arn', 'Unknown')
    
    # CRITICAL FIX: Ignore events caused by this Lambda function itself
    if 'auto-lock-public-s3' in actor:
        print("Ignoring self-triggered remediation event to prevent infinite loop.")
        return {"status": "ignored_self_event"}
    
    # Only act when public access settings are modified or deleted
    if not bucket_name or event_name not in ['PutBucketPublicAccessBlock', 'DeleteBucketPublicAccessBlock']:
        return {"status": "skipped", "event": event_name}
    
    source_ip = detail.get('sourceIPAddress', 'Unknown')
    region = detail.get('awsRegion', 'Unknown')
    timestamp = datetime.now(timezone.utc).isoformat()
    incident_id = str(uuid.uuid4())
    
    # 1. Auto-remediate: Force Block Public Access back ON
    s3.put_public_access_block(
        Bucket=bucket_name,
        PublicAccessBlockConfiguration={
            'BlockPublicAcls': True,
            'IgnorePublicAcls': True,
            'BlockPublicPolicy': True,
            'RestrictPublicBuckets': True
        }
    )
    
    # 2. Save immutable forensic record to DynamoDB
    AUDIT_TABLE.put_item(
        Item={
            'IncidentId': incident_id,
            'Timestamp': timestamp,
            'ResourceType': 'S3Bucket',
            'ResourceName': bucket_name,
            'EventTriggered': event_name,
            'ActorARN': actor,
            'SourceIP': source_ip,
            'Region': region,
            'ActionTaken': 'Re-enabled BlockPublicAccess'
        }
    )
    
    # 3. Dispatch real-time SOC email alert via SNS
    alert_message = (
        f"CLOUD SECURITY AUTO-REMEDIATION ALERT\n"
        f"-------------------------------------\n"
        f"Incident ID : {incident_id}\n"
        f"Time (UTC)  : {timestamp}\n"
        f"S3 Bucket   : {bucket_name}\n"
        f"Event       : {event_name}\n"
        f"Modified By : {actor}\n"
        f"Source IP   : {source_ip}\n"
        f"Action Taken: BlockPublicAccess automatically re-enabled."
    )
    
    if SNS_TOPIC_ARN:
        sns.publish(
            TopicArn=SNS_TOPIC_ARN,
            Subject=f"[SECURITY ALERT] Public S3 Bucket Auto-Locked: {bucket_name}",
            Message=alert_message
        )
    
    print(f"SUCCESS: Remediated {bucket_name}, logged to DynamoDB ({incident_id}), and sent SNS alert.")
    return {"status": "remediated", "incident_id": incident_id}
