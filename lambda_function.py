import boto3
import json
import os
import uuid
from datetime import datetime, timezone

s3 = boto3.client('s3')
ec2 = boto3.client('ec2')
sns = boto3.client('sns')
dynamodb = boto3.resource('dynamodb')

SNS_TOPIC_ARN = os.environ.get('SNS_TOPIC_ARN')
AUDIT_TABLE = dynamodb.Table('SecurityAuditLogs')

def is_bucket_exempt(bucket_name):
    """Check if bucket has SecurityException=Approved tag."""
    try:
        response = s3.get_bucket_tagging(Bucket=bucket_name)
        for tag in response.get('TagSet', []):
            if tag['Key'] == 'SecurityException' and tag['Value'] == 'Approved':
                return True
    except Exception:
        pass
    return False

def log_and_alert(resource_type, resource_name, event_name, actor, source_ip, region, action_taken):
    timestamp = datetime.now(timezone.utc).isoformat()
    incident_id = str(uuid.uuid4())
    
    AUDIT_TABLE.put_item(
        Item={
            'IncidentId': incident_id,
            'Timestamp': timestamp,
            'ResourceType': resource_type,
            'ResourceName': resource_name,
            'EventTriggered': event_name,
            'ActorARN': actor,
            'SourceIP': source_ip,
            'Region': region,
            'ActionTaken': action_taken
        }
    )
    
    if SNS_TOPIC_ARN:
        alert_message = (
            f"CLOUD SECURITY AUTO-REMEDIATION ALERT\n"
            f"-------------------------------------\n"
            f"Incident ID  : {incident_id}\n"
            f"Time (UTC)   : {timestamp}\n"
            f"Resource Type: {resource_type}\n"
            f"Resource Name: {resource_name}\n"
            f"Event        : {event_name}\n"
            f"Modified By  : {actor}\n"
            f"Source IP    : {source_ip}\n"
            f"Action Taken : {action_taken}"
        )
        sns.publish(
            TopicArn=SNS_TOPIC_ARN,
            Subject=f"[SECURITY ALERT] {resource_type} Guardrail Triggered: {resource_name}",
            Message=alert_message
        )
    return incident_id

def lambda_handler(event, context):
    detail = event.get('detail', {})
    event_name = detail.get('eventName', '')
    request_params = detail.get('requestParameters') or {}
    actor = detail.get('userIdentity', {}).get('arn', 'Unknown')
    source_ip = detail.get('sourceIPAddress', 'Unknown')
    region = detail.get('awsRegion', 'Unknown')
    
    # Prevent infinite self-remediation loops
    if 'auto-lock-public-s3' in actor:
        return {"status": "ignored_self_event"}
    
    # --- GUARDRAIL 1: S3 Public Access Protection ---
    if event_name in ['PutBucketPublicAccessBlock', 'DeleteBucketPublicAccessBlock']:
        bucket_name = request_params.get('bucketName')
        if not bucket_name:
            return {"status": "skipped"}
        
        if is_bucket_exempt(bucket_name):
            inc_id = log_and_alert('S3Bucket', bucket_name, event_name, actor, source_ip, region, 'Skipped: Approved SecurityException tag')
            return {"status": "exempted", "incident_id": inc_id}
        
        s3.put_public_access_block(
            Bucket=bucket_name,
            PublicAccessBlockConfiguration={
                'BlockPublicAcls': True,
                'IgnorePublicAcls': True,
                'BlockPublicPolicy': True,
                'RestrictPublicBuckets': True
            }
        )
        inc_id = log_and_alert('S3Bucket', bucket_name, event_name, actor, source_ip, region, 'Re-enabled BlockPublicAccess')
        return {"status": "remediated_s3", "incident_id": inc_id}
    
    # --- GUARDRAIL 2: EC2 Security Group Open SSH/RDP Protection ---
    if event_name == 'AuthorizeSecurityGroupIngress':
        sg_id = request_params.get('groupId')
        ip_permissions = request_params.get('ipPermissions', {}).get('items', [])
        revoked_ports = []
        
        for perm in ip_permissions:
            from_port = perm.get('fromPort')
            to_port = perm.get('toPort')
            ip_ranges = perm.get('ipRanges', {}).get('items', [])
            
            # Check if SSH (22) or RDP (3389) is exposed to 0.0.0.0/0
            is_risky_port = (from_port == 22 or from_port == 3389 or to_port == 22 or to_port == 3389)
            is_world_open = any((r.get('cidrIp') == '0.0.0.0/0' or r.get('cidrIpv4') == '0.0.0.0/0') for r in ip_ranges)
            
            if is_risky_port and is_world_open and sg_id:
                ec2.revoke_security_group_ingress(
                    GroupId=sg_id,
                    IpPermissions=[{
                        'IpProtocol': perm.get('ipProtocol', 'tcp'),
                        'FromPort': from_port,
                        'ToPort': to_port,
                        'IpRanges': [{'CidrIp': '0.0.0.0/0'}]
                    }]
                )
                revoked_ports.append(str(from_port))
        
        if revoked_ports:
            action = f"Revoked 0.0.0.0/0 access on port(s): {', '.join(revoked_ports)}"
            inc_id = log_and_alert('EC2SecurityGroup', sg_id, event_name, actor, source_ip, region, action)
            return {"status": "remediated_sg", "incident_id": inc_id}
    
    return {"status": "skipped", "event": event_name}
