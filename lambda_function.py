import boto3
import json

s3 = boto3.client('s3')

def lambda_handler(event, context):
    print("Received event:", json.dumps(event))
    
    # Extract bucket name from the CloudTrail event
    detail = event.get('detail', {})
    request_params = detail.get('requestParameters', {})
    bucket_name = request_params.get('bucketName')
    
    if not bucket_name:
        print("No bucket name found in event.")
        return {"status": "skipped"}
    
    print(f"Security Alert: Public access settings modified on {bucket_name}. Re-locking now...")
    
    # Force Block Public Access back ON
    s3.put_public_access_block(
        Bucket=bucket_name,
        PublicAccessBlockConfiguration={
            'BlockPublicAcls': True,
            'IgnorePublicAcls': True,
            'BlockPublicPolicy': True,
            'RestrictPublicBuckets': True
        }
    )
    
    print(f"SUCCESS: {bucket_name} has been automatically locked down.")
    return {"status": "remediated", "bucket": bucket_name}
