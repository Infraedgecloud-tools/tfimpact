import boto3

boto3.client("s3").put_object(Bucket="fixture-logs", Key="k", Body=b"x")
