import boto3

c = boto3.client("route53")
z = c.list_hosted_zones()["HostedZones"][0]["Id"]
c.change_resource_record_sets(HostedZoneId=z, ChangeBatch={"Changes": [{"Action": "CREATE", "ResourceRecordSet": {"Name": "a.fixture.example", "Type": "A", "TTL": 60, "ResourceRecords": [{"Value": "192.0.2.1"}]}}]})
