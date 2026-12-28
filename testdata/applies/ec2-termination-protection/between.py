import boto3

c = boto3.client("ec2")
i = c.describe_instances()["Reservations"][0]["Instances"][0]["InstanceId"]
c.modify_instance_attribute(InstanceId=i, DisableApiTermination={"Value": True})
