<!-- tfimpact -->
## tfimpact: it may fail in 1 place, 2 changes destroy data, 3 changes widen exposure, 2 changes interrupt service, 1 change takes away access, 1 minor, 1 routine

**Plan:** 3 to add, 5 to change, 3 to destroy (5 unchanged) · Terraform/OpenTofu 1.13.3 · 16 resources

### What is left behind if it does fail

Terraform does not roll back, and one error does not stop unrelated changes.

- **Stops at:** `aws_vpc_security_group_ingress_rule.office_https`
- **Changed anyway:** `aws_cloudtrail.main`, `aws_cloudwatch_log_group.app`, `aws_route.out`, `aws_s3_bucket.audit`, `aws_s3_bucket_lifecycle_configuration.audit`, `aws_s3_bucket_policy.audit`, `aws_security_group.cache`, `aws_vpc_security_group_ingress_rule.office` and 2 more

### 🔴 Critical (2)

- **`aws_vpc_security_group_ingress_rule.ssh["0.0.0.0/1"]` opens SSH to the internet.** The security group ingress rule is created with ingress for tcp port 22 from 0.0.0.0/1. `0.0.0.0/1` is 1/2 of all IPv4 addresses, so it counts as the internet. _Restrict the source to known CIDR ranges or a security group. If public access is intended, limit it to the listening port and say so in the change._ `PLAN-NET-001`
- **`aws_vpc_security_group_ingress_rule.ssh["128.0.0.0/1"]` opens SSH to the internet.** The security group ingress rule is created with ingress for tcp port 22 from 128.0.0.0/1. `128.0.0.0/1` is 1/2 of all IPv4 addresses, so it counts as the internet. _Restrict the source to known CIDR ranges or a security group. If public access is intended, limit it to the listening port and say so in the change._ `PLAN-NET-001`

### 🟠 High (1)

- **`aws_s3_bucket_lifecycle_configuration.audit` keeps objects for less time, and deletes what is older.** Objects: deleted after 30 days, after 400 days today. What is already past the new limit is deleted soon after the apply, and that cannot be undone. In a versioned bucket an expired object leaves an earlier version behind, until a rule for earlier versions removes that too. _Check the retention that contracts, audits and incident response need. Copy out anything older that must survive before applying._ `PLAN-DATA-003`

### 🟡 Medium (6)

- **`aws_cloudtrail.main` records fewer events.** No longer recorded: read events on AWS::S3::Object in `arn:aws:s3`; write events on AWS::S3::Object in `arn:aws:s3`. An investigation later cannot see events that were never recorded. _Confirm that another trail or data event store records these, or keep them._ `PLAN-EXPOSE-001`
- **`aws_cloudwatch_log_group.app` keeps log events for less time, and deletes what is older.** `retention_in_days` goes from 90 days to 7 days. What is already past the new limit is deleted soon after the apply, and that cannot be undone. _Check the retention that contracts, audits and incident response need. Copy out anything older that must survive before applying._ `PLAN-DATA-003`
- **`aws_route.out`: a route table loses its default route.** The route to `0.0.0.0/0` goes and this plan adds no other. Subnets that use this route table can then reach only the VPC and what has its own route or endpoint: no internet, and no AWS service without an endpoint. _List what the workloads in those subnets call, such as package mirrors, identity providers and AWS APIs, and confirm each has another way out._ `PLAN-NET-002`
- **`aws_s3_bucket_policy.audit` is removed, and the access it gives goes with it.** After this apply: no longer allows `s3:GetObject` on `arn:aws:s3:::fixture-audit-eu-west-2/public/*` for everyone. Anything that relies on this starts to fail with AccessDenied. It holds no Deny statements, so no restriction is lost. A principal in the same account may still have access through its own policies. _Check that nothing uses it first: IAM&#39;s last accessed information shows which services a role, user or policy has called. If it is still needed, keep it in the same change._ `PLAN-IAM-004`
- **`aws_security_group.cache` stops allowing traffic it allows now.** No longer allowed: tcp port 6379 from `aws_security_group.web`. New connections that need this time out. Allowed instead: tcp port 6379 from 10.0.9.0/24. _Check VPC flow logs, or ask who runs the other side, before applying. Use either inline rules or separate rule resources for one group, not both._ `PLAN-NET-002`
- **The apply may fail at `aws_vpc_security_group_ingress_rule.office_https`, when creating it.** `aws_vpc_security_group_ingress_rule.office` has the same `ip_protocol` and is deleted in the same apply, in no fixed order, so the create may run first. Terraform plans this without complaint; the apply stops with `InvalidPermission.Duplicate`. _If this is a rename, add `moved { from = aws_vpc_security_group_ingress_rule.office, to = aws_vpc_security_group_ingress_rule.office_https }` and nothing is destroyed._ `PLAN-FAIL-002`

### ⚪ Low (1)

- **`aws_vpc_security_group_ingress_rule.office` will be destroyed.** The security group ingress rule is destroyed because it is no longer in the configuration. _Confirm nothing outside this configuration still depends on it._ `PLAN-DELETE-001`

### Routine changes (1)

- `aws_s3_bucket.audit`: tags only

<sub>tfimpact test by [InfraEdge](https://infraedgecloud.com) · deterministic, runs on the runner, sends nothing anywhere · sensitive values masked</sub>
