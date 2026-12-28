<!-- tfimpact -->
## tfimpact: it may fail in 2 places, 1 change destroys data, 1 minor, 1 routine

**Plan:** 2 to add, 0 to change, 2 to destroy (1 move, 2 unchanged) · Terraform/OpenTofu 1.15.5 · 6 resources

### What is left behind if it does fail

Terraform does not roll back, and one error does not stop unrelated changes.

- **Stops at:** `aws_s3_bucket.audit_logs`, `aws_s3_bucket.logs`
- **Never reached:** `aws_s3_bucket_versioning.audit_logs`
- **Changed anyway:** `aws_s3_bucket_versioning.logs`

### 🔴 Critical (1)

- **`aws_s3_bucket.logs` and `aws_s3_bucket.audit_logs` share an identity across a destroy/create pair: possible address rename.** `aws_s3_bucket.logs` will be destroyed because it left the configuration, and `aws_s3_bucket.audit_logs` will be created with the same `bucket` \(&#34;fixture-alb-access-logs-eu-west-2&#34;\). A shared identity suggests a possible address rename; it does not establish that these are the same cloud object. The S3 bucket would be destroyed with it, losing every object and object version in the bucket. _Confirm that both entries refer to the same provider configuration, account, region and cloud object before considering a moved block \(`from = aws_s3_bucket.logs`, `to = aws_s3_bucket.audit_logs`\). Otherwise review the intended migration and any uniqueness constraints on bucket._ `PLAN-RENAME-001`

### 🟡 Medium (2)

- **The apply may fail at `aws_s3_bucket.audit_logs`, when creating it.** `aws_s3_bucket.logs` has the same `bucket` and is deleted in the same apply, in no fixed order, so the create may run first. Terraform plans this without complaint; the apply stops with `BucketAlreadyOwnedByYou`. _If this is a rename, add `moved { from = aws_s3_bucket.logs, to = aws_s3_bucket.audit_logs }` and nothing is destroyed._ `PLAN-FAIL-002`
- **The apply may fail at `aws_s3_bucket.logs`, when deleting it.** `force_destroy` is off, so AWS refuses the delete if the bucket holds any object, or any old version of one. Terraform plans this without complaint; the apply stops with `BucketNotEmpty`. _Check what is in it. If it can all go, set `force_destroy = true` and apply that on its own first._ `PLAN-FAIL-002`

### ⚪ Low (1)

- **`aws_s3_bucket_versioning.logs` will be destroyed.** The S3 bucket versioning is destroyed because it is no longer in the configuration. _Confirm nothing outside this configuration still depends on it._ `PLAN-DELETE-001`

### Routine changes (1)

- `aws_s3_bucket_versioning.audit_logs`: created

### Moved (1)

- `aws_sqs_queue.events` → `aws_sqs_queue.event_queue` (address change only, nothing is recreated)

<sub>tfimpact test by [InfraEdge](https://infraedgecloud.com) · deterministic, runs on the runner, sends nothing anywhere · sensitive values masked</sub>
