<!-- tfimpact -->
## tfimpact: 2 changes widen exposure, 3 changes take away access, 2 minor, 3 routine

**Plan:** 5 to add, 2 to change, 2 to destroy (5 unchanged) · Terraform/OpenTofu 1.13.3 · 14 resources

### 🔴 Critical (1)

- **`aws_iam_role_policy_attachment.ci` gives `aws_iam_role.ci` broad access.** It attaches `AdministratorAccess`, which allows every action on every resource in the account. _Attach a policy with only the actions and resources this workload uses. If broad access is intended, say why in the change and who approved it._ `PLAN-IAM-003`

### 🟠 High (1)

- **`aws_iam_role_policy_attachment.wide` gives `aws_iam_role.app` broad access.** It attaches `aws_iam_policy.wide`, which grants `dynamodb:*` on all resources. _Attach a policy with only the actions and resources this workload uses. If broad access is intended, say why in the change and who approved it._ `PLAN-IAM-003`

### 🟡 Medium (3)

- **`aws_iam_role.app` loses permissions it has now.** After this apply: loses the policy `CloudWatchLogsReadOnlyAccess`; no longer allows `sqs:DeleteMessage`, `sqs:ReceiveMessage` on `arn:aws:sqs:eu-west-2:123456789012:jobs`. Anything that relies on this starts to fail with AccessDenied. _Check that nothing uses it first: IAM&#39;s last accessed information shows which services a role, user or policy has called. If it is still needed, keep it in the same change._ `PLAN-IAM-004`
- **`aws_iam_role.worker` loses permissions it has now.** After this apply: no longer allows `sqs:DeleteMessage`, `sqs:ReceiveMessage` on `arn:aws:sqs:eu-west-2:123456789012:jobs`. Anything that relies on this starts to fail with AccessDenied. _Check that nothing uses it first: IAM&#39;s last accessed information shows which services a role, user or policy has called. If it is still needed, keep it in the same change._ `PLAN-IAM-004`
- **`aws_iam_role.worker`: fewer principals can assume this role.** After this apply: no longer names `Service:lambda.amazonaws.com`. Anything that relies on this starts to fail with AccessDenied. _Check that nothing uses it first: IAM&#39;s last accessed information shows which services a role, user or policy has called. If it is still needed, keep it in the same change._ `PLAN-IAM-004`

### ⚪ Low (2)

- **`aws_iam_role_policy.moved` will be destroyed.** The IAM role inline policy is destroyed because it is no longer in the configuration. _Confirm nothing outside this configuration still depends on it._ `PLAN-DELETE-001`
- **`aws_iam_role_policy_attachment.logs` will be destroyed.** The IAM role policy attachment is destroyed because it is no longer in the configuration. _Confirm nothing outside this configuration still depends on it._ `PLAN-DELETE-001`

### Routine changes (3)

- `aws_iam_policy.moved`: created
- `aws_iam_role_policy_attachment.moved`: created
- `aws_iam_role.ci`: created

<sub>tfimpact test by [InfraEdge](https://infraedgecloud.com) · deterministic, runs on the runner, sends nothing anywhere · sensitive values masked</sub>
