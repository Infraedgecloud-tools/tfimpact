# Recorded applies

Each directory is one change and what happened when Terraform applied it.

| File | What it is |
|---|---|
| `before.tf` | The configuration applied first |
| `between.py` | Something done outside Terraform, such as putting an object in a bucket (some scenarios) |
| `after.tf` | The configuration being changed to |
| `plan.json` | The plan, from `terraform show -json` |
| `outcome.json` | What applying that exact plan did: the steps that failed, the steps that completed, the errors, and what a second plan found had vanished |

`generate.sh` writes the last two. Never edit them by hand: `TestAppliesMatchPrediction` compares them with
what tfimpact says about the plan. It fails if an apply failed and no `PLAN-FAIL` finding named the step, if a
`PLAN-FAIL-001` finding named a step that worked, if the account of what is left behind is wrong, or if
`PLAN-LOST-001` did not name exactly what had vanished after an apply that finished.

Scenarios ending in `-ok` must apply cleanly. Most are the fixed version of a failing one.

The applies run against [moto](https://github.com/getmoto/moto), a mock of AWS, not AWS itself. It is more
forgiving than AWS. Two consequences:

- Some refusals AWS documents are not enforced by moto, so they have rules but no recording: load balancer and
  Cognito deletion protection, two listeners on one port, IAM users that still have access keys. Unit tests in
  `internal/rules/fail_test.go` cover the rules.
- `ec2-termination-protection` sets the protection again in `between.py`, because moto ignores it at launch.
