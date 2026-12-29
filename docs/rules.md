# Rules

Every finding carries one of these rule IDs. Suppressions in `.tfimpact.toml` refer to
them, and they never change meaning; a rule that needs different semantics gets a new ID.
`tfimpact rules` prints the same table.

| Rule | Domain | Severity | What it means |
|---|---|---|---|
| `PLAN-COVERAGE-001` | coverage | low | tfimpact has no rules for this change: an AWS type without a knowledge file, another provider, or an action combination it does not recognise. Not raised when only tags change. JSON lists these under `coverage.unassessed`, together with policy documents that could not be read. |
| `PLAN-FAIL-001` | apply | high | The apply cannot finish, and the plan alone shows why. A delete that is refused (deletion or termination protection, no final snapshot, a target group a listener still uses), or a create that collides (a name, rule, route or subnet range already held, or held by the old object under `create_before_destroy`). The report lists what a stopped apply leaves behind. Not raised when a value is unknown, sensitive, or belongs to another provider configuration or region. |
| `PLAN-FAIL-002` | apply | medium | The apply stops if something outside the plan is true (a bucket, repository or zone is not empty; an IAM user has access keys), or if two steps with no fixed order run the wrong way round (a rename without a `moved` block). The finding names the condition. |
| `PLAN-LOST-001` | apply | medium–high | The apply reports success, but something the plan calls unchanged is gone. A policy, permission or bucket setting that refers to its parent by name sees no change when the parent is replaced under the same name; AWS or the provider deletes it with the old parent and nothing makes it again. High when access or protection is lost. |
| `PLAN-DATA-001` | data | high–critical | A resource that holds data is destroyed. The finding names what is lost and which mitigations apply or are missing: final snapshot, deletion protection, point-in-time recovery, recovery window, backups. Critical unless a safeguard is present, then high. |
| `PLAN-DATA-002` | data | high–critical | The same resource is destroyed and recreated. The finding names the attribute that forced the replacement (`replace_paths`) and its before and after values. |
| `PLAN-RENAME-001` | change | high–critical | A resource was renamed in code without a `moved` block. The plan destroys one address and creates another with the same identity attribute (`bucket`, `name`, `identifier`, ...). Critical when the type holds data. Also fires when a `for_each` key or `count` index changes. |
| `PLAN-REPLACE-001` | availability | medium–high | A resource without data is destroyed and recreated. High when the knowledge file says replacement interrupts service: a load balancer's DNS name, a NAT gateway's IP, a security group's attachments, a cluster. Not raised when the knowledge file says the replacement changes nothing outside Terraform (a certificate validation wait, an underscore-named DNS record); those are listed as routine. |
| `PLAN-DELETE-001` | change | low–high | A resource is destroyed. Low by default, since Terraform already says so; raised when the resource is protective (CloudTrail, flow log, public access block, GuardDuty, Config recorder, OIDC provider) or its deletion interrupts service. |
| `PLAN-DISRUPT-001` | availability | low–high | An in-place update that still interrupts service: `instance_class` restarts an RDS instance, `user_data` stops and starts an EC2 instance, `identifier` changes an RDS endpoint hostname, `version` upgrades an EKS control plane, `runtime` starts a Lambda function's code on another language version. The severity comes from the knowledge file. |
| `PLAN-IAM-002` | security | low | An IAM policy document is not known until apply, because it comes from a data source, a template or another resource's attribute. Nothing was assessed, and the finding says so rather than letting a routine line stand in for a check that did not run. |
| `PLAN-IAM-001` | security | low–critical | A policy, trust policy or resource policy document grants more than before: a new wildcard action, `Resource = "*"`, `Principal = "*"` (critical without a restricting condition), a removed condition, a condition widened to a wildcard or from `StringEquals` to `StringLike`, a federated trust with no `sub` condition, a removed `Deny`, or added actions (low). New policies report only high and critical widenings. |
| `PLAN-IAM-003` | security | medium–critical | A role, user, group or permission set is given a broad policy by attachment. `AdministratorAccess` is critical, `IAMFullAccess` and `PowerUserAccess` high, `ReadOnlyAccess`, job-function and other `*FullAccess` policies medium. One of your own policies is judged by its document. Not raised when the principal already had administrator access, or when the policy document is new in this plan (`PLAN-IAM-001` covers that). The content of other AWS managed policies is not in a plan, so those attachments are listed under `coverage.unassessed`. |
| `PLAN-IAM-004` | availability | low–medium | A principal can do less than before: a policy detached, a statement removed or narrowed, a condition or `Deny` added, a principal dropped from a trust or resource policy. It compares everything the plan shows the principal holding, so splitting a policy or moving it from inline to managed is not reported. Low when the principal also gains a policy whose content the plan does not show. Not raised when an attachment or document cannot be read. Permissions boundaries, group membership and organisation policies are not considered. |
| `PLAN-NET-001` | security | high–critical | A security group, security group rule or VPC ingress rule opens ingress to the internet that was not open before. An IPv4 range wider than a `/8` counts as the internet, and so does an IPv6 range wider than a `/16` that is not private, because splitting `0.0.0.0/0` in halves is a known way past checks. Many narrower ranges that add up to the internet are not joined. Critical when the port range covers SSH, RDP, a database port, NFS, SMB, or all ports. |
| `PLAN-NET-002` | availability | low–medium | Traffic that is allowed now stops. A security group no longer allows a source, port or destination, or a route table loses its default route and the plan adds no other. It nets everything the plan does to one group or table, so moving a rule between resources is not reported, nor is a group that is deleted. An inline rule block removes every rule it does not list, so rule resources it undoes are named even when the plan calls them unchanged. Low when only internet ingress closes. Not raised when the new rules are not known until apply. Other security groups on the same machines are not considered. |
| `PLAN-DATA-003` | data | medium–high | Data is kept for less time, and what is already older is deleted. An S3 lifecycle rule expires objects or earlier versions sooner than any rule does today (medium when the configuration is new, silent when the bucket is new), or an attribute listed under `[[retention]]` goes down: log groups, database backups, streams, queues. |
| `PLAN-EXPOSE-001` | security | low–critical | A single attribute moves to an unsafe value or a resource is created with one: public access block flags, `publicly_accessible`, encryption off, deletion protection off, logging off, IMDSv1 allowed, a load balancer made internet-facing, a Lambda invokable by anyone. |

## What is not a finding

- Tag-only updates, no-ops and data source reads are counted and listed as routine.
- Moves (`moved` blocks) are listed under their own heading as address changes.
- Drift (`resource_drift`) is listed under "Changed outside Terraform".
- Creates without an exposure problem are listed as routine, grouped by type.

## Severity ladder

`low` < `medium` < `high` < `critical`. `--fail-on LEVEL` exits 1 when any unsuppressed
finding is at or above LEVEL. Suppressed findings never trip it.

## Knowledge

The rules are generic; what makes them say something useful about AWS is the knowledge
under [`internal/knowledge/aws/`](../internal/knowledge/aws/), one TOML file per resource
type. `tfimpact knowledge` lists the types; `tfimpact knowledge aws_db_instance` shows
one. A resource type without a knowledge file still gets `PLAN-REPLACE-001` and
`PLAN-DELETE-001` with the generic wording.
