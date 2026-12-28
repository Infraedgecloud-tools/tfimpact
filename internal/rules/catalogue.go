package rules

// RuleInfo documents one rule for `tfimpact rules` and the docs.
type RuleInfo struct {
	ID       string
	Domain   string
	Severity string // range a finding of this rule can carry
	Summary  string
}

// Catalogue lists every rule tfimpact can emit, in display order.
var Catalogue = []RuleInfo{
	{RuleCoverage, "coverage", "low", "A resource type, provider or action combination is unassessed. Generic plan action facts are still reported."},
	{RuleApplyFails, "apply", "high", "The apply cannot finish: a delete AWS or the provider will refuse, a name still taken, a range that overlaps. Terraform plans it without complaint. The report says what a stopped apply leaves behind."},
	{RuleApplyMayFail, "apply", "medium", "The apply stops if something the plan cannot show is true, such as a bucket that is not empty, or if two unordered steps run the wrong way round. The finding names the condition."},
	{RuleLost, "apply", "medium–high", "The apply succeeds, but something the plan calls unchanged is deleted along with a resource replaced under the same name, such as a role's policies."},
	{RuleDataDestroyed, "data", "high–critical", "A resource that holds data is destroyed. Names what is lost and which mitigations (final snapshot, deletion protection, recovery window, backups) apply or are missing."},
	{RuleDataReplaced, "data", "high–critical", "A resource that holds data is destroyed and recreated, with the attribute that forced the replacement."},
	{RuleRename, "change", "high–critical", "A resource was renamed in code without a moved block: one address is destroyed and another is created with the same identity."},
	{RuleReplaced, "availability", "medium–high", "A resource without data is destroyed and recreated; high when the type interrupts service (new DNS name, new IP, dependants recreated)."},
	{RuleDeleted, "change", "low–high", "A resource is destroyed; raised when the resource is protective (a trail, a flow log, a public access block, an OIDC provider)."},
	{RuleDisruptive, "availability", "low–high", "An in-place update that still interrupts service: an instance class change, a user_data change that stops and starts the instance, an identifier change that alters an endpoint."},
	{RulePolicyWidened, "security", "low–critical", "An IAM, trust or resource policy document grants more: wildcard actions, Resource \"*\", Principal \"*\", a removed or loosened condition, a federated trust without a sub condition, or added actions (low)."},
	{RulePolicyUnknown, "security", "low", "An IAM policy document is not known until apply (a data source, a template, another resource's attribute), so it was not assessed. The finding exists so a routine line never stands in for a check that did not run."},
	{RuleAccessGained, "security", "medium–critical", "A role, user, group or permission set is given a broad policy by attachment: AdministratorAccess (critical), IAMFullAccess or PowerUserAccess (high), another full-access policy (medium), or one of your own policies with a wildcard. Other AWS managed policies are listed as not assessed."},
	{RuleAccessLost, "availability", "low–medium", "A principal can do less than before: a policy is detached, a statement removed or narrowed, a condition or Deny added, a principal dropped from a trust or resource policy. Compares everything the principal holds, so moving a statement between policies is not reported."},
	{RuleIngressOpened, "security", "high–critical", "A security group or rule opens ingress to 0.0.0.0/0 or ::/0; critical when the range covers an administrative or database port, or all ports."},
	{RuleAccessClosed, "availability", "low–medium", "Traffic that is allowed now stops: a security group source or rule goes, or a route table loses its default route. Nets everything the plan does to the group, and names rule resources that a new inline block silently undoes."},
	{RuleKeptLess, "data", "medium–high", "Data is kept for a shorter time, and AWS deletes what is already older: an S3 expiry, log retention, backup retention."},
	{RuleExposure, "security", "low–critical", "A protection is turned off or an exposure flag is turned on: public access block, encryption, deletion protection, logging, publicly_accessible, IMDSv1."},
}
