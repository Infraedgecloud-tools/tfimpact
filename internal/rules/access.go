package rules

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/infraedgecloud-tools/tfimpact/internal/findings"
	"github.com/infraedgecloud-tools/tfimpact/internal/iampolicy"
	"github.com/infraedgecloud-tools/tfimpact/internal/plan"
)

// attachment says which attributes of a type give a principal a policy that
// exists elsewhere. inline types carry the document themselves.
type attachment struct {
	principal string // the principal's resource type
	by        string // the attribute of the principal that who holds
	who       string
	policy    string
	inline    bool
	lists     bool // who is a list of names
}

var attachments = map[string][]attachment{
	"aws_iam_role_policy_attachment":            {{principal: "aws_iam_role", by: "name", who: "role", policy: "policy_arn"}},
	"aws_iam_user_policy_attachment":            {{principal: "aws_iam_user", by: "name", who: "user", policy: "policy_arn"}},
	"aws_iam_group_policy_attachment":           {{principal: "aws_iam_group", by: "name", who: "group", policy: "policy_arn"}},
	"aws_ssoadmin_managed_policy_attachment":    {{principal: "aws_ssoadmin_permission_set", by: "arn", who: "permission_set_arn", policy: "managed_policy_arn"}},
	"aws_iam_role_policy":                       {{principal: "aws_iam_role", by: "name", who: "role", policy: "policy", inline: true}},
	"aws_iam_user_policy":                       {{principal: "aws_iam_user", by: "name", who: "user", policy: "policy", inline: true}},
	"aws_iam_group_policy":                      {{principal: "aws_iam_group", by: "name", who: "group", policy: "policy", inline: true}},
	"aws_ssoadmin_permission_set_inline_policy": {{principal: "aws_ssoadmin_permission_set", by: "arn", who: "permission_set_arn", policy: "inline_policy", inline: true}},
	"aws_iam_policy_attachment": {
		{principal: "aws_iam_role", by: "name", who: "roles", policy: "policy_arn", lists: true},
		{principal: "aws_iam_user", by: "name", who: "users", policy: "policy_arn", lists: true},
		{principal: "aws_iam_group", by: "name", who: "groups", policy: "policy_arn", lists: true},
	},
}

// broadPolicies are AWS managed policies, by the end of their ARN, that give
// far more than one workload needs. The rest are not judged: their content is
// not in the plan.
var broadPolicies = map[string]struct {
	sev  findings.Severity
	what string
}{
	"AdministratorAccess":                {findings.Critical, "allows every action on every resource in the account"},
	"IAMFullAccess":                      {findings.High, "allows every IAM action, so the holder can give itself administrator access"},
	"PowerUserAccess":                    {findings.High, "allows every action on every resource except IAM, Organizations and account settings"},
	"ReadOnlyAccess":                     {findings.Medium, "reads nearly everything in the account, including the data in S3 buckets and DynamoDB tables"},
	"SecretsManagerReadWrite":            {findings.Medium, "reads and writes every secret in Secrets Manager"},
	"job-function/SystemAdministrator":   {findings.Medium, "manages resources across many services"},
	"job-function/DatabaseAdministrator": {findings.Medium, "manages every database in the account"},
	"job-function/NetworkAdministrator":  {findings.Medium, "manages all networking in the account"},
	"job-function/DataScientist":         {findings.Medium, "manages analytics resources and may pass any role to SageMaker"},
}

var managedARN = regexp.MustCompile(`^arn:aws[a-z-]*:iam::aws:policy/(.+)$`)

func broadManaged(arn string) (sev findings.Severity, what string, ok bool) {
	m := managedARN.FindStringSubmatch(arn)
	if m == nil {
		return "", "", false
	}
	if b, found := broadPolicies[m[1]]; found {
		return b.sev, b.what, true
	}
	if strings.HasSuffix(m[1], "FullAccess") {
		return findings.Medium, "allows every action of the service it is named after, on every resource", true
	}
	return "", "", false
}

// held is one policy a principal has on one side of the plan.
type held struct {
	key  string // the same for the same policy on both sides
	name string // how to show it
	attr string
	c    change
	doc  *iampolicy.Policy // nil when the plan does not show the content
	// hidden is true when the content should be there but is hidden or not known yet.
	hidden bool
	own    bool // the document is first written by this plan
	obj    *object
}

type principal struct {
	name          string
	before, after []held
	// unsure is set when an attachment on the after side cannot be read, so
	// nothing can be said about what the principal no longer has.
	unsure bool
}

// object is one principal or policy resource, under every name it goes by.
type object struct {
	address       string
	kind          plan.Kind
	c             change
	before, after *iampolicy.Policy
	hidden        bool
	compared      bool // for at least one principal that holds it
}

// directory finds the resource an attachment means, whether the plan shows its
// name, its ARN or only a reference.
type directory struct {
	byBlock map[string]*object
	byName  map[string][]named
}

type named struct {
	provider string
	obj      *object
}

func (d *directory) find(typ, value, provider string) *object {
	if ref, ok := strings.CutPrefix(value, "ref:"); ok {
		return d.byBlock[ref[:strings.LastIndex(ref, ".")]]
	}
	for _, n := range d.byName[typ+"|"+value] {
		if n.provider == provider || n.provider == "" || provider == "" {
			return n.obj
		}
	}
	return nil
}

// access works out what each principal can do before and after, and raises
// what it gains by attachment and what it loses. Statements are compared across
// everything the principal holds, so splitting a policy or moving it from
// inline to managed reports nothing.
func (a *analysis) access(changes []change) {
	d := a.directory(changes)
	people := map[string]*principal{}
	var order []string
	get := func(key, name string) *principal {
		p := people[key]
		if p == nil {
			p = &principal{name: name}
			people[key] = p
			order = append(order, key)
		}
		return p
	}
	for _, c := range changes {
		if c.foreign || c.kind == plan.Unknown || c.kind == plan.Read {
			continue
		}
		for _, at := range attachments[c.rc.Type] {
			before := c.rc.Change.Before != nil
			after := c.rc.Change.After != nil && c.kind != plan.Delete
			if c.kind == plan.Forget {
				after = before // it stays in AWS
			}
			if before {
				h := a.holding(c, at, true, d)
				for _, w := range a.whom(c, at, true, d) {
					if w.key != "" {
						p := get(w.key, w.name)
						p.before = append(p.before, h)
					}
				}
			}
			if after {
				old := c.kind == plan.Forget
				h := a.holding(c, at, old, d)
				if h.key == "" {
					a.unassessed(c, findings.KnownAtApply, at.policy)
				}
				for _, w := range a.whom(c, at, old, d) {
					if w.key == "" {
						// Still judge the policy, under the attachment's own address.
						p := get("?"+c.rc.Address, "")
						p.after = append(p.after, h)
						for _, b := range a.whom(c, at, true, d) {
							if b.key != "" {
								get(b.key, b.name).unsure = true
							}
						}
						continue
					}
					p := get(w.key, w.name)
					p.after = append(p.after, h)
					p.unsure = p.unsure || h.key == ""
				}
			}
		}
	}
	seen := map[string]*accessLoss{}
	for _, key := range order {
		p := people[key]
		a.gained(p)
		obj := d.byBlock[key]
		if !p.unsure && (obj == nil || obj.kind != plan.Delete && obj.kind != plan.Create) {
			a.losesAccess(p, seen)
		}
	}
	keys := make([]string, 0, len(seen))
	for k := range seen {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		l := seen[k]
		a.add(a.lostAccess(l.c, l.sev, fmt.Sprintf("%s %s", capitalise(joinAnd(l.names)), plural(len(l.names), "loses permissions it has now", "lose permissions they have now")), l.lines, l.note))
	}
	a.narrowedDocuments(changes, d)
}

func (a *analysis) directory(changes []change) *directory {
	d := &directory{byBlock: map[string]*object{}, byName: map[string][]named{}}
	for _, c := range changes {
		var by []string
		switch c.rc.Type {
		case "aws_iam_role", "aws_iam_user", "aws_iam_group":
			by = []string{"name"}
		case "aws_iam_policy":
			by = []string{"arn", "name"}
		case "aws_ssoadmin_permission_set":
			by = []string{"arn"}
		default:
			continue
		}
		if c.foreign || c.kind == plan.Unknown {
			continue
		}
		obj := &object{address: c.rc.Address, kind: c.kind, c: c}
		provider := a.graph.Provider(plan.ConfigAddress(c.rc.Address))
		var keys []string
		for _, attr := range by {
			if v, ok := known(c.rc.Change.BeforeMap(), nil, c.rc.Change.BeforeSensitive, attr); ok {
				keys = append(keys, c.rc.Type+"|val:"+v)
			}
			if v, ok := known(c.rc.Change.AfterMap(), c.rc.Change.AfterUnknown, c.rc.Change.AfterSensitive, attr); ok {
				keys = append(keys, c.rc.Type+"|val:"+v)
			}
		}
		for _, k := range keys {
			// A delete and a create under one name are the same principal or
			// policy at a new address.
			for _, n := range d.byName[k] {
				if n.provider == provider || n.provider == "" || provider == "" {
					obj = n.obj
					if obj.kind != c.kind && (obj.kind == plan.Delete || obj.kind == plan.Create) {
						obj.kind = plan.Replace
					}
				}
			}
		}
		for _, k := range keys {
			d.byName[k] = append(d.byName[k], named{provider, obj})
		}
		d.byBlock[c.rc.Address] = obj
		if c.rc.Type == "aws_iam_policy" {
			b, okB := a.document(c, true, "policy")
			if c.kind != plan.Create && c.rc.Change.Before != nil {
				obj.before, obj.hidden = b, obj.hidden || !okB
			}
			if c.kind != plan.Delete && c.rc.Change.After != nil {
				n, okA := a.document(c, false, "policy")
				obj.after, obj.hidden = n, obj.hidden || !okA
			}
		}
	}
	// Attachments and policies are looked up by the first address as well.
	for _, obj := range d.byBlock {
		d.byBlock[obj.address] = obj
	}
	return d
}

// document reads a policy document from one side of a change.
func (a *analysis) document(c change, before bool, attr string) (*iampolicy.Policy, bool) {
	vals, unknown, mask := c.rc.Change.AfterMap(), c.rc.Change.AfterUnknown, c.rc.Change.AfterSensitive
	if before {
		vals, unknown, mask = c.rc.Change.BeforeMap(), nil, c.rc.Change.BeforeSensitive
	}
	s, ok := known(vals, unknown, mask, attr)
	if !ok {
		return nil, false
	}
	p, err := iampolicy.Parse(s)
	return p, err == nil
}

type who struct{ key, name string }

// whom names the principals an attachment gives its policy to. An empty key
// means the plan does not show which one.
func (a *analysis) whom(c change, at attachment, before bool, d *directory) []who {
	var values []string
	switch {
	case at.lists:
		vals, unknown, mask := c.rc.Change.AfterMap(), c.rc.Change.AfterUnknown, c.rc.Change.AfterSensitive
		if before {
			vals, unknown, mask = c.rc.Change.BeforeMap(), nil, c.rc.Change.BeforeSensitive
		}
		if masked(mask, at.who) || isUnknown(unknown, at.who) {
			return []who{{}}
		}
		for _, n := range strs(vals[at.who]) {
			values = append(values, "val:"+n)
		}
	default:
		v, ok := a.value(c, before, at.who)
		if !ok || v == "null" {
			return []who{{}}
		}
		values = []string{v}
	}
	var out []who
	for _, v := range values {
		if obj := d.find(at.principal, v, a.graph.Provider(plan.ConfigAddress(c.rc.Address))); obj != nil {
			out = append(out, who{obj.address, "`" + obj.address + "`"})
			continue
		}
		name := strings.TrimPrefix(strings.TrimPrefix(v, "val:"), "ref:")
		if a.opts.NoValues {
			name = "(name hidden)"
		}
		kind := map[string]string{"aws_iam_role": "role", "aws_iam_user": "user", "aws_iam_group": "group"}[at.principal]
		if kind == "" {
			kind = "permission set"
		}
		out = append(out, who{at.principal + "|" + v, kind + " `" + name + "`"})
	}
	return out
}

// holding describes the policy of an attachment on one side.
func (a *analysis) holding(c change, at attachment, before bool, d *directory) held {
	h := held{c: c, attr: at.policy}
	if at.inline {
		doc, ok := a.document(c, before, at.policy)
		h.key, h.name, h.doc, h.hidden, h.own = "inline|"+c.rc.Address, "`"+c.rc.Address+"`", doc, !ok, true
		return h
	}
	v, ok := a.value(c, before, at.policy)
	if !ok || v == "null" {
		h.hidden = true
		return h
	}
	if obj := d.find("aws_iam_policy", v, a.graph.Provider(plan.ConfigAddress(c.rc.Address))); obj != nil {
		h.obj, h.key, h.name, h.hidden, h.own = obj, obj.address, "`"+obj.address+"`", obj.hidden, obj.kind == plan.Create
		h.doc = obj.after
		if before {
			h.doc = obj.before
		}
		if h.doc == nil {
			h.hidden = true
		}
		return h
	}
	arn := strings.TrimPrefix(v, "val:")
	h.key, h.name = arn, "`"+strings.TrimPrefix(arn, "ref:")+"`"
	if m := managedARN.FindStringSubmatch(arn); m != nil {
		h.name = "`" + m[1] + "`"
		if m[1] == "AdministratorAccess" {
			h.doc = &iampolicy.Policy{Statements: []iampolicy.Statement{{Effect: "Allow", Actions: []string{"*"}, Resources: []string{"*"}}}}
		}
	}
	if a.opts.NoValues {
		h.name = "a policy (name hidden)"
	}
	return h
}

func union(hs []held) *iampolicy.Policy {
	var ps []*iampolicy.Policy
	for _, h := range hs {
		ps = append(ps, h.doc)
	}
	return iampolicy.Union(ps...)
}

func has(hs []held, key string) bool {
	for _, h := range hs {
		if h.key == key {
			return true
		}
	}
	return false
}

// gained reports broad policies a principal is given by attachment. A document
// written in the same plan is judged where it is written, by PLAN-IAM-001.
func (a *analysis) gained(p *principal) {
	had := union(p.before)
	for _, h := range p.after {
		if h.own || h.key == "" || has(p.before, h.key) {
			continue
		}
		sev, what, ok := broadManaged(h.key)
		var lines []string
		switch {
		case ok:
			lines = []string{what}
		case h.doc != nil && iampolicy.Admin(h.doc):
			sev, lines = findings.Critical, []string{broadPolicies["AdministratorAccess"].what}
		case h.doc != nil:
			for _, w := range iampolicy.Diff(had, h.doc, iampolicy.Identity) {
				if s, _ := findings.Parse(w.Severity); s.Rank() >= findings.High.Rank() {
					sev, lines = s, append(lines, w.Summary)
				}
			}
		case !h.hidden:
			a.unassessed(h.c, findings.PolicyElsewhere, h.attr)
		}
		if len(lines) == 0 || iampolicy.Admin(had) {
			continue
		}
		if a.opts.NoValues {
			lines = []string{"allows broad access (values hidden)"}
		}
		name := p.name
		if name == "" {
			name = "a principal the plan does not name yet"
		}
		a.add(findings.Finding{
			RuleID: RuleAccessGained, Severity: sev,
			Title:          fmt.Sprintf("`%s` gives %s broad access", h.c.rc.Address, name),
			Observed:       fmt.Sprintf("It attaches %s, which %s.", h.name, strings.Join(lines, "; ")),
			Recommendation: "Attach a policy with only the actions and resources this workload uses. If broad access is intended, say why in the change and who approved it.",
			Domain:         "security", Path: ptr(h.c.rc.Address), Tags: []string{h.c.rc.Type, "iam", "attachment"},
			Metadata: map[string]any{"resource_type": h.c.rc.Type, "attribute": h.attr, "grants": lines},
		})
	}
}

// losesAccess reports what a principal that stays can no longer do.
func (a *analysis) losesAccess(p *principal, seen map[string]*accessLoss) {
	after := union(p.after)
	for _, h := range append(append([]held{}, p.before...), p.after...) {
		if h.hidden {
			return // part of what it holds cannot be read
		}
	}
	for _, h := range p.before {
		if h.obj != nil {
			h.obj.compared = true
		}
	}
	if iampolicy.Admin(after) && !hasDeny(after) {
		return
	}
	var lines []string
	var causes []change
	for _, h := range p.before {
		if h.doc == nil && !has(p.after, h.key) {
			lines = append(lines, "loses the policy "+h.name)
			causes = append(causes, h.c)
		}
	}
	for _, l := range iampolicy.Removed(union(p.before), after) {
		if a.opts.NoValues {
			l = "loses permissions (values hidden)"
		}
		lines = append(lines, l)
	}
	if len(lines) == 0 {
		return
	}
	lines = uniq(lines)
	for _, h := range append(append([]held{}, p.before...), p.after...) {
		if h.c.kind != plan.NoOp && h.c.kind != plan.Forget {
			causes = append(causes, h.c)
		}
	}
	path := a.cause(p, causes)
	var maybe []string
	for _, h := range p.after {
		if h.doc == nil && !has(p.before, h.key) {
			maybe = append(maybe, h.name)
		}
	}
	sev, note := findings.Medium, ""
	if len(maybe) > 0 {
		sev = findings.Low
		note = fmt.Sprintf(" It also gains %s. The plan does not show what that allows, so some of this may still work.", joinAnd(uniq(maybe)))
	}
	key := path.rc.Address + strings.Join(lines, "\n") + note
	if l := seen[key]; l != nil {
		l.names = append(l.names, p.name)
		return
	}
	seen[key] = &accessLoss{path, sev, []string{p.name}, lines, note}
}

// accessLoss is the same loss for every principal that holds the policy.
type accessLoss struct {
	c     change
	sev   findings.Severity
	names []string
	lines []string
	note  string
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// cause picks the resource whose change takes the access away.
func (a *analysis) cause(p *principal, causes []change) change {
	for _, h := range p.before {
		// An unchanged attachment of a policy that changed: the policy did it.
		if h.c.kind == plan.NoOp && h.doc != nil {
			for _, rc := range a.p.ResourceChanges {
				if rc.Address == h.key && rc.Change.Kind() != plan.NoOp {
					return change{rc: rc, kind: rc.Change.Kind()}
				}
			}
		}
	}
	if len(causes) > 0 {
		return causes[0]
	}
	return p.before[0].c
}

func (a *analysis) lostAccess(c change, sev findings.Severity, title string, lines []string, note string) findings.Finding {
	const most = 6
	shown := lines
	if len(shown) > most {
		shown = append(append([]string{}, lines[:most]...), fmt.Sprintf("and %d more", len(lines)-most))
	}
	return findings.Finding{
		RuleID: RuleAccessLost, Severity: sev, Title: title,
		Observed:       fmt.Sprintf("After this apply: %s. Anything that relies on this starts to fail with AccessDenied.%s", strings.Join(shown, "; "), note),
		Recommendation: "Check that nothing uses it first: IAM's last accessed information shows which services a role, user or policy has called. If it is still needed, keep it in the same change.",
		Domain:         "availability", Path: ptr(c.rc.Address), Tags: []string{c.rc.Type, "iam", "access-removed"},
		Metadata: map[string]any{"resource_type": c.rc.Type, "removed": lines},
	}
}

func hasDeny(p *iampolicy.Policy) bool {
	for _, s := range p.Statements {
		if s.Effect == "Deny" {
			return true
		}
	}
	return false
}

// narrowedDocuments covers what principals above do not: trust and resource
// policies, and managed policies whose attachments are not in this plan.
func (a *analysis) narrowedDocuments(changes []change, d *directory) {
	for _, c := range changes {
		if c.know == nil || c.kind != plan.Update && c.kind != plan.Replace {
			continue
		}
		for _, pa := range c.know.Policies {
			if pa.Kind == iampolicy.Identity {
				if obj := d.byBlock[c.rc.Address]; c.rc.Type != "aws_iam_policy" || obj == nil || obj.compared {
					continue
				}
			}
			before, okB := a.document(c, true, pa.Attr)
			after, okA := a.document(c, false, pa.Attr)
			if !okB || !okA {
				continue
			}
			lines := iampolicy.Removed(before, after)
			if len(lines) == 0 {
				continue
			}
			if a.opts.NoValues {
				lines = []string{"allows less (values hidden)"}
			}
			sort.Strings(lines)
			title, note := "`%s`: the resource policy allows less than now", " A principal in the same account may still have access through its own policies."
			switch pa.Kind {
			case iampolicy.Endpoint:
				title, note = "`%s`: less can pass this VPC endpoint", " This covers every workload in the VPC that reaches the service through the endpoint."
			case iampolicy.Trust:
				title, note = "`%s`: fewer principals can assume this role", ""
			case iampolicy.Identity:
				title, note = "`%s` allows less than now", " This plan does not show who has it attached."
			}
			a.add(a.lostAccess(c, findings.Medium, fmt.Sprintf(title, c.rc.Address), lines, note))
		}
	}
}

// policyRemoved reports a resource policy that is deleted as what it is when
// it holds no Deny: access that goes, not a control. Any other policy keeps
// the wording of its knowledge file.
func (a *analysis) policyRemoved(c change) bool {
	if c.know == nil || c.know.Delete == nil || len(c.know.Policies) != 1 || c.know.Policies[0].Kind != iampolicy.Resource {
		return false
	}
	if bucket, _ := c.rc.Change.BeforeMap()["bucket"].(string); c.rc.Type == "aws_s3_bucket_policy" && a.bucketsGone[bucket] {
		return true // the bucket goes too, and that is what gets reported
	}
	doc, ok := a.document(c, true, c.know.Policies[0].Attr)
	if !ok || hasDeny(doc) {
		return false
	}
	lines := iampolicy.Removed(doc, &iampolicy.Policy{})
	if len(lines) == 0 {
		return false
	}
	if a.opts.NoValues {
		lines = []string{"allows less (values hidden)"}
	}
	a.add(a.lostAccess(c, findings.Medium, fmt.Sprintf("`%s` is removed, and the access it gives goes with it", c.rc.Address), lines, " It holds no Deny statements, so no restriction is lost. A principal in the same account may still have access through its own policies."))
	return true
}
