package rules

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/infraedgecloud-tools/tfimpact/internal/findings"
	"github.com/infraedgecloud-tools/tfimpact/internal/knowledge"
)

const (
	noOp   = "no-op"
	policy = `{"Statement":[{"Effect":"Allow","Action":["s3:GetObject","s3:PutObject"],"Resource":"arn:aws:s3:::b/*"}]}`
	less   = `{"Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::b/*"}]}`
)

func role(addr, action, before, after string) string {
	var b, a any
	if before != "" {
		b = m{"name": before}
	}
	if after != "" {
		a = m{"name": after}
	}
	return rc(addr, "aws_iam_role", strings.Split(action, "/"), "", b, a)
}

func attach(addr, action string, before, after any) string {
	return rc(addr, "aws_iam_role_policy_attachment", strings.Split(action, "/"), "", before, after)
}

func to(role, arn string) m { return m{"role": role, "policy_arn": arn} }

func TestAccess(t *testing.T) {
	const (
		admin = "arn:aws:iam::aws:policy/AdministratorAccess"
		logs  = "arn:aws-us-gov:iam::aws:policy/CloudWatchLogsReadOnlyAccess"
		own   = "arn:aws:iam::123456789012:policy/own"
	)
	managed := func(action, before, after string) string {
		return rc("aws_iam_policy.own", "aws_iam_policy", []string{action}, "", m{"arn": own, "name": "own", "policy": before}, m{"arn": own, "name": "own", "policy": after})
	}
	for name, tc := range map[string]struct {
		plan string
		want string // the PLAN-IAM-003 and 004 findings, one per line
	}{
		"admin in another partition": {
			wrap(attach("a.x", "create", nil, to("r", "arn:aws-cn:iam::aws:policy/AdministratorAccess"))),
			"critical PLAN-IAM-003 `a.x` gives role `r` broad access",
		},
		"full access to one service": {
			wrap(attach("a.x", "create", nil, to("r", "arn:aws:iam::aws:policy/AmazonS3FullAccess"))),
			"medium PLAN-IAM-003 `a.x` gives role `r` broad access",
		},
		"swapping admin for less": {
			wrap(attach("a.x", "delete/create", to("r", admin), to("r", "arn:aws:iam::aws:policy/PowerUserAccess"))),
			"low PLAN-IAM-004 Role `r` loses permissions it has now",
		},
		"attachment moves to another address": {
			wrap(attach("a.x", "delete", to("r", admin), nil), attach("a.y", "create", nil, to("r", admin))), "",
		},
		"role renamed, attachment follows": {
			wrap(role("aws_iam_role.r", "delete/create", "old", "new"), attach("a.x", "delete/create", to("old", admin), to("new", admin))), "",
		},
		"role and attachment both deleted": {
			wrap(role("aws_iam_role.r", "delete", "r", ""), attach("a.x", "delete", to("r", logs), nil)), "",
		},
		"role stays, attachment deleted": {
			wrap(role("aws_iam_role.r", noOp, "r", "r"), attach("a.x", "delete", to("r", logs), nil)),
			"medium PLAN-IAM-004 `aws_iam_role.r` loses permissions it has now",
		},
		"attachment removed from state only": {
			wrap(attach("a.x", "forget", to("r", logs), nil)), "",
		},
		"policy narrowed for two roles": {
			wrap(managed("update", policy, less), attach("a.x", noOp, to("r", own), to("r", own)), attach("a.y", noOp, to("s", own), to("s", own))),
			"medium PLAN-IAM-004 Role `r` and role `s` lose permissions they have now",
		},
		"policy narrowed, attachments elsewhere": {
			wrap(managed("update", policy, less)), "medium PLAN-IAM-004 `aws_iam_policy.own` allows less than now",
		},
		"narrowed, but another policy covers it": {
			wrap(managed("update", policy, less), attach("a.x", noOp, to("r", own), to("r", own)), attach("a.y", noOp, to("r", admin), to("r", admin))), "",
		},
		"policy widened": {
			wrap(managed("update", less, policy), attach("a.x", noOp, to("r", own), to("r", own))), "",
		},
		"a permission set": {
			wrap(rc("a.x", "aws_ssoadmin_managed_policy_attachment", []string{"create"}, "", nil, m{"permission_set_arn": "arn:ps", "managed_policy_arn": admin})),
			"critical PLAN-IAM-003 `a.x` gives permission set `arn:ps` broad access",
		},
		"one resource for several principals": {
			wrap(rc("a.x", "aws_iam_policy_attachment", []string{"update"}, "", m{"policy_arn": logs, "roles": []string{"r", "s"}, "users": []string{"u"}}, m{"policy_arn": logs, "roles": []string{"r"}, "users": []string{"u"}})),
			"medium PLAN-IAM-004 Role `s` loses permissions it has now",
		},
	} {
		t.Run(name, func(t *testing.T) {
			var got []string
			for _, l := range strings.Split(titles(analyze(t, tc.plan)), "\n") {
				if strings.Contains(l, "PLAN-IAM-003") || strings.Contains(l, "PLAN-IAM-004") {
					got = append(got, l)
				}
			}
			if strings.Join(got, "\n") != tc.want {
				t.Errorf("got:\n%s\nwant:\n%s", strings.Join(got, "\n"), tc.want)
			}
		})
	}
}

// What an attachment gives is a gap, not a clean bill, when the plan does not
// hold the policy.
func TestAttachedPolicyElsewhere(t *testing.T) {
	r := analyze(t, wrap(attach("a.x", "create", nil, to("r", "arn:aws:iam::123456789012:policy/other"))))
	if len(r.Unassessed) != 1 || r.Unassessed[0].Reason != findings.PolicyElsewhere || *r.Unassessed[0].Attribute != "policy_arn" {
		t.Fatalf("unassessed: %+v", r.Unassessed)
	}
}

func TestAccessFollowsReferences(t *testing.T) {
	// Both names are unknown until apply, so only the configuration says what is attached to what.
	doc := `{"format_version":"1.2","terraform_version":"1.15.5","resource_changes":[
	 {"address":"aws_iam_policy.p","mode":"managed","type":"aws_iam_policy","name":"p","provider_name":"aws","change":{"actions":["delete","create"],
	  "before":{"arn":"arn:aws:iam::1:policy/p1","name":"p1","policy":` + quote(policy) + `},"after":{"name":"p2","policy":` + quote(less) + `},"after_unknown":{"arn":true}}},
	 {"address":"aws_iam_role_policy_attachment.a","mode":"managed","type":"aws_iam_role_policy_attachment","name":"a","provider_name":"aws","change":{"actions":["delete","create"],
	  "before":{"role":"r","policy_arn":"arn:aws:iam::1:policy/p1"},"after":{"role":"r"},"after_unknown":{"policy_arn":true}}}],
	 "configuration":{"root_module":{"resources":[
	  {"address":"aws_iam_policy.p","mode":"managed","type":"aws_iam_policy","name":"p","expressions":{}},
	  {"address":"aws_iam_role_policy_attachment.a","mode":"managed","type":"aws_iam_role_policy_attachment","name":"a","expressions":{"policy_arn":{"references":["aws_iam_policy.p.arn","aws_iam_policy.p"]}}}]}}}`
	r := analyze(t, doc)
	var got *findings.Finding
	for i, f := range r.Findings {
		if f.RuleID == RuleAccessLost {
			got = &r.Findings[i]
		}
	}
	if got == nil || !strings.Contains(got.Observed, "no longer allows `s3:PutObject`") || strings.Contains(got.Observed, "GetObject") || strings.Contains(got.Observed, "loses the policy") {
		t.Fatalf("want only s3:PutObject lost:\n%+v", got)
	}

	// The same plan without the reference: what is attached is unknown, so nothing is claimed.
	r = analyze(t, strings.Replace(doc, `"references":["aws_iam_policy.p.arn","aws_iam_policy.p"]`, `"references":["local.x"]`, 1))
	if s := titles(r); strings.Contains(s, "Role `r` loses") {
		t.Fatalf("claimed a loss it cannot know:\n%s", s)
	}
	if len(r.Unassessed) == 0 {
		t.Fatal("the unreadable attachment is not listed as a gap")
	}
}

func TestAccessKeepsValuesOut(t *testing.T) {
	kb, err := knowledge.Load()
	if err != nil {
		t.Fatal(err)
	}
	p := load(t, wrap(
		attach("a.x", "delete", to("secretrole", "arn:aws:iam::aws:policy/SecretPolicy"), nil),
		attach("a.y", "create", nil, to("secretrole", "arn:aws:iam::aws:policy/SecretFullAccess")),
		rc("aws_iam_role_policy.z", "aws_iam_role_policy", []string{"update"}, "", m{"role": "secretrole", "policy": policy}, m{"role": "secretrole", "policy": less})))
	for _, f := range Analyze(p, kb, Options{NoValues: true}).Findings {
		all := f.Title + f.Observed + quote(f.Metadata)
		for _, secret := range []string{"secretrole", "Secret", "s3:", "arn:aws"} {
			if strings.Contains(all, secret) {
				t.Errorf("%s shows %q: %s", f.RuleID, secret, all)
			}
		}
	}
}

func quote(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}
