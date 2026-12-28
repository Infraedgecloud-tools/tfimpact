package rules

import (
	"strings"
	"testing"

	"github.com/infraedgecloud-tools/tfimpact/internal/findings"
)

type m = map[string]any

var (
	del     = []string{"delete"}
	create  = []string{"create"}
	replace = []string{"delete", "create"}
	noop    = []string{"no-op"}
)

func count(r *findings.Result, rule string) int {
	n := 0
	for _, f := range r.Findings {
		if f.RuleID == rule {
			n++
		}
	}
	return n
}

// These refusals are documented by AWS but the mock used for testdata/applies
// does not enforce them, so there is no recorded apply behind them.
func TestDocumentedRefusals(t *testing.T) {
	listener := m{"arn": "l", "load_balancer_arn": "lb", "port": 443}
	for name, changes := range map[string][]string{
		"load balancer protection": {rc("aws_lb.a", "aws_lb", del, "", m{"name": "a", "enable_deletion_protection": true}, nil)},
		"user pool protection":     {rc("aws_cognito_user_pool.a", "aws_cognito_user_pool", del, "", m{"name": "a", "deletion_protection": "ACTIVE"}, nil)},
		"two listeners, one port": {
			rc("aws_lb_listener.a", "aws_lb_listener", noop, "", listener, listener),
			rc("aws_lb_listener.b", "aws_lb_listener", create, "", nil, m{"load_balancer_arn": "lb", "port": 443}),
		},
	} {
		if r := analyze(t, wrap(changes...)); count(r, "PLAN-FAIL-001") != 1 || r.Apply.Verdict != findings.ApplyFails {
			t.Errorf("%s: want one certain failure, got\n%s", name, titles(r))
		}
	}
	r := analyze(t, wrap(rc("aws_iam_user.u", "aws_iam_user", del, "", m{"name": "u", "force_destroy": false}, nil)))
	if count(r, "PLAN-FAIL-002") != 1 || r.Apply.Verdict != findings.ApplyMayFail {
		t.Errorf("IAM user: want one conditional failure, got\n%s", titles(r))
	}
}

// Where the plan does not settle the question, tfimpact says nothing.
func TestNoClaimWithoutEvidence(t *testing.T) {
	masked := func(s string) string {
		return strings.Replace(s, `"change":{`, `"change":{"after_sensitive":{"name":true},`, 1)
	}
	role := func(a, name, region string) string {
		return rc(a, "aws_iam_role", create, "", nil, m{"name": name, "region": region})
	}
	providers := `{"format_version":"1.2","resource_changes":[` + role("aws_iam_role.a", "x", "") + "," + role("aws_iam_role.b", "x", "") + `],
		"configuration":{"root_module":{"resources":[
			{"type":"aws_iam_role","name":"a","mode":"managed","provider_config_key":"aws"},
			{"type":"aws_iam_role","name":"b","mode":"managed","provider_config_key":"aws.other_account"}]}}}`
	for name, doc := range map[string]string{
		"different names":   wrap(role("aws_iam_role.a", "x", ""), role("aws_iam_role.b", "y", "")),
		"different regions": wrap(role("aws_iam_role.a", "x", "eu-west-1"), role("aws_iam_role.b", "x", "eu-west-2")),
		"different account": providers,
		// A redacted plan gives every sensitive value the same text.
		"sensitive names": wrap(masked(role("aws_iam_role.a", "x", "")), masked(role("aws_iam_role.b", "x", ""))),
		"no name":         wrap(role("aws_iam_role.a", "", ""), role("aws_iam_role.b", "", "")),
		"protection off":  wrap(rc("aws_lb.a", "aws_lb", del, "", m{"name": "a", "enable_deletion_protection": false}, nil)),
	} {
		if r := analyze(t, doc); count(r, "PLAN-FAIL-001")+count(r, "PLAN-FAIL-002") != 0 || r.Apply.Verdict != findings.ApplyNoBlocker {
			t.Errorf("%s: want no claim, got\n%s", name, titles(r))
		}
	}
}

func TestRefusedDeleteDoesNotClaimTheDataIsLost(t *testing.T) {
	before := m{"identifier": "db", "skip_final_snapshot": false}
	got := titles(analyze(t, wrap(rc("aws_db_instance.db", "aws_db_instance", replace, "", before, before))))
	if strings.Contains(got, "will be destroyed") || !strings.Contains(got, "planned for replacement, which would lose") {
		t.Errorf("got\n%s", got)
	}
}
