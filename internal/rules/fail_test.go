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

// AWS documents an "already exists" error for each of these. The mock enforces few.
func TestNamesHeldByTheOldObject(t *testing.T) {
	for typ, attr := range map[string]string{
		"aws_backup_vault":                  "name",
		"aws_db_subnet_group":               "name",
		"aws_eks_cluster":                   "name",
		"aws_eks_node_group":                "node_group_name",
		"aws_elasticache_cluster":           "cluster_id",
		"aws_elasticache_replication_group": "replication_group_id",
		"aws_kinesis_stream":                "name",
		"aws_msk_cluster":                   "cluster_name",
		"aws_nat_gateway":                   "allocation_id",
		"aws_opensearch_domain":             "domain_name",
		"aws_rds_cluster_instance":          "identifier",
		"aws_redshift_cluster":              "cluster_identifier",
	} {
		same := m{attr: "x", "skip_final_snapshot": true}
		for _, c := range []struct {
			actions []string
			after   m
			want    int
		}{
			{[]string{"create", "delete"}, same, 1},
			{[]string{"create", "delete"}, m{attr: "y", "skip_final_snapshot": true}, 0},
			{replace, same, 0},
		} {
			if r := analyze(t, wrap(rc(typ+".a", typ, c.actions, "", same, c.after))); count(r, "PLAN-FAIL-001") != c.want {
				t.Errorf("%s %v to %v: want %d certain failures, got\n%s", typ, c.actions, c.after[attr], c.want, titles(r))
			}
		}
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

// These go with their parent on AWS, but the mock keeps them.
func TestLostWithTheOldObject(t *testing.T) {
	group := m{"name": "/app", "region": "eu-west-2"}
	filter := func(name string) m { return m{"log_group_name": name, "region": "eu-west-2"} }
	child := func(actions []string, v m) string {
		return rc("aws_cloudwatch_log_metric_filter.f", "aws_cloudwatch_log_metric_filter", actions, "", v, v)
	}
	parent := func(actions []string, after m) string {
		return rc("aws_cloudwatch_log_group.g", "aws_cloudwatch_log_group", actions, "", group, after)
	}
	for name, c := range map[string]struct {
		doc  string
		want int
	}{
		"same name":         {wrap(parent(replace, group), child(noop, filter("/app"))), 1},
		"attached replaced": {wrap(parent(replace, group), child(replace, filter("/app"))), 0},
		"other group":       {wrap(parent(replace, group), child(noop, filter("/other"))), 0},
		"parent unchanged":  {wrap(parent(noop, group), child(noop, filter("/app"))), 0},
		"new name":          {wrap(parent(replace, m{"name": "/new", "region": "eu-west-2"}), child(noop, filter("/app"))), 0},
		"other region":      {wrap(parent(replace, group), child(noop, m{"log_group_name": "/app", "region": "us-east-1"})), 0},
	} {
		r := analyze(t, c.doc)
		if count(r, "PLAN-LOST-001") != c.want || len(r.Apply.Lost) != c.want {
			t.Errorf("%s: want %d, got %v\n%s", name, c.want, r.Apply.Lost, titles(r))
		}
	}
}

// Attached by name, so the delete is refused. Documented by AWS, not enforced by the mock.
func TestReplacementRefusedByWhatIsAttached(t *testing.T) {
	for _, c := range [][4]string{
		{"aws_rds_cluster", "cluster_identifier", "aws_rds_cluster_instance", "cluster_identifier"},
		{"aws_docdb_cluster", "cluster_identifier", "aws_docdb_cluster_instance", "cluster_identifier"},
		{"aws_neptune_cluster", "cluster_identifier", "aws_neptune_cluster_instance", "cluster_identifier"},
		{"aws_eks_cluster", "name", "aws_eks_node_group", "cluster_name"},
		{"aws_db_subnet_group", "name", "aws_db_instance", "db_subnet_group_name"},
		{"aws_cloudwatch_event_rule", "name", "aws_cloudwatch_event_target", "rule"},
	} {
		p, k := m{c[1]: "x", "skip_final_snapshot": true}, m{c[3]: "x"}
		for _, w := range []struct {
			child []string
			want  int
		}{{noop, 1}, {replace, 0}} {
			r := analyze(t, wrap(rc(c[0]+".p", c[0], replace, "", p, p), rc(c[2]+".k", c[2], w.child, "", k, k)))
			got := 0
			for _, f := range r.Findings {
				if f.RuleID == "PLAN-FAIL-001" && f.Address() == c[0]+".p" {
					got++
				}
			}
			if got != w.want {
				t.Errorf("%s with %s %v: want %d certain failures, got\n%s", c[0], c[2], w.child, w.want, titles(r))
			}
		}
	}
}

// With force_destroy the user goes, and its policy with it. The mock lacks an
// API the provider calls on that path.
func TestForcedUserTakesItsPolicies(t *testing.T) {
	user := func(force bool) m { return m{"name": "ci", "force_destroy": force} }
	policy := m{"user": "ci", "name": "deploy"}
	for force, want := range map[bool][2]int{true: {0, 1}, false: {1, 0}} {
		r := analyze(t, wrap(
			rc("aws_iam_user.ci", "aws_iam_user", replace, "", user(force), user(force)),
			rc("aws_iam_user_policy.ci", "aws_iam_user_policy", noop, "", policy, policy)))
		if got := [2]int{count(r, "PLAN-FAIL-001"), count(r, "PLAN-LOST-001")}; got != want {
			t.Errorf("force_destroy %v: want %v refused and lost, got %v\n%s", force, want, got, titles(r))
		}
	}
}
