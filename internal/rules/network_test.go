package rules

import (
	"strings"
	"testing"
)

type obj = map[string]any

func sgRule(name, action string, before, after any) string {
	return rc("aws_vpc_security_group_ingress_rule."+name, "aws_vpc_security_group_ingress_rule", []string{action}, "", before, after)
}

func from(cidr string) obj {
	return obj{"security_group_id": "sg-1", "ip_protocol": "tcp", "from_port": 5432.0, "to_port": 5432.0, "cidr_ipv4": cidr}
}

func expect(t *testing.T, doc string, want, never []string) {
	t.Helper()
	got := titles(analyze(t, doc))
	for _, w := range want {
		if !strings.Contains(got, w) {
			t.Errorf("wanted %q in:\n%s", w, got)
		}
	}
	for _, n := range never {
		if strings.Contains(got, n) {
			t.Errorf("did not want %q in:\n%s", n, got)
		}
	}
}

func TestWorldRanges(t *testing.T) {
	for cidr, want := range map[string]bool{
		"0.0.0.0/0": true, "0.0.0.0/1": true, "128.0.0.0/1": true, "::/0": true, "2000::/3": true,
		"10.0.0.0/8": false, "172.16.0.0/12": false, "203.0.113.0/24": false, "fc00::/7": false, "2001:db8::/32": false, "": false, "sg-1": false,
	} {
		if isWorld(cidr) != want {
			t.Errorf("isWorld(%q) = %v", cidr, !want)
		}
	}
}

func TestInternetSplitInHalves(t *testing.T) {
	expect(t, wrap(sgRule("a", "create", nil, from("0.0.0.0/1")), sgRule("b", "create", nil, from("128.0.0.0/1"))),
		[]string{"critical PLAN-NET-001 `aws_vpc_security_group_ingress_rule.a`", "critical PLAN-NET-001 `aws_vpc_security_group_ingress_rule.b`"}, nil)
	// Narrower than before is not newly open.
	expect(t, wrap(sgRule("a", "update", from("0.0.0.0/0"), from("0.0.0.0/1"))), nil, []string{"PLAN-NET-001"})
}

func TestAccessClosed(t *testing.T) {
	closed := []string{"PLAN-NET-002"}
	narrow := from("10.0.1.0/24")
	expect(t, wrap(sgRule("a", "delete", from("10.0.0.0/16"), nil)), []string{"medium PLAN-NET-002"}, []string{"PLAN-DELETE-001"})
	expect(t, wrap(sgRule("a", "update", from("10.0.0.0/16"), narrow)), closed, nil)
	// Closing the internet is usually the point.
	expect(t, wrap(sgRule("a", "delete", from("0.0.0.0/0"), nil)), []string{"low PLAN-NET-002"}, nil)
	// Moved to another resource, covered by a wider rule that stays, widened, or
	// deleted with its group: nothing is lost.
	expect(t, wrap(sgRule("a", "delete", narrow, nil), sgRule("b", "create", nil, narrow)), nil, closed)
	expect(t, wrap(sgRule("a", "delete", narrow, nil), sgRule("b", "no-op", from("10.0.0.0/16"), from("10.0.0.0/16"))), nil, closed)
	expect(t, wrap(sgRule("a", "update", narrow, from("10.0.0.0/16"))), nil, closed)
	expect(t, wrap(sgRule("a", "delete", narrow, nil),
		rc("aws_security_group.g", "aws_security_group", []string{"delete"}, "", obj{"id": "sg-1"}, nil)), nil, closed)
}

func TestInlineBlockUndoesRuleResources(t *testing.T) {
	inline := func(cidrs ...any) obj {
		return obj{"id": "sg-1", "ingress": []any{obj{"protocol": "tcp", "from_port": 5432.0, "to_port": 5432.0, "cidr_blocks": cidrs}}}
	}
	kept := from("10.0.0.0/16")
	r := analyze(t, wrap(
		rc("aws_security_group.db", "aws_security_group", []string{"update"}, "", inline("10.0.0.0/16"), inline("10.9.0.0/16")),
		sgRule("app", "no-op", kept, kept)))
	for _, f := range r.Active() {
		if f.RuleID == RuleAccessClosed {
			if !strings.Contains(f.Observed, "`aws_vpc_security_group_ingress_rule.app`") {
				t.Errorf("the rule resource it undoes is not named: %s", f.Observed)
			}
			return
		}
	}
	t.Fatalf("no finding:\n%s", titles(r))
}

// A swap says what it was swapped for, and only the rules that take something
// away are named. The other deleted rule is still reported on its own.
func TestAccessClosedNamesItsCause(t *testing.T) {
	r := analyze(t, wrap(
		sgRule("gone", "delete", from("10.1.0.0/16"), nil),
		sgRule("moved", "delete", from("10.2.0.0/16"), nil),
		sgRule("new", "create", nil, from("10.2.0.0/16")),
		sgRule("other", "create", nil, from("10.3.0.0/16"))))
	for _, f := range r.Active() {
		if f.RuleID == RuleAccessClosed {
			if !strings.Contains(f.Observed, "ingress_rule.gone`") || strings.Contains(f.Observed, "ingress_rule.moved`") || !strings.Contains(f.Observed, "Allowed instead: tcp port 5432 from 10.3.0.0/16.") {
				t.Errorf("observed: %s", f.Observed)
			}
		}
	}
	expect(t, wrap(sgRule("gone", "delete", from("10.1.0.0/16"), nil), sgRule("moved", "delete", from("10.2.0.0/16"), nil), sgRule("new", "create", nil, from("10.2.0.0/16"))),
		[]string{"PLAN-NET-002", "PLAN-DELETE-001 `aws_vpc_security_group_ingress_rule.moved`"}, nil)
}

func TestDefaultRoute(t *testing.T) {
	route := func(name, action, table, dest string) string {
		v := obj{"route_table_id": table, "destination_cidr_block": dest, "nat_gateway_id": "nat-1"}
		if action == "delete" {
			return rc("aws_route."+name, "aws_route", []string{action}, "", v, nil)
		}
		return rc("aws_route."+name, "aws_route", []string{action}, "", nil, v)
	}
	out := route("out", "delete", "rtb-1", "0.0.0.0/0")
	expect(t, wrap(out), []string{"medium PLAN-NET-002"}, []string{"PLAN-DELETE-001"})
	expect(t, wrap(out, route("tgw", "create", "rtb-1", "0.0.0.0/0")), nil, []string{"PLAN-NET-002"})
	expect(t, wrap(out, route("other", "create", "rtb-2", "0.0.0.0/0")), []string{"PLAN-NET-002"}, nil)
	expect(t, wrap(route("peer", "delete", "rtb-1", "10.1.0.0/16")), []string{"PLAN-DELETE-001"}, []string{"PLAN-NET-002"})
	expect(t, wrap(out, rc("aws_route_table.t", "aws_route_table", []string{"delete"}, "", obj{"id": "rtb-1"}, nil)), nil, []string{"PLAN-NET-002"})
	table := func(routes ...any) obj { return obj{"id": "rtb-1", "route": routes} }
	expect(t, wrap(rc("aws_route_table.t", "aws_route_table", []string{"update"}, "", table(obj{"cidr_block": "0.0.0.0/0"}), table())), []string{"PLAN-NET-002"}, nil)
}
