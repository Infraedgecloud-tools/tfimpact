package rules

import (
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"

	"github.com/infraedgecloud-tools/tfimpact/internal/findings"
	"github.com/infraedgecloud-tools/tfimpact/internal/plan"
)

// isWorld reports whether a range is the internet, or so much of it that it
// makes no difference: 0.0.0.0/1 and 128.0.0.0/1 together are every address,
// and either is half of them. No private IPv4 range is wider than a /8.
func isWorld(cidr string) bool {
	p, err := netip.ParsePrefix(cidr)
	if err != nil {
		return false
	}
	if p.Addr().Is4() {
		return p.Bits() < 8
	}
	return p.Bits() < 16 && !p.Addr().IsPrivate()
}

// share says how much of the internet a range is, for a range that does not
// look like all of it.
func share(cidr string) string {
	p, err := netip.ParsePrefix(cidr)
	if err != nil || p.Bits() == 0 || !p.Addr().Is4() {
		return ""
	}
	return fmt.Sprintf("`%s` is 1/%d of all IPv4 addresses", cidr, 1<<p.Bits())
}

// permission is one thing a security group allows.
type permission struct {
	ingressRule
	egress bool
}

func (p permission) String() string {
	if p.egress {
		return strings.Replace(p.ingressRule.String(), " from ", " to ", 1)
	}
	return p.ingressRule.String()
}

func (p permission) covers(q permission) bool {
	return p.egress == q.egress && p.ingressRule.covers(q.ingressRule)
}

func everyProtocol(p string) bool { return p == "-1" || p == "all" }

// covers reports whether r allows everything s does.
func (r ingressRule) covers(s ingressRule) bool {
	if !everyProtocol(r.proto) && (r.proto != s.proto || r.from > s.from || r.to < s.to) {
		return false
	}
	if r.cidr == s.cidr {
		return true
	}
	a, errA := netip.ParsePrefix(r.cidr)
	b, errB := netip.ParsePrefix(s.cidr)
	return errA == nil && errB == nil && a.Bits() <= b.Bits() && a.Contains(b.Addr())
}

// permissions reads what a resource allows, whichever of the shapes it has.
// The source is a range, a security group, a prefix list or the group itself.
func permissions(typ string, attrs map[string]any) []permission {
	var out []permission
	inline := func(m map[string]any, egress bool) {
		var from []string
		for _, key := range []string{"cidr_blocks", "ipv6_cidr_blocks", "security_groups", "prefix_list_ids"} {
			from = append(from, strs(m[key])...)
		}
		if s, _ := m["source_security_group_id"].(string); s != "" {
			from = append(from, s)
		}
		if self, _ := m["self"].(bool); self {
			from = append(from, "itself")
		}
		for _, f := range from {
			out = append(out, permission{ingressRule{proto(m["protocol"]), num(m["from_port"]), num(m["to_port"]), f}, egress})
		}
	}
	switch typ {
	case "aws_security_group":
		for _, dir := range []string{"ingress", "egress"} {
			rules, _ := attrs[dir].([]any)
			for _, r := range rules {
				if m, ok := r.(map[string]any); ok {
					inline(m, dir == "egress")
				}
			}
		}
	case "aws_security_group_rule":
		if attrs != nil {
			inline(attrs, attrs["type"] == "egress")
		}
	case "aws_vpc_security_group_ingress_rule", "aws_vpc_security_group_egress_rule":
		for _, key := range []string{"cidr_ipv4", "cidr_ipv6", "prefix_list_id", "referenced_security_group_id"} {
			if s, _ := attrs[key].(string); s != "" {
				out = append(out, permission{ingressRule{proto(attrs["ip_protocol"]), num(attrs["from_port"]), num(attrs["to_port"]), s}, typ == "aws_vpc_security_group_egress_rule"})
			}
		}
	}
	return out
}

var ruleTypes = map[string]bool{"aws_security_group_rule": true, "aws_vpc_security_group_ingress_rule": true, "aws_vpc_security_group_egress_rule": true}

// groupSides is what one security group allows before and after, as far as
// this plan changes it.
type groupSides struct {
	id            string
	gone          bool // deleted or replaced; reported on its own
	inline        [2]bool
	unsure        bool
	before, after []permission
	beforeBy      []change     // which change held each entry of before
	kept          []permission // rule resources the plan leaves alone
	keptBy        []string
}

func (g *groupSides) had(c change, ps []permission) {
	for _, p := range ps {
		g.before = append(g.before, p)
		g.beforeBy = append(g.beforeBy, c)
	}
}

// connectivity reports network access that this plan takes away: security
// group rules and default routes. It nets everything the plan does to one
// group or route table, so moving a rule between resources is silent.
func (a *analysis) connectivity(changes []change) {
	groups := map[string]*groupSides{}
	get := func(id string) *groupSides {
		g := groups[id]
		if g == nil {
			g = &groupSides{id: id}
			groups[id] = g
		}
		return g
	}
	gone := map[string]bool{}
	names := map[string]string{}
	for _, c := range changes {
		if c.foreign {
			continue
		}
		before, after := c.rc.Change.BeforeMap(), c.rc.Change.AfterMap()
		if c.rc.Type == "aws_security_group" {
			id, _ := before["id"].(string)
			if id == "" {
				continue
			}
			names[id] = c.rc.Address
			g := get(id)
			g.gone = c.kind == plan.Delete || c.kind == plan.Replace
			gone[id] = g.gone
			for i, dir := range []string{"ingress", "egress"} {
				if c.kind != plan.Update || !c.tops[dir] {
					continue
				}
				if isUnknown(c.rc.Change.AfterUnknown, dir) || masked(c.rc.Change.BeforeSensitive, dir) || masked(c.rc.Change.AfterSensitive, dir) || partlyUnknown(c.rc.Change.AfterUnknown, dir) {
					g.unsure = true
				}
				g.inline[i] = true
				g.had(c, permissions(c.rc.Type, map[string]any{dir: before[dir]}))
				g.after = append(g.after, permissions(c.rc.Type, map[string]any{dir: after[dir]})...)
			}
			continue
		}
		if !ruleTypes[c.rc.Type] || c.kind == plan.Unknown || c.kind == plan.Read {
			continue
		}
		was, _ := before["security_group_id"].(string)
		will, _ := after["security_group_id"].(string)
		if was != "" && (c.kind == plan.NoOp || c.kind == plan.Forget) {
			g := get(was)
			for _, p := range permissions(c.rc.Type, before) {
				g.kept = append(g.kept, p)
				g.keptBy = append(g.keptBy, c.rc.Address)
			}
			continue
		}
		if was != "" {
			g := get(was)
			g.had(c, permissions(c.rc.Type, before))
			g.unsure = g.unsure || hasSensitive(c.rc.Change.BeforeSensitive)
		}
		if will != "" {
			g := get(will)
			g.after = append(g.after, permissions(c.rc.Type, after)...)
			for _, attr := range []string{"cidr_blocks", "ipv6_cidr_blocks", "cidr_ipv4", "cidr_ipv6", "from_port", "to_port", "protocol", "ip_protocol", "prefix_list_id", "prefix_list_ids"} {
				g.unsure = g.unsure || isUnknown(c.rc.Change.AfterUnknown, attr) && c.kind != plan.Create
			}
			g.unsure = g.unsure || hasSensitive(c.rc.Change.AfterSensitive)
		}
	}
	ids := make([]string, 0, len(groups))
	for id := range groups {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		if g := groups[id]; !g.gone && !g.unsure {
			a.closed(g, gone, names)
		}
	}
	a.routes(changes)
}

// partlyUnknown reports whether any element of a list is not known yet.
func partlyUnknown(unknown any, attr string) bool {
	m, _ := unknown.(map[string]any)
	return hasSensitive(m[attr]) // the same shape: true at the leaves that count
}

func (a *analysis) closed(g *groupSides, gone map[string]bool, names map[string]string) {
	still := func(p permission) bool {
		for _, q := range g.after {
			if q.covers(p) {
				return true
			}
		}
		inline := g.inline[0]
		if p.egress {
			inline = g.inline[1]
		}
		if inline {
			return false // an inline block removes every rule it does not list
		}
		for _, q := range g.kept {
			if q.covers(p) {
				return true
			}
		}
		return false
	}
	var lines, revoked []string
	var causes []change
	var by []string
	sev := findings.Low
	for i, p := range g.before {
		if still(p) || gone[p.cidr] {
			continue
		}
		// Closing something that was open to the world is usually the point.
		if !isWorld(p.cidr) || p.egress {
			sev = findings.Medium
		}
		for i, q := range g.kept {
			if q.covers(p) && p.covers(q) {
				revoked = append(revoked, "`"+g.keptBy[i]+"`")
			}
		}
		lines = append(lines, readable(p, names))
		if c := g.beforeBy[i]; !slices.Contains(by, "`"+c.rc.Address+"`") {
			causes = append(causes, c)
			by = append(by, "`"+c.rc.Address+"`")
		}
	}
	if len(lines) == 0 {
		return
	}
	lines, revoked = uniq(lines), uniq(revoked)
	sort.Strings(lines)
	var instead []string
	for _, q := range g.after {
		had := false
		for _, p := range g.before {
			had = had || p.covers(q)
		}
		if !had {
			instead = append(instead, readable(q, names))
		}
	}
	instead = uniq(instead)
	sort.Strings(instead)
	c := causes[0]
	name := names[g.id]
	if name == "" {
		name = "security group " + g.id
		if a.opts.NoValues {
			name = "a security group"
		}
	} else {
		name = "`" + name + "`"
	}
	if a.opts.NoValues {
		lines, instead = []string{"some traffic (details hidden)"}, nil
	}
	note := fmt.Sprintf(" Comes from %s.", joinAnd(by))
	if len(by) == 1 && by[0] == name {
		note = ""
	}
	if len(instead) > 0 {
		note += fmt.Sprintf(" Allowed instead: %s.", limit(instead))
	}
	if len(revoked) > 0 {
		note += fmt.Sprintf(" An inline rule block removes every rule it does not list, so this also undoes %s, which the plan calls unchanged. The next plan will want to add them back.", joinAnd(revoked))
	}
	a.add(findings.Finding{
		RuleID: RuleAccessClosed, Severity: sev,
		Title:          fmt.Sprintf("%s stops allowing traffic it allows now", capitalise(name)),
		Observed:       fmt.Sprintf("No longer allowed: %s. New connections that need this time out.%s", limit(lines), note),
		Recommendation: "Check VPC flow logs, or ask who runs the other side, before applying. Use either inline rules or separate rule resources for one group, not both.",
		Domain:         "availability", Path: ptr(c.rc.Address), Tags: []string{c.rc.Type, "network", "access-removed"},
		Metadata: map[string]any{"resource_type": c.rc.Type, "removed": lines},
	})
	for _, c := range causes {
		if ruleTypes[c.rc.Type] && c.kind == plan.Delete {
			a.explained[c.rc.Address] = true
		}
	}
}

// readable names a security group by its address where the plan shows it.
func readable(p permission, names map[string]string) string {
	if n := names[p.cidr]; n != "" {
		return strings.Replace(p.String(), p.cidr, "`"+n+"`", 1)
	}
	return p.String()
}

func limit(lines []string) string {
	const most = 6
	if len(lines) > most {
		return strings.Join(lines[:most], "; ") + fmt.Sprintf("; and %d more", len(lines)-most)
	}
	return strings.Join(lines, "; ")
}

func defaultRoute(cidr any) bool { return cidr == "0.0.0.0/0" || cidr == "::/0" }

// routes reports a route table that loses its default route without getting
// another one in the same plan.
func (a *analysis) routes(changes []change) {
	type key struct{ table, dest string }
	lost, made := map[key]change{}, map[key]bool{}
	gone, unsure := map[string]bool{}, map[string]bool{}
	for _, c := range changes {
		if c.foreign {
			continue
		}
		before, after := c.rc.Change.BeforeMap(), c.rc.Change.AfterMap()
		switch c.rc.Type {
		case "aws_route":
			for _, attr := range []string{"destination_cidr_block", "destination_ipv6_cidr_block"} {
				if t, _ := before["route_table_id"].(string); t != "" && defaultRoute(before[attr]) && deletes(c.kind) {
					lost[key{t, before[attr].(string)}] = c
				}
				if t, _ := after["route_table_id"].(string); t != "" && defaultRoute(after[attr]) {
					made[key{t, after[attr].(string)}] = true
				}
			}
		case "aws_route_table":
			id, _ := before["id"].(string)
			if deletes(c.kind) {
				gone[id] = true
				continue
			}
			if id == "" || c.kind != plan.Update || !c.tops["route"] {
				continue
			}
			if isUnknown(c.rc.Change.AfterUnknown, "route") || partlyUnknown(c.rc.Change.AfterUnknown, "route") && !hasDefault(after["route"]) {
				unsure[id] = true
			}
			for _, r := range inlineRoutes(before["route"]) {
				lost[key{id, r}] = c
			}
			for _, r := range inlineRoutes(after["route"]) {
				made[key{id, r}] = true
			}
		}
	}
	keys := make([]key, 0, len(lost))
	for k := range lost {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i].table+keys[i].dest < keys[j].table+keys[j].dest })
	for _, k := range keys {
		if made[k] || gone[k.table] || unsure[k.table] {
			continue
		}
		c := lost[k]
		a.add(findings.Finding{
			RuleID: RuleAccessClosed, Severity: findings.Medium,
			Title:          fmt.Sprintf("`%s`: a route table loses its default route", c.rc.Address),
			Observed:       fmt.Sprintf("The route to `%s` goes and this plan adds no other. Subnets that use this route table can then reach only the VPC and what has its own route or endpoint: no internet, and no AWS service without an endpoint.", k.dest),
			Recommendation: "List what the workloads in those subnets call, such as package mirrors, identity providers and AWS APIs, and confirm each has another way out.",
			Domain:         "availability", Path: ptr(c.rc.Address), Tags: []string{c.rc.Type, "network", "route-removed"},
			Metadata: map[string]any{"resource_type": c.rc.Type, "destination": k.dest},
		})
		if c.rc.Type == "aws_route" && c.kind == plan.Delete {
			a.explained[c.rc.Address] = true
		}
	}
}

func inlineRoutes(v any) []string {
	var out []string
	l, _ := v.([]any)
	for _, r := range l {
		m, _ := r.(map[string]any)
		for _, attr := range []string{"cidr_block", "ipv6_cidr_block"} {
			if defaultRoute(m[attr]) {
				out = append(out, m[attr].(string))
			}
		}
	}
	return out
}

func hasDefault(v any) bool { return len(inlineRoutes(v)) > 0 }
