package rules

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"github.com/infraedgecloud-tools/tfimpact/internal/findings"
	"github.com/infraedgecloud-tools/tfimpact/internal/knowledge"
	"github.com/infraedgecloud-tools/tfimpact/internal/plan"
	"github.com/infraedgecloud-tools/tfimpact/internal/sensitive"
)

// failure is one step of the apply that will, or may, be refused.
type failure struct {
	addr    string
	typ     string
	destroy bool // the delete step fails; otherwise the create step
	certain bool
	code    string // what the failed apply prints
	why     string
	fix     string
	other   string // the resource it collides with, if any
	either  bool   // other is as likely to be the one refused
}

// failures works out which steps of the plan cannot succeed. It claims only
// what the plan shows: a value that is unknown, sensitive or reached through
// an expression it cannot follow makes no claim at all.
func (a *analysis) failures(changes []change) {
	a.graph = plan.NewGraph(a.p)
	a.refused = map[string]failure{}
	byType := map[string][]change{}
	for _, c := range changes {
		if c.kind != plan.Unknown {
			byType[c.rc.Type] = append(byType[c.rc.Type], c)
		}
	}
	named := a.indexNames(byType)
	var fs []failure
	for _, c := range changes {
		if c.know == nil {
			continue
		}
		if deletes(c.kind) {
			fs = append(fs, blocked(c)...)
			fs = append(fs, a.inUse(c, byType)...)
		}
		if creates(c.kind) {
			fs = append(fs, a.clashes(c, named)...)
			if c.rc.Type == "aws_subnet" {
				fs = append(fs, a.subnet(c, byType)...)
			}
		}
	}
	// One reason for each step is enough; keep a certain one if there is one.
	sort.SliceStable(fs, func(i, j int) bool { return fs[i].certain && !fs[j].certain })
	seen := map[string]bool{}
	var kept []failure
	for _, f := range fs {
		key := fmt.Sprint(f.addr, f.destroy)
		if seen[key] {
			continue
		}
		seen[key] = true
		kept = append(kept, f)
		if f.destroy && f.certain {
			a.refused[f.addr] = f
		}
		a.failureFinding(f)
	}
	a.res.Apply = a.outlook(changes, kept)
	stops := map[string]bool{}
	for _, f := range kept {
		stops[f.addr] = stops[f.addr] || f.certain
	}
	for _, c := range changes {
		if c.know != nil && deleteFirst(c) && !stops[c.rc.Address] {
			a.lost(c, byType)
		}
	}
	sort.Strings(a.res.Apply.Lost)
}

// lost finds what goes with the old object and is never made again. A resource
// that refers to its parent by name sees no change when the parent is replaced
// under the same name, so the plan calls it unchanged.
func (a *analysis) lost(c change, byType map[string][]change) {
	var gone, types []string
	key, sev := "", findings.Medium
	for _, t := range c.know.Takes {
		before, ok := known(c.rc.Change.BeforeMap(), nil, c.rc.Change.BeforeSensitive, t.Key)
		if !ok || !a.equal(c, true, c, false, []string{t.Key}) || !sameRegion(c.rc.Change.BeforeMap(), c.rc.Change.AfterMap()) || !every(t.When, c.rc.Change) {
			continue
		}
		n := len(gone)
		for _, y := range byType[t.Type] {
			if y.kind == plan.NoOp && a.samePlace(c, y) && holds(y, []string{t.Attr}, before, y.rc.Change.BeforeMap()) {
				gone = append(gone, y.rc.Address)
			}
		}
		if len(gone) == n {
			continue
		}
		key, types = t.Key, append(types, t.Type)
		if t.Severity == "high" {
			sev = findings.High
		}
	}
	if len(gone) == 0 {
		return
	}
	sort.Strings(gone)
	a.res.Apply.Lost = append(a.res.Apply.Lost, gone...)
	addr := c.rc.Address
	verb, them, what := "is", "it", "`"+gone[0]+"`"
	if len(gone) > 1 {
		verb, them, what = "are", "them", fmt.Sprintf("%d resources attached to it", len(gone))
	}
	const most = 5
	list, more := gone, ""
	if len(list) > most {
		list, more = gone[:most], fmt.Sprintf(" and %d more", len(gone)-most)
	}
	a.add(findings.Finding{
		RuleID: RuleLost, Severity: sev,
		Title: fmt.Sprintf("Replacing `%s` silently removes %s", addr, what),
		Observed: fmt.Sprintf("`%s`%s %s deleted along with the old object. The plan calls %s unchanged, because the `%s` %s attached by stays the same, so nothing makes %s again. The apply reports success, and only the next plan shows the gap.",
			strings.Join(list, "`, `"), more, verb, them, key, map[bool]string{true: "they are", false: "it is"}[len(gone) > 1], them),
		Recommendation: fmt.Sprintf("Refer to `%s` by `.id` instead of `.%s`, or name it in `replace_triggered_by`, so everything is replaced together. Otherwise plan and apply again straight afterwards.", plan.ConfigAddress(addr), key),
		Domain:         "apply", Path: ptr(addr), Tags: append(types, "lost"),
		Metadata: map[string]any{"resource_type": c.rc.Type, "lost": gone},
	})
}

// sameRegion is false only when both name a region and they differ. Many types
// leave it out and take the provider's.
func sameRegion(x, y map[string]any) bool {
	xr, _ := x["region"].(string)
	yr, _ := y["region"].(string)
	return xr == yr || xr == "" || yr == ""
}

// samePlace reports whether two existing objects are in one account and region.
func (a *analysis) samePlace(x, y change) bool {
	return a.sameProvider(x, y) && sameRegion(x.rc.Change.BeforeMap(), y.rc.Change.BeforeMap())
}

func deletes(k plan.Kind) bool { return k == plan.Delete || k == plan.Replace }
func creates(k plan.Kind) bool { return k == plan.Create || k == plan.Replace }

// deleteFirst reports a replacement that removes the old object first.
func deleteFirst(c change) bool { return c.kind == plan.Replace && !c.rc.Change.CreateBeforeDestroy() }

func blocked(c change) []failure {
	var out []failure
	before := c.rc.Change.BeforeMap()
	for _, b := range c.know.Blockers {
		all := true
		for _, w := range b.When {
			all = all && !masked(c.rc.Change.BeforeSensitive, w.Attr) && w.Matches(before)
		}
		if all {
			out = append(out, failure{addr: c.rc.Address, typ: c.rc.Type, destroy: true, certain: b.Certain, code: b.Error, why: b.Message, fix: b.Fix})
		}
	}
	return out
}

// inUse finds resources that still refer to the one being deleted.
func (a *analysis) inUse(c change, byType map[string][]change) []failure {
	for _, u := range c.know.InUse {
		key, ok := known(c.rc.Change.BeforeMap(), nil, c.rc.Change.BeforeSensitive, u.Key)
		if !ok || !every(u.When, c.rc.Change) {
			continue
		}
		for _, y := range byType[u.By] {
			if y.kind != plan.NoOp && y.kind != plan.Update {
				continue // being removed too; Terraform orders the two
			}
			if !a.samePlace(c, y) {
				continue
			}
			if !holds(y, u.Attrs, key, y.rc.Change.BeforeMap()) {
				continue
			}
			if c.kind == plan.Replace && c.rc.Change.CreateBeforeDestroy() && y.kind == plan.Update {
				continue // it moves to the new one before the old one goes
			}
			// Otherwise an update waits for the replacement, so it cannot let
			// go first. Nothing orders it against a plain delete.
			certain := y.kind == plan.NoOp || c.kind == plan.Replace
			why := fmt.Sprintf("`%s` still uses it", y.rc.Address)
			if c.kind == plan.Replace {
				why += ", and is only updated after the old one is gone"
			}
			fix := u.Fix
			if fix == "" {
				fix = "Add `lifecycle { create_before_destroy = true }` and let the name vary (`name_prefix`), so the new one is in use before the old one is deleted."
			}
			return []failure{{
				addr: c.rc.Address, typ: c.rc.Type, destroy: true, certain: certain, code: u.Error, why: why, other: y.rc.Address, fix: fix,
			}}
		}
	}
	return nil
}

func holds(y change, attrs []string, key string, vals map[string]any) bool {
	for _, attr := range attrs {
		for _, v := range search(vals, strings.Split(attr, ".")) {
			if v == key {
				return true
			}
		}
	}
	return false
}

// search follows a path through maps and every element of lists.
func search(v any, steps []string) []any {
	if l, ok := v.([]any); ok {
		var out []any
		for _, e := range l {
			out = append(out, search(e, steps)...)
		}
		return out
	}
	if len(steps) == 0 {
		return []any{v}
	}
	if m, ok := v.(map[string]any); ok {
		return search(m[steps[0]], steps[1:])
	}
	return nil
}

// nameKey finds the objects of one type that share a value, so that a large
// plan is not compared pair by pair.
type nameKey struct{ typ, attr, value string }

func (a *analysis) indexNames(byType map[string][]change) map[nameKey][]change {
	out := map[nameKey][]change{}
	for typ, cs := range byType {
		know := a.kb.Get(typ)
		if know == nil {
			continue
		}
		attrs := map[string]bool{}
		for _, u := range know.Unique {
			attrs[u.Attrs[0]] = true
		}
		for attr := range attrs {
			for _, c := range cs {
				seen := ""
				for _, before := range []bool{true, false} {
					v, ok := a.value(c, before, attr)
					if ok && strings.HasPrefix(v, "val:") && v != seen {
						k := nameKey{typ, attr, v}
						out[k] = append(out[k], c)
						seen = v
					}
				}
			}
		}
	}
	return out
}

// clashes finds objects that hold a name the new one needs.
func (a *analysis) clashes(c change, named map[nameKey][]change) []failure {
	var out []failure
	for _, u := range c.know.Unique {
		attrs := append(append([]string{}, u.Attrs...), "region")
		first, ok := a.value(c, false, u.Attrs[0])
		if !ok || !strings.HasPrefix(first, "val:") {
			continue
		}
		label := attrList(u.Attrs[:1])
		fix := fmt.Sprintf("Give the new one a different %s.", label)
		early := fmt.Sprintf("Let %s vary (`name_prefix`, or a value that changes with the replacement), or remove `create_before_destroy`.", label)
		if u.Fix != "" {
			fix, early = u.Fix, u.Fix
		}
		if c.kind == plan.Replace && a.equal(c, true, c, false, attrs) {
			switch {
			case c.rc.Change.CreateBeforeDestroy():
				out = append(out, failure{addr: c.rc.Address, typ: c.rc.Type, certain: true, code: u.Error,
					why: fmt.Sprintf("`create_before_destroy` makes the new one while the old one still has the same %s", label),
					fix: early})
			case len(u.HeldWhen) > 0 && every(u.HeldWhen, c.rc.Change):
				out = append(out, failure{addr: c.rc.Address, typ: c.rc.Type, certain: true, code: u.Error, why: u.HeldMessage, fix: fix})
			}
		}
		for _, y := range named[nameKey{c.rc.Type, u.Attrs[0], first}] {
			if y.rc.Address == c.rc.Address || !a.sameProvider(c, y) {
				continue
			}
			switch {
			case (y.kind == plan.NoOp || y.kind == plan.Update) && a.equal(y, false, c, false, attrs) && a.equal(y, true, c, false, attrs):
				out = append(out, failure{addr: c.rc.Address, typ: c.rc.Type, certain: true, code: u.Error, other: y.rc.Address,
					why: fmt.Sprintf("`%s` already exists with the same %s", y.rc.Address, label), fix: fix})
			case creates(y.kind) && y.rc.Address < c.rc.Address && a.equal(y, false, c, false, attrs):
				out = append(out, failure{addr: c.rc.Address, typ: c.rc.Type, certain: true, code: u.Error, other: y.rc.Address, either: true,
					why: fmt.Sprintf("`%s` is created in the same apply with the same %s, and only one can exist", y.rc.Address, label), fix: fix})
			case y.kind == plan.Delete && a.equal(y, true, c, false, attrs):
				held := len(u.HeldWhen) > 0 && every(u.HeldWhen, y.rc.Change)
				why := fmt.Sprintf("`%s` has the same %s and is deleted in the same apply, in no fixed order, so the create may run first", y.rc.Address, label)
				if held {
					why = fmt.Sprintf("`%s` has the same %s; %s", y.rc.Address, label, u.HeldMessage)
				}
				out = append(out, failure{addr: c.rc.Address, typ: c.rc.Type, certain: held, code: u.Error, other: y.rc.Address, why: why,
					fix: fmt.Sprintf("If this is a rename, add `moved { from = %s, to = %s }` and nothing is destroyed.", y.rc.Address, c.rc.Address)})
			}
		}
	}
	return out
}

func every(cs []knowledge.Condition, ch plan.Change) bool {
	for _, c := range cs {
		if masked(ch.BeforeSensitive, c.Attr) || !c.Matches(ch.BeforeMap()) {
			return false
		}
	}
	return true
}

// sameProvider is false when two resources go to different accounts or
// regions as far as the configuration says. A deleted resource has no
// configuration left; its region attribute still tells regions apart.
func (a *analysis) sameProvider(x, y change) bool {
	p, q := a.graph.Provider(plan.ConfigAddress(x.rc.Address)), a.graph.Provider(plan.ConfigAddress(y.rc.Address))
	return p == q || p == "" || q == ""
}

// equal compares attributes of two objects, each on its before or after side.
func (a *analysis) equal(x change, xBefore bool, y change, yBefore bool, attrs []string) bool {
	for _, attr := range attrs {
		xv, xk := a.value(x, xBefore, attr)
		yv, yk := a.value(y, yBefore, attr)
		if !xk || !yk || xv != yv {
			return false
		}
	}
	return true
}

// value identifies what an attribute will hold: its text when the plan shows
// it, or the one resource it is taken from when it is not known yet.
func (a *analysis) value(c change, before bool, attr string) (string, bool) {
	vals, unknown, mask := c.rc.Change.AfterMap(), c.rc.Change.AfterUnknown, c.rc.Change.AfterSensitive
	if before {
		vals, unknown, mask = c.rc.Change.BeforeMap(), nil, c.rc.Change.BeforeSensitive
	}
	if masked(mask, attr) {
		return "", false
	}
	if isUnknown(unknown, attr) {
		if c.rc.Index != nil {
			return "", false
		}
		block, attribute, ok := a.graph.Target(plan.ConfigAddress(c.rc.Address), attr)
		if !ok || !a.single[block] {
			return "", false
		}
		return "ref:" + block + "." + attribute, true
	}
	v, _ := knowledge.LookupPath(vals, attr)
	if v == nil || v == "" {
		return "null", true
	}
	if c.rc.Type == "aws_iam_openid_connect_provider" && attr == "url" {
		// The state drops the scheme that the configuration has.
		v = strings.TrimPrefix(fmt.Sprint(v), "https://")
	}
	return fmt.Sprintf("val:%v", v), true
}

// known returns a non-empty string the plan shows in the clear.
func known(vals map[string]any, unknown, mask any, attr string) (string, bool) {
	if masked(mask, attr) || isUnknown(unknown, attr) {
		return "", false
	}
	v, _ := knowledge.LookupPath(vals, attr)
	s, ok := v.(string)
	return s, ok && s != ""
}

func isUnknown(unknown any, attr string) bool {
	u, _ := sensitive.Lookup(unknown, []any{knowledge.Top(attr)})
	b, _ := u.(bool)
	return b
}

// masked treats sensitive values as incomparable. Saying that two of them
// match would leak something, and a redacted plan makes them all look alike.
func masked(mask any, attr string) bool {
	return sensitive.IsSensitive(mask, []any{knowledge.Top(attr)})
}

// subnet checks a new subnet's range against its VPC and its neighbours.
func (a *analysis) subnet(c change, byType map[string][]change) []failure {
	cidr, ok := prefix(c, false)
	vpc, vok := a.value(c, false, "vpc_id")
	if !ok || !vok {
		return nil
	}
	fail := func(code, why, other string, certain bool) failure {
		return failure{addr: c.rc.Address, typ: c.rc.Type, certain: certain, code: code, why: why, other: other,
			fix: "Choose a `cidr_block` that is inside the VPC and free."}
	}
	var out []failure
	if c.kind == plan.Replace && c.rc.Change.CreateBeforeDestroy() {
		if old, ok := prefix(c, true); ok && old.Overlaps(cidr) {
			if v, ok := a.value(c, true, "vpc_id"); ok && v == vpc {
				f := fail("InvalidSubnet.Conflict", "`create_before_destroy` makes the new subnet while the old one still holds the range", "", true)
				f.fix = "Give the new subnet a different `cidr_block`, or remove `create_before_destroy`."
				out = append(out, f)
			}
		}
	}
	for _, y := range byType["aws_subnet"] {
		if y.rc.Address == c.rc.Address || !a.sameProvider(c, y) {
			continue
		}
		before := y.kind == plan.Delete
		if y.kind != plan.NoOp && y.kind != plan.Update && !before && (!creates(y.kind) || y.rc.Address > c.rc.Address) {
			continue
		}
		other, ok := prefix(y, before)
		v, vok := a.value(y, before, "vpc_id")
		if !ok || !vok || v != vpc || !other.Overlaps(cidr) {
			continue
		}
		why := fmt.Sprintf("its range overlaps `%s` in the same VPC", y.rc.Address)
		if before {
			why += ", which is deleted in the same apply, in no fixed order"
		}
		f := fail("InvalidSubnet.Conflict", why, y.rc.Address, !before)
		f.either = creates(y.kind)
		out = append(out, f)
	}
	for _, v := range byType["aws_vpc"] {
		id, known := a.value(v, false, "id")
		created := v.kind == plan.Create
		if created {
			id, known = "ref:"+plan.ConfigAddress(v.rc.Address)+".id", v.rc.Index == nil
		}
		main, ok := prefix(v, false)
		if !known || !ok || id != vpc || (main.Bits() <= cidr.Bits() && main.Contains(cidr.Addr())) {
			continue
		}
		// A VPC can have more ranges than the one it was created with.
		if len(byType["aws_vpc_ipv4_cidr_block_association"]) > 0 {
			continue
		}
		why := fmt.Sprintf("its range is outside `%s`", v.rc.Address)
		if !created {
			why += ", unless that VPC was given a second range outside this configuration"
		}
		out = append(out, fail("InvalidSubnet.Range", why, v.rc.Address, created))
	}
	return out
}

func prefix(c change, before bool) (netip.Prefix, bool) {
	vals, unknown, mask := c.rc.Change.AfterMap(), c.rc.Change.AfterUnknown, c.rc.Change.AfterSensitive
	if before {
		vals, unknown, mask = c.rc.Change.BeforeMap(), nil, c.rc.Change.BeforeSensitive
	}
	s, ok := known(vals, unknown, mask, "cidr_block")
	if !ok {
		return netip.Prefix{}, false
	}
	p, err := netip.ParsePrefix(s)
	return p.Masked(), err == nil
}

func (a *analysis) failureFinding(f failure) {
	step := "creating"
	if f.destroy {
		step = "deleting"
	}
	id, sev, verb, tag := RuleApplyFails, findings.High, "will fail", "apply-fails"
	if !f.certain {
		id, sev, verb, tag = RuleApplyMayFail, findings.Medium, "may fail", "apply-may-fail"
	}
	typ := f.typ
	meta := map[string]any{"resource_type": typ, "step": map[bool]string{true: "delete", false: "create"}[f.destroy], "error": f.code}
	if f.other != "" {
		meta["conflicts_with"] = f.other
	}
	a.add(findings.Finding{
		RuleID: id, Severity: sev,
		Title:          fmt.Sprintf("The apply %s at `%s`, when %s it", verb, f.addr, step),
		Observed:       fmt.Sprintf("%s. Terraform plans this without complaint; the apply stops with `%s`.", capitalise(f.why), f.code),
		Recommendation: f.fix,
		Domain:         "apply", Path: ptr(f.addr), Tags: []string{typ, tag}, Metadata: meta,
	})
}

// step is one operation of the apply.
type step struct {
	addr    string
	destroy bool
}

// outlook follows the failures through the order Terraform works in, to say
// what a stopped apply leaves behind. Terraform does not roll back and does
// not stop at the first error: everything that does not wait for the failed
// step still happens.
func (a *analysis) outlook(changes []change, fs []failure) *findings.Apply {
	out := &findings.Apply{Verdict: findings.ApplyNoBlocker}
	certain := false
	for _, f := range fs {
		certain = certain || f.certain
	}
	if len(fs) == 0 {
		return out
	}
	out.Verdict = findings.ApplyMayFail
	if certain {
		out.Verdict = findings.ApplyFails
	}
	// Steps by block: dependencies are known between blocks, not instances.
	blocks := map[string][]change{}
	for _, c := range changes {
		if deletes(c.kind) || creates(c.kind) || c.kind == plan.Update {
			b := plan.ConfigAddress(c.rc.Address)
			blocks[b] = append(blocks[b], c)
		}
	}
	kinds := map[string]change{}
	for _, c := range changes {
		kinds[c.rc.Address] = c
	}
	// With two new objects and one name, which is refused is a race, so
	// everything behind either of them could go either way. The same goes for a
	// conditional failure beside a certain one.
	var sure, race []step
	for _, f := range fs {
		if f.certain != certain {
			// Something else is sure to fail; this one only may.
			race = append(race, step{f.addr, f.destroy})
			continue
		}
		out.Failing = append(out.Failing, f.addr)
		if f.either {
			race = append(race, step{f.addr, f.destroy}, step{f.other, f.destroy})
		} else {
			sure = append(sure, step{f.addr, f.destroy})
		}
	}
	stopped, maybe := a.reach(sure, kinds, blocks), a.reach(race, kinds, blocks)
	failing := map[string]bool{}
	for _, x := range out.Failing {
		failing[x] = true
	}
	for _, c := range changes {
		addr := c.rc.Address
		var did, not bool
		if deletes(c.kind) {
			did, not = !stopped[step{addr, true}], stopped[step{addr, true}]
		}
		if creates(c.kind) || c.kind == plan.Update {
			w := stopped[step{addr, false}]
			did, not = did || !w, not || w
		}
		switch {
		case !did && !not:
		case maybe[step{addr, true}] || maybe[step{addr, false}]:
			if !failing[addr] {
				out.Unclear = append(out.Unclear, addr)
			}
		case deleteFirst(c) && did && not:
			out.LeftDestroyed = append(out.LeftDestroyed, addr)
		case not:
			if !failing[addr] {
				out.NotApplied = append(out.NotApplied, addr)
			}
		case a.graph.Opaque(plan.ConfigAddress(addr)):
			out.Unclear = append(out.Unclear, addr)
		default:
			out.StillApplied = append(out.StillApplied, addr)
		}
	}
	for _, l := range []*[]string{&out.Failing, &out.LeftDestroyed, &out.NotApplied, &out.StillApplied, &out.Unclear} {
		sort.Strings(*l)
	}
	return out
}

// reach returns every step that cannot run once the given ones have failed.
func (a *analysis) reach(from []step, kinds map[string]change, blocks map[string][]change) map[step]bool {
	stopped, done := map[step]bool{}, map[step]bool{}
	var queue []step
	push := func(s step) {
		if !stopped[s] {
			stopped[s] = true
			queue = append(queue, s)
		}
	}
	for _, s := range from {
		push(s)
	}
	for len(queue) > 0 {
		s := queue[0]
		queue = queue[1:]
		c := kinds[s.addr]
		block := plan.ConfigAddress(s.addr)
		if s.destroy && deleteFirst(c) {
			push(step{s.addr, false})
		}
		if !s.destroy && c.kind == plan.Replace && !deleteFirst(c) {
			push(step{s.addr, true})
		}
		// Dependencies are between blocks, so once for each block is enough.
		if done[step{block, s.destroy}] {
			continue
		}
		done[step{block, s.destroy}] = true
		for b, cs := range blocks {
			if b == block {
				continue
			}
			for _, o := range cs {
				switch {
				case !s.destroy && a.graph.DependsOn(b, block) && (creates(o.kind) || o.kind == plan.Update):
					push(step{o.rc.Address, false})
				case !s.destroy && a.graph.DependsOn(block, b) && o.kind == plan.Replace && !deleteFirst(o):
					// The old object goes only once its dependants have moved over.
					push(step{o.rc.Address, true})
				case s.destroy && a.graph.DependsOn(block, b) && deletes(o.kind):
					push(step{o.rc.Address, true})
				case s.destroy && a.graph.DependsOn(block, b) && o.kind == plan.Update && !c.rc.Change.CreateBeforeDestroy():
					// Terraform updates a resource only once what depended on it is gone.
					push(step{o.rc.Address, false})
				}
			}
		}
	}
	return stopped
}
