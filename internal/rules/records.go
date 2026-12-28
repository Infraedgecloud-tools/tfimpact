package rules

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/infraedgecloud-tools/tfimpact/internal/findings"
	"github.com/infraedgecloud-tools/tfimpact/internal/knowledge"
	"github.com/infraedgecloud-tools/tfimpact/internal/plan"
)

// keptLess reports data that will be kept for a shorter time than now. AWS
// deletes what is already older than the new limit.
func (a *analysis) keptLess(changes []change) {
	buckets := map[string]bool{} // created by this plan, so they hold nothing yet
	for _, c := range changes {
		if c.rc.Type == "aws_s3_bucket" && c.kind == plan.Create {
			if n, ok := known(c.rc.Change.AfterMap(), c.rc.Change.AfterUnknown, nil, "bucket"); ok {
				buckets[n] = true
			}
		}
	}
	for _, c := range changes {
		if c.know == nil {
			continue
		}
		if c.kind == plan.Update {
			for _, r := range c.know.Retention {
				a.shorter(c, r)
			}
		}
		if c.rc.Type == "aws_s3_bucket_lifecycle_configuration" && (c.kind == plan.Update || c.kind == plan.Create) {
			bucket, ok := known(c.rc.Change.AfterMap(), c.rc.Change.AfterUnknown, nil, "bucket")
			if ok && !buckets[bucket] {
				a.lifecycle(c)
			}
		}
	}
}

func (a *analysis) shorter(c change, r knowledge.Retention) {
	if !c.tops[knowledge.Top(r.Attr)] || masked(c.rc.Change.BeforeSensitive, r.Attr) || masked(c.rc.Change.AfterSensitive, r.Attr) {
		return
	}
	bv, _ := knowledge.LookupPath(c.rc.Change.BeforeMap(), r.Attr)
	av, _ := knowledge.LookupPath(c.rc.Change.AfterMap(), r.Attr)
	before, okB := bv.(float64)
	after, okA := av.(float64)
	if !okB || !okA || r.ZeroIsForever && after == 0 || !(r.ZeroIsForever && before == 0) && after >= before {
		return
	}
	if !r.ZeroIsForever && after == 0 {
		return // turned off altogether; a flag says so
	}
	from := fmt.Sprintf("%v %s", before, r.Unit)
	if r.ZeroIsForever && before == 0 {
		from = "for ever"
	}
	a.keptFor(c, findings.Medium, r.Data, fmt.Sprintf("`%s` goes from %s to %v %s.", r.Attr, from, after, r.Unit), "", []string{r.Attr})
}

func (a *analysis) keptFor(c change, sev findings.Severity, data, observed, note string, attrs []string) {
	if a.opts.NoValues {
		observed = fmt.Sprintf("%s is reduced (values hidden).", attrList(attrs))
	}
	a.add(findings.Finding{
		RuleID: RuleKeptLess, Severity: sev,
		Title:          fmt.Sprintf("`%s` keeps %s for less time, and deletes what is older", c.rc.Address, data),
		Observed:       joinSentences(observed, "What is already past the new limit is deleted soon after the apply, and that cannot be undone.", note),
		Recommendation: "Check the retention that contracts, audits and incident response need. Copy out anything older that must survive before applying.",
		Domain:         "data", Path: ptr(c.rc.Address), Tags: []string{c.rc.Type, "data-loss", "retention"},
		Metadata: map[string]any{"resource_type": c.rc.Type, "attributes": attrs},
	})
}

// expiry is when one enabled lifecycle rule deletes objects, by what it
// applies to. Days are 0 when the rule never does.
type expiry struct {
	scope               string
	current, noncurrent int
	date                string
}

func expiries(attrs map[string]any) []expiry {
	var out []expiry
	rules, _ := attrs["rule"].([]any)
	for _, r := range rules {
		m, _ := r.(map[string]any)
		if m == nil || m["status"] != "Enabled" {
			continue
		}
		e := expiry{scope: scope(m)}
		if v, ok := knowledge.LookupPath(m, "expiration[0].days"); ok {
			e.current = num(v)
		}
		if v, ok := knowledge.LookupPath(m, "expiration[0].date"); ok {
			e.date, _ = v.(string)
		}
		if v, ok := knowledge.LookupPath(m, "noncurrent_version_expiration[0].noncurrent_days"); ok {
			e.noncurrent = num(v)
		}
		out = append(out, e)
	}
	return out
}

// scope identifies the objects a rule covers. An empty filter, an empty prefix
// and no filter at all mean the same: the whole bucket.
func scope(rule map[string]any) string {
	parts := map[string]any{}
	var add func(prefix string, v any)
	add = func(prefix string, v any) {
		switch t := v.(type) {
		case map[string]any:
			for k, e := range t {
				if k == "and" {
					add(prefix, e)
				} else {
					add(prefix+k+".", e)
				}
			}
		case []any:
			for _, e := range t {
				add(prefix, e)
			}
		case nil:
		default:
			if v != "" && v != float64(0) {
				parts[prefix+fmt.Sprint(v)] = true
			}
		}
	}
	add("", rule["filter"])
	if p, _ := rule["prefix"].(string); p != "" {
		parts["prefix."+p] = true
	}
	if len(parts) == 0 {
		return ""
	}
	b, _ := json.Marshal(parts)
	return string(b)
}

func (a *analysis) lifecycle(c change) {
	if isUnknown(c.rc.Change.AfterUnknown, "rule") || masked(c.rc.Change.AfterSensitive, "rule") || masked(c.rc.Change.BeforeSensitive, "rule") {
		a.unassessed(c, findings.KnownAtApply, "rule")
		return
	}
	before := expiries(c.rc.Change.BeforeMap())
	// earliest is when an object in this scope is deleted today; 0 is never.
	earliest := func(scope string, days func(expiry) int) int {
		out := 0
		for _, b := range before {
			if d := days(b); d > 0 && (b.scope == scope || b.scope == "") && (out == 0 || d < out) {
				out = d
			}
		}
		return out
	}
	var lines []string
	compare := func(e expiry, what string, days func(expiry) int) {
		now, was := days(e), earliest(e.scope, days)
		if now == 0 || was > 0 && now >= was {
			return
		}
		from := "never"
		if was > 0 {
			from = fmt.Sprintf("after %d days", was)
		}
		lines = append(lines, fmt.Sprintf("%s: deleted after %d days, %s today", what, now, from))
	}
	for _, e := range expiries(c.rc.Change.AfterMap()) {
		where := ""
		if e.scope != "" {
			where = " that match its filter"
		}
		compare(e, "Objects"+where, func(x expiry) int { return x.current })
		compare(e, "Earlier versions of objects"+where, func(x expiry) int { return x.noncurrent })
		if e.date != "" {
			same := false
			for _, b := range before {
				same = same || b.date == e.date && (b.scope == e.scope || b.scope == "")
			}
			if !same {
				lines = append(lines, fmt.Sprintf("Objects%s: all deleted from %s", where, e.date))
			}
		}
	}
	if len(lines) == 0 {
		return
	}
	sev := findings.High
	if c.kind == plan.Create {
		sev = findings.Medium // the usual way to start expiring objects
	}
	a.keptFor(c, sev, "objects", strings.Join(uniq(lines), ". ")+".", "In a versioned bucket an expired object leaves an earlier version behind, until a rule for earlier versions removes that too.", []string{"rule"})
}

// trail reports what a CloudTrail trail stops recording.
func (a *analysis) trail(c change) {
	if c.rc.Type != "aws_cloudtrail" || c.kind != plan.Update && c.kind != plan.Replace || !c.tops["event_selector"] && !c.tops["advanced_event_selector"] {
		return
	}
	for _, attr := range []string{"event_selector", "advanced_event_selector"} {
		if isUnknown(c.rc.Change.AfterUnknown, attr) || partlyUnknown(c.rc.Change.AfterUnknown, attr) || masked(c.rc.Change.BeforeSensitive, attr) || masked(c.rc.Change.AfterSensitive, attr) {
			a.unassessed(c, findings.KnownAtApply, attr)
			return
		}
	}
	before, after := c.rc.Change.BeforeMap(), c.rc.Change.AfterMap()
	advB, _ := before["advanced_event_selector"].([]any)
	advA, _ := after["advanced_event_selector"].([]any)
	var lines []string
	if len(advB) > 0 || len(advA) > 0 {
		// The two kinds of selector, and two advanced ones, cannot be compared
		// field by field with any certainty. Say that one went.
		if !containsAllValues(advA, advB) || len(advB) == 0 {
			a.recordsLess(c, findings.Low, "`advanced_event_selector` changes, and tfimpact cannot tell whether the new selectors record less.")
		}
		return
	}
	b, n := recorded(before["event_selector"]), recorded(after["event_selector"])
	for _, what := range b.order {
		if !n.covers(what) {
			lines = append(lines, what)
		}
	}
	if len(lines) > 0 {
		if a.opts.NoValues {
			lines = []string{"some events (details hidden)"}
		}
		a.recordsLess(c, findings.Medium, "No longer recorded: "+limit(lines)+".")
	}
}

func (a *analysis) recordsLess(c change, sev findings.Severity, observed string) {
	title := "`%s` records fewer events"
	if sev == findings.Low {
		title = "`%s` may record fewer events"
	}
	a.add(findings.Finding{
		RuleID: RuleExposure, Severity: sev,
		Title:          fmt.Sprintf(title, c.rc.Address),
		Observed:       observed + " An investigation later cannot see events that were never recorded.",
		Recommendation: "Confirm that another trail or data event store records these, or keep them.",
		Domain:         "security", Path: ptr(c.rc.Address), Tags: []string{c.rc.Type, "exposure", "event_selector"},
		Metadata: map[string]any{"resource_type": c.rc.Type, "attribute": "event_selector"},
	})
}

type events struct {
	order []string
	set   map[string]bool
}

// covers reports whether an entry is recorded, by itself or by a wider one:
// `arn:aws:s3` takes in every bucket, and an S3 value is a prefix of keys.
func (e events) covers(what string) bool {
	if e.set[what] {
		return true
	}
	for have := range e.set {
		wide := strings.TrimSuffix(have, "`")
		if wide == have || !strings.HasPrefix(what, wide) {
			continue
		}
		arn := wide[strings.LastIndex(wide, "`")+1:]
		if strings.Count(arn, ":") == 2 || strings.HasPrefix(arn, "arn:aws:s3:::") {
			return true
		}
	}
	return false
}

// recorded lists what basic event selectors record, one entry for reads and
// one for writes. A trail without selectors records management events.
func recorded(v any) events {
	e := events{set: map[string]bool{}}
	add := func(s string) {
		if !e.set[s] {
			e.set[s] = true
			e.order = append(e.order, s)
		}
	}
	selectors, _ := v.([]any)
	if len(selectors) == 0 {
		selectors = []any{map[string]any{"include_management_events": true, "read_write_type": "All"}}
	}
	sources := []string{"kms.amazonaws.com", "rdsdata.amazonaws.com"} // the only two that can be excluded
	for _, s := range selectors {
		m, _ := s.(map[string]any)
		for _, rw := range []struct{ typ, name string }{{"ReadOnly", "read"}, {"WriteOnly", "write"}} {
			if t, _ := m["read_write_type"].(string); t != "" && t != "All" && t != rw.typ {
				continue
			}
			if on, ok := m["include_management_events"].(bool); !ok || on {
				add("management " + rw.name + " events")
				excluded := map[string]bool{}
				for _, x := range strs(m["exclude_management_event_sources"]) {
					excluded[x] = true
				}
				for _, src := range sources {
					if !excluded[src] {
						add(rw.name + " events of " + src)
					}
				}
			}
			resources, _ := m["data_resource"].([]any)
			for _, r := range resources {
				d, _ := r.(map[string]any)
				for _, val := range strs(d["values"]) {
					add(fmt.Sprintf("%s events on %v in `%s`", rw.name, d["type"], val))
				}
			}
		}
	}
	return e
}

func containsAllValues(have, want []any) bool {
	set := map[string]bool{}
	for _, h := range have {
		b, _ := json.Marshal(h)
		set[string(b)] = true
	}
	for _, w := range want {
		b, _ := json.Marshal(w)
		if !set[string(b)] {
			return false
		}
	}
	return true
}
