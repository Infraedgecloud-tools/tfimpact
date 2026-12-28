package iampolicy

import (
	"fmt"
	"reflect"
	"sort"
	"strings"
)

// Union joins the statements of several policies. IAM evaluates everything a
// principal holds together, so moving a statement between policies changes
// nothing.
func Union(ps ...*Policy) *Policy {
	out := &Policy{}
	for _, p := range ps {
		if p != nil {
			out.Statements = append(out.Statements, p.Statements...)
		}
	}
	return out
}

// Admin reports whether the policy allows every action on every resource
// without a condition.
func Admin(p *Policy) bool {
	for _, s := range p.Statements {
		if s.Effect == "Allow" && len(s.Conditions) == 0 && coversAny(s.Actions, "*") && coversAny(s.Resources, "*") {
			return true
		}
	}
	return false
}

// Removed lists what before allowed and after does not. An action and resource
// still allowed by any other statement is not listed, so reordering, splitting
// or merging statements reports nothing.
func Removed(before, after *Policy) []string {
	var out []string
	type loss struct{ actions, kept []string }
	losses := map[string]*loss{}
	var order []string
	gone := map[string]bool{}
	for _, s := range before.Statements {
		if s.Effect != "Allow" || contains(after, s) {
			continue
		}
		if len(s.NotActions) > 0 || len(s.NotResources) > 0 || len(s.NotPrincipals) > 0 {
			if !Admin(after) {
				out = append(out, fmt.Sprintf("changes or drops a statement that allows everything except a list%s", sidSuffix(s)))
			}
			continue
		}
		for _, p := range orBlank(s.Principals) {
			if p != "" && p != "*" && !mentions(after, p) {
				if !gone[p] {
					gone[p] = true
					out = append(out, fmt.Sprintf("no longer names `%s`", p))
				}
				continue
			}
			for _, r := range orBlank(s.Resources) {
				for _, a := range s.Actions {
					if allows(after, p, a, r, s.Conditions, false) {
						continue
					}
					text := "no longer allows %s"
					if allows(after, p, a, r, s.Conditions, true) {
						text = "adds or changes a condition on %s"
					}
					if r != "" {
						text += " on `" + r + "`"
					}
					if p == "*" {
						text += " for everyone"
					} else if p != "" {
						text += " for `" + p + "`"
					}
					l := losses[text]
					if l == nil {
						l = &loss{}
						losses[text] = l
						order = append(order, text)
					}
					l.actions = appendNew(l.actions, a)
					if strings.HasPrefix(text, "no longer") {
						for _, k := range under(after, a) {
							l.kept = appendNew(l.kept, k)
						}
					}
				}
			}
		}
	}
	for _, text := range order {
		l := losses[text]
		sort.Strings(l.actions)
		// The template holds policy text, which may contain a percent sign.
		line := strings.Replace(text, "%s", quoteList(l.actions), 1)
		if len(l.kept) > 0 {
			sort.Strings(l.kept)
			line += " (it keeps " + quoteList(l.kept) + ")"
		}
		out = append(out, line)
	}
	for _, s := range after.Statements {
		if s.Effect == "Deny" && !contains(before, s) {
			what := "adds a Deny"
			if len(s.Actions) > 0 {
				what += " of " + quoteList(s.Actions)
			}
			out = append(out, what+sidSuffix(s))
		}
	}
	return out
}

func orBlank(xs []string) []string {
	if len(xs) == 0 {
		return []string{""}
	}
	return xs
}

func appendNew(xs []string, x string) []string {
	for _, y := range xs {
		if y == x {
			return xs
		}
	}
	return append(xs, x)
}

// contains reports whether p has the same statement, whatever its Sid.
func contains(p *Policy, s Statement) bool {
	for _, t := range p.Statements {
		t.Sid = s.Sid
		if reflect.DeepEqual(t, s) {
			return true
		}
	}
	return false
}

// mentions reports whether any Allow still covers the principal.
func mentions(p *Policy, principal string) bool {
	for _, s := range p.Statements {
		if s.Effect == "Allow" && (len(s.NotPrincipals) > 0 || coversPrincipal(s.Principals, principal)) {
			return true
		}
	}
	return false
}

func allows(p *Policy, principal, action, resource string, conds map[string]map[string][]string, anyCondition bool) bool {
	for _, s := range p.Statements {
		if s.Effect != "Allow" || len(s.NotPrincipals) > 0 {
			continue
		}
		if principal != "" && !coversPrincipal(s.Principals, principal) {
			continue
		}
		if len(s.NotActions) > 0 {
			if overlapsAny(s.NotActions, action) {
				continue
			}
		} else if !coversAny(lower(s.Actions), key(action)) {
			continue
		}
		if len(s.NotResources) > 0 {
			if overlapsAny(s.NotResources, resource) {
				continue
			}
		} else if resource != "" && !coversAny(s.Resources, resource) {
			continue
		}
		if anyCondition || noStricter(s.Conditions, conds) {
			return true
		}
	}
	return false
}

// noStricter reports whether a request that met was also meets now. Each
// condition in now must have been there, with values that cover the old ones.
func noStricter(now, was map[string]map[string][]string) bool {
	for op, keys := range now {
		for k, vals := range keys {
			if !metBefore(key(op), key(k), vals, was) {
				return false
			}
		}
	}
	return true
}

func metBefore(op, k string, vals []string, was map[string]map[string][]string) bool {
	like := strings.HasSuffix(op, "like") || strings.HasSuffix(op, "arnequals")
	for wasOp, keys := range was {
		w := key(wasOp)
		// StringLike allows whatever StringEquals did with the same value.
		if w != op && w != strings.Replace(op, "like", "equals", 1) {
			continue
		}
		for wasKey, old := range keys {
			if key(wasKey) != k {
				continue
			}
			if strings.Contains(op, "not") || strings.HasPrefix(op, "null") {
				// More values in a negated operator exclude more.
				return w == op && containsAll(old, vals)
			}
			for _, o := range old {
				if like && !coversAny(vals, o) || !like && !containsAll(vals, []string{o}) {
					return false
				}
			}
			return true
		}
	}
	return false
}

// under lists the actions after still allows that a lost wildcard included.
func under(p *Policy, wildcard string) []string {
	if !strings.Contains(wildcard, "*") {
		return nil
	}
	var out []string
	for _, s := range p.Statements {
		if s.Effect != "Allow" {
			continue
		}
		for _, a := range s.Actions {
			if key(a) != key(wildcard) && glob(key(wildcard), key(a)) {
				out = append(out, a)
			}
		}
	}
	return out
}

func coversPrincipal(ps []string, p string) bool {
	for _, q := range ps {
		if q == "*" || account(q) == account(p) {
			return true
		}
	}
	return false
}

// account gives the two spellings of a whole account one form.
func account(p string) string {
	id := strings.TrimPrefix(p, "AWS:")
	if id != p && len(id) == 12 && strings.Trim(id, "0123456789") == "" {
		return "AWS:arn:aws:iam::" + id + ":root"
	}
	return p
}

func lower(xs []string) []string {
	out := make([]string, len(xs))
	for i, x := range xs {
		out[i] = key(x)
	}
	return out
}

func coversAny(patterns []string, s string) bool {
	for _, p := range patterns {
		if glob(p, s) {
			return true
		}
	}
	return false
}

func overlapsAny(patterns []string, s string) bool {
	for _, p := range patterns {
		if glob(key(p), key(s)) || glob(key(s), key(p)) {
			return true
		}
	}
	return false
}

// glob reports whether pattern matches everything s does. A wildcard in s is
// an ordinary character, which only a star in the pattern can cover.
func glob(pattern, s string) bool {
	star, mark := -1, 0
	i, j := 0, 0
	for j < len(s) {
		switch {
		case i < len(pattern) && pattern[i] == '*':
			star, mark = i, j
			i++
		case i < len(pattern) && (pattern[i] == s[j] || pattern[i] == '?' && s[j] != '*'):
			i++
			j++
		case star >= 0:
			mark++
			i, j = star+1, mark
		default:
			return false
		}
	}
	for i < len(pattern) && pattern[i] == '*' {
		i++
	}
	return i == len(pattern)
}
