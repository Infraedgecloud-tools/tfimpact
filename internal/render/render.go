// Package render writes a Result as Markdown (for pull-request comments),
// plain text (for terminals and logs) or JSON (the findings contract).
package render

import (
	"encoding/json"
	"fmt"
	"html"
	"io"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/infraedgecloud-tools/tfimpact/internal/findings"
	"github.com/infraedgecloud-tools/tfimpact/internal/ghcomment"
)

// Headline is the one-sentence verdict that opens every output.
func Headline(r *findings.Result) string {
	active := r.Active()
	if len(active) == 0 {
		routine := r.Counts.Create + r.Counts.Update + r.Counts.Delete + r.Counts.Replace
		if routine == 0 && r.Counts.Move == 0 {
			return "nothing changes"
		}
		s := fmt.Sprintf("no consequences found, %s", pluralAdj(routine, "routine change"))
		var extra []string
		if r.Counts.TagOnly > 0 {
			extra = append(extra, fmt.Sprintf("%d tags only", r.Counts.TagOnly))
		}
		if r.Counts.Move > 0 {
			extra = append(extra, plural(r.Counts.Move, "move"))
		}
		if len(extra) > 0 {
			s += " (" + strings.Join(extra, ", ") + ")"
		}
		return s
	}
	var data, security, availability, replaced, other, minor, unassessed, fails, mayFail, lost, access int
	for _, f := range active {
		switch f.RuleID {
		case "PLAN-FAIL-001":
			fails++
			continue
		case "PLAN-FAIL-002":
			mayFail++
			continue
		case "PLAN-LOST-001":
			lost++
			continue
		case "PLAN-COVERAGE-001":
			unassessed++
			continue
		}
		if f.Severity == findings.Low {
			minor++
			continue
		}
		switch f.Domain {
		case "data":
			data++
		case "security":
			security++
		case "availability":
			// A replacement the knowledge file does not mark as interrupting
			// service is reported at medium: an identifier changes, nothing
			// stops. Counting it as "interrupts service" overstated the plan.
			if f.RuleID == "PLAN-REPLACE-001" && f.Severity.Rank() < findings.High.Rank() {
				replaced++
			} else if f.RuleID == "PLAN-IAM-004" {
				access++
			} else {
				availability++
			}
		default:
			if f.RuleID == "PLAN-RENAME-001" && f.Severity == findings.Critical {
				data++
			} else {
				other++
			}
		}
	}
	var parts []string
	if fails > 0 {
		parts = append(parts, fmt.Sprintf("this apply will fail in %s", plural(fails, "place")))
	}
	if mayFail > 0 {
		s := "it may fail in " + plural(mayFail, "place")
		if fails > 0 {
			s = fmt.Sprintf("and may in %d more", mayFail)
		}
		parts = append(parts, s)
	}
	if lost > 0 {
		parts = append(parts, fmt.Sprintf("%s what is attached", pluralVerb(lost, "replacement", "silently loses", "silently lose")))
	}
	if data > 0 {
		parts = append(parts, fmt.Sprintf("%s data", pluralVerb(data, "change", "destroys", "destroy")))
	}
	if security > 0 {
		parts = append(parts, fmt.Sprintf("%s exposure", pluralVerb(security, "change", "widens", "widen")))
	}
	if availability > 0 {
		parts = append(parts, fmt.Sprintf("%s service", pluralVerb(availability, "change", "interrupts", "interrupt")))
	}
	if access > 0 {
		parts = append(parts, fmt.Sprintf("%s access", pluralVerb(access, "change", "takes away", "take away")))
	}
	if replaced > 0 {
		parts = append(parts, fmt.Sprintf("%d replaced", replaced))
	}
	if other > 0 {
		parts = append(parts, fmt.Sprintf("%s attention", pluralVerb(other, "change", "needs", "need")))
	}
	if minor > 0 {
		parts = append(parts, fmt.Sprintf("%d minor", minor))
	}
	if unassessed > 0 {
		parts = append(parts, fmt.Sprintf("%d not assessed", unassessed))
	}
	routine := 0
	for _, g := range r.Routine {
		routine += len(g.Addresses)
	}
	if routine > 0 {
		parts = append(parts, fmt.Sprintf("%d routine", routine))
	}
	return strings.Join(parts, ", ")
}

// aftermath lists what a stopped apply leaves behind, worst first. It is empty
// when nothing is expected to fail, or when every such finding is suppressed.
func aftermath(r *findings.Result) (heading string, lines []aftermathLine) {
	id := map[string]string{findings.ApplyFails: "PLAN-FAIL-001", findings.ApplyMayFail: "PLAN-FAIL-002"}
	if r.Apply == nil || id[r.Apply.Verdict] == "" {
		return "", nil
	}
	shown := false
	for _, f := range r.Active() {
		shown = shown || f.RuleID == id[r.Apply.Verdict]
	}
	if !shown {
		return "", nil
	}
	heading = "What this apply leaves behind"
	if r.Apply.Verdict == findings.ApplyMayFail {
		heading = "What is left behind if it does fail"
	}
	for _, l := range []aftermathLine{
		{"Destroyed and not recreated", r.Apply.LeftDestroyed},
		{"Stops at", r.Apply.Failing},
		{"Never reached", r.Apply.NotApplied},
		{"Changed anyway", r.Apply.StillApplied},
		{"Could go either way (order not fixed, or not shown in the plan)", r.Apply.Unclear},
	} {
		if len(l.addrs) > 0 {
			lines = append(lines, l)
		}
	}
	return heading, lines
}

type aftermathLine struct {
	label string
	addrs []string
}

// maxAftermath keeps the section short; JSON carries every address.
const maxAftermath = 8

func (l aftermathLine) shown() (addrs []string, more string) {
	if len(l.addrs) <= maxAftermath {
		return l.addrs, ""
	}
	return l.addrs[:maxAftermath], fmt.Sprintf(" and %d more", len(l.addrs)-maxAftermath)
}

func plural(n int, noun string) string {
	if n == 1 {
		return fmt.Sprintf("%d %s", n, noun)
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

func pluralAdj(n int, noun string) string {
	if n == 1 {
		return fmt.Sprintf("%d %s", n, noun)
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

func pluralVerb(n int, noun, singular, pluralV string) string {
	if n == 1 {
		return fmt.Sprintf("%d %s %s", n, noun, singular)
	}
	return fmt.Sprintf("%d %ss %s", n, noun, pluralV)
}

// PlanLine renders Terraform's familiar "N to add, N to change, N to destroy".
func PlanLine(c findings.ChangeCounts) string {
	add := c.Create + c.Replace
	destroy := c.Delete + c.Replace
	s := fmt.Sprintf("%d to add, %d to change, %d to destroy", add, c.Update, destroy)
	var extra []string
	if c.Replace > 0 {
		extra = append(extra, plural(c.Replace, "replacement"))
	}
	if c.Move > 0 {
		extra = append(extra, plural(c.Move, "move"))
	}
	if c.Import > 0 {
		extra = append(extra, plural(c.Import, "import"))
	}
	if c.Forget > 0 {
		extra = append(extra, fmt.Sprintf("%d forgotten", c.Forget))
	}
	if c.NoOp > 0 {
		extra = append(extra, fmt.Sprintf("%d unchanged", c.NoOp))
	}
	if len(extra) > 0 {
		s += " (" + strings.Join(extra, ", ") + ")"
	}
	return singleLine(s)
}

var severityOrder = []findings.Severity{findings.Critical, findings.High, findings.Medium, findings.Low}

var severityIcon = map[findings.Severity]string{findings.Critical: "🔴", findings.High: "🟠", findings.Medium: "🟡", findings.Low: "⚪"}

// Markdown writes the pull-request comment form.
func Markdown(w io.Writer, r *findings.Result) error {
	var b strings.Builder
	b.WriteString(ghcomment.Marker + "\n")
	fmt.Fprintf(&b, "## tfimpact: %s\n\n", Headline(r))
	fmt.Fprintf(&b, "**Plan:** %s · %s\n", PlanLine(r.Counts), markdownText(engine(r)))
	if heading, lines := aftermath(r); heading != "" {
		fmt.Fprintf(&b, "\n### %s\n\nTerraform does not roll back, and one error does not stop unrelated changes.\n\n", heading)
		for _, l := range lines {
			addrs, more := l.shown()
			fmt.Fprintf(&b, "- **%s:** %s%s\n", l.label, joinCodes(addrs), more)
		}
	}
	active, gaps := notAssessed(r.Active())
	for _, sev := range severityOrder {
		group := bySeverity(active, sev)
		if len(group) == 0 {
			continue
		}
		fmt.Fprintf(&b, "\n### %s %s (%d)\n\n", severityIcon[sev], title(sev), len(group))
		for _, f := range group {
			fmt.Fprintf(&b, "- **%s.** %s _%s_ `%s`\n", markdownText(f.Title), markdownText(f.Observed), markdownText(f.Recommendation), f.RuleID)
		}
	}
	if len(gaps) > 0 {
		fmt.Fprintf(&b, "\n### Not assessed (%d)\n\ntfimpact has no rules for these, so its silence says nothing about them. `PLAN-COVERAGE-001`\n\n", gapCount(gaps))
		for _, g := range gaps {
			writeRoutineMarkdown(&b, g)
		}
	}
	if len(r.Routine) > 0 {
		total := 0
		for _, g := range r.Routine {
			total += len(g.Addresses)
		}
		fmt.Fprintf(&b, "\n### Routine changes (%d)\n\n", total)
		for _, g := range r.Routine {
			writeRoutineMarkdown(&b, g)
		}
	}
	if len(r.Moves) > 0 {
		fmt.Fprintf(&b, "\n### Moved (%d)\n\n", len(r.Moves))
		for _, m := range r.Moves {
			fmt.Fprintf(&b, "- %s → %s (address change only, nothing is recreated)\n", code(m.From), code(m.To))
		}
	}
	if len(r.Drift) > 0 {
		fmt.Fprintf(&b, "\n### Changed outside Terraform (%d)\n\n", len(r.Drift))
		for _, d := range r.Drift {
			fmt.Fprintf(&b, "- %s: %s\n", code(d.Address), markdownText(driftText(d, true)))
		}
	}
	if sup := r.Suppressed(); len(sup) > 0 {
		fmt.Fprintf(&b, "\n### Suppressed (%d)\n\n", len(sup))
		for _, f := range sup {
			reason := ""
			if f.SuppressionReason != nil {
				reason = *f.SuppressionReason
			}
			exp := ""
			if f.SuppressionExpires != nil {
				exp = ", until " + *f.SuppressionExpires
			}
			fmt.Fprintf(&b, "- %s `%s` — %s%s\n", markdownText(f.Title), f.RuleID, markdownText(reason), markdownText(exp))
		}
	}
	fmt.Fprintf(&b, "\n<sub>%s</sub>\n", footer(r))
	_, err := io.WriteString(w, b.String())
	return err
}

func writeRoutineMarkdown(b *strings.Builder, g findings.Routine) {
	switch {
	case len(g.Addresses) == 1:
		fmt.Fprintf(b, "- %s: %s\n", code(g.Addresses[0]), markdownText(g.Summary))
	case len(g.Addresses) <= 3:
		fmt.Fprintf(b, "- %s: %s\n", joinCodes(g.Addresses), markdownText(g.Summary))
	default:
		fmt.Fprintf(b, "- <details><summary>%d × <code>%s</code>: %s</summary>\n\n", len(g.Addresses), html.EscapeString(singleLine(g.Type)), html.EscapeString(strip(g.Summary)))
		for _, a := range g.Addresses {
			fmt.Fprintf(b, "  - %s\n", code(a))
		}
		b.WriteString("\n  </details>\n")
	}
}

func writeRoutineText(b *strings.Builder, g findings.Routine) {
	if len(g.Addresses) <= 3 {
		fmt.Fprintf(b, "  * %s: %s\n", singleLine(strings.Join(g.Addresses, ", ")), strip(g.Summary))
		return
	}
	fmt.Fprintf(b, "  * %d x %s: %s\n", len(g.Addresses), singleLine(g.Type), strip(g.Summary))
}

// notAssessed takes the coverage findings out of the list and groups them by
// type: one line for each says as much as three for every resource.
func notAssessed(fs []findings.Finding) (rest []findings.Finding, gaps []findings.Routine) {
	at := map[string]int{}
	for _, f := range fs {
		if f.RuleID != "PLAN-COVERAGE-001" {
			rest = append(rest, f)
			continue
		}
		typ, _ := f.Metadata["resource_type"].(string)
		reason, _ := f.Metadata["reason"].(string)
		key := typ + "|" + reason
		i, ok := at[key]
		if !ok {
			i = len(gaps)
			at[key] = i
			gaps = append(gaps, findings.Routine{Type: typ, Summary: map[string]string{
				findings.OtherProvider: "`" + typ + "`, not an AWS resource",
				findings.UnknownAction: "`" + typ + "`, an action tfimpact does not recognise",
			}[reason]})
			if gaps[i].Summary == "" {
				gaps[i].Summary = "`" + typ + "`, a type tfimpact does not know"
			}
		}
		gaps[i].Addresses = append(gaps[i].Addresses, f.Address())
	}
	return rest, gaps
}

func gapCount(gaps []findings.Routine) int {
	n := 0
	for _, g := range gaps {
		n += len(g.Addresses)
	}
	return n
}

// Text writes the plain report; TextColor adds ANSI colour for a terminal.
func Text(w io.Writer, r *findings.Result) error { return TextColor(w, r, false) }

// ANSI sequences for the terminal report. Only headings and the headline
// are coloured: the words carry the meaning, the colour just finds them.
var (
	ansiReset = "\x1b[0m"
	ansiBold  = "\x1b[1m"
	ansiDim   = "\x1b[2m"
	ansiSev   = map[findings.Severity]string{
		findings.Critical: "\x1b[1;31m",
		findings.High:     "\x1b[31m",
		findings.Medium:   "\x1b[33m",
		findings.Low:      "\x1b[2m",
	}
)

// TextColor writes the plain report, with colour when color is true.
func TextColor(w io.Writer, r *findings.Result, color bool) error {
	paint := func(code, s string) string {
		if !color || code == "" {
			return s
		}
		return code + s + ansiReset
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s\n", paint(ansiBold, "tfimpact:"), paint(ansiBold, Headline(r)))
	fmt.Fprintf(&b, "Plan: %s. %s.\n", PlanLine(r.Counts), engine(r))
	if heading, lines := aftermath(r); heading != "" {
		fmt.Fprintf(&b, "\n%s\n", paint(ansiBold, strings.ToUpper(heading)))
		for _, l := range lines {
			addrs, more := l.shown()
			fmt.Fprintf(&b, "  * %s: %s%s\n", l.label, singleLine(strings.Join(addrs, ", ")), more)
		}
	}
	active, gaps := notAssessed(r.Active())
	for _, sev := range severityOrder {
		group := bySeverity(active, sev)
		if len(group) == 0 {
			continue
		}
		fmt.Fprintf(&b, "\n%s\n", paint(ansiSev[sev], fmt.Sprintf("%s (%d)", strings.ToUpper(string(sev)), len(group))))
		for _, f := range group {
			fmt.Fprintf(&b, "  * %s %s\n", strip(f.Title), paint(ansiDim, "["+f.RuleID+"]"))
			fmt.Fprintf(&b, "    %s\n", strip(f.Observed))
			fmt.Fprintf(&b, "    -> %s\n", strip(f.Recommendation))
		}
	}
	if len(gaps) > 0 {
		fmt.Fprintf(&b, "\n%s\n  No rules for these, so silence says nothing about them. [PLAN-COVERAGE-001]\n", paint(ansiSev[findings.Low], fmt.Sprintf("NOT ASSESSED (%d)", gapCount(gaps))))
		for _, g := range gaps {
			writeRoutineText(&b, g)
		}
	}
	if len(r.Routine) > 0 {
		total := 0
		for _, g := range r.Routine {
			total += len(g.Addresses)
		}
		fmt.Fprintf(&b, "\n%s\n", paint(ansiDim, fmt.Sprintf("ROUTINE (%d)", total)))
		for _, g := range r.Routine {
			writeRoutineText(&b, g)
		}
	}
	if len(r.Moves) > 0 {
		fmt.Fprintf(&b, "\nMOVED (%d)\n", len(r.Moves))
		for _, m := range r.Moves {
			fmt.Fprintf(&b, "  * %s -> %s\n", singleLine(m.From), singleLine(m.To))
		}
	}
	if len(r.Drift) > 0 {
		fmt.Fprintf(&b, "\nCHANGED OUTSIDE TERRAFORM (%d)\n", len(r.Drift))
		for _, d := range r.Drift {
			fmt.Fprintf(&b, "  * %s: %s\n", singleLine(d.Address), strip(driftText(d, false)))
		}
	}
	if sup := r.Suppressed(); len(sup) > 0 {
		fmt.Fprintf(&b, "\nSUPPRESSED (%d)\n", len(sup))
		for _, f := range sup {
			reason := ""
			if f.SuppressionReason != nil {
				reason = *f.SuppressionReason
			}
			fmt.Fprintf(&b, "  * %s [%s]: %s\n", strip(f.Title), f.RuleID, singleLine(reason))
		}
	}
	fmt.Fprintf(&b, "\n%s\n", strip(footer(r)))
	_, err := io.WriteString(w, b.String())
	return err
}

// JSON writes the schema 1.3 envelope.
func JSON(w io.Writer, r *findings.Result) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(r.Envelope())
}

// driftText says what happened to an object outside Terraform.
func driftText(d findings.Drift, md bool) string {
	for _, a := range d.Actions {
		if a == "delete" {
			return "deleted outside Terraform"
		}
	}
	attrs := strings.Join(d.Changed, ", ")
	if md {
		attrs = joinCodes(d.Changed)
	}
	return "changed outside Terraform: " + attrs
}

func engine(r *findings.Result) string {
	if r.TerraformVersion == "" {
		return "plan format " + singleLine(r.FormatVersion)
	}
	return fmt.Sprintf("Terraform/OpenTofu %s · %s", singleLine(r.TerraformVersion), plural(r.Resources, "resource"))
}

func footer(r *findings.Result) string {
	return fmt.Sprintf("tfimpact %s by [InfraEdge](https://infraedgecloud.com) · deterministic, runs on the runner, sends nothing anywhere · sensitive values masked", r.ToolVersion)
}

func bySeverity(fs []findings.Finding, sev findings.Severity) []findings.Finding {
	var out []findings.Finding
	for _, f := range fs {
		if f.Severity == sev {
			out = append(out, f)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Address() < out[j].Address() })
	return out
}

func title(sev findings.Severity) string {
	return strings.ToUpper(string(sev)[:1]) + string(sev)[1:]
}

func joinCodes(xs []string) string {
	q := make([]string, len(xs))
	for i, x := range xs {
		q[i] = code(x)
	}
	return strings.Join(q, ", ")
}

// strip removes Markdown emphasis for plain-text output.
func strip(s string) string {
	s = strings.ReplaceAll(s, "`", "")
	s = strings.ReplaceAll(s, "**", "")
	s = strings.ReplaceAll(s, "[InfraEdge](https://infraedgecloud.com)", "InfraEdge")
	return singleLine(s)
}

// markdownText escapes prose, keeping `quoted` words as code spans. Every piece
// is either escaped or inside a span that holds no backtick, so a value from
// the plan cannot open markup of its own whatever it contains.
func markdownText(s string) string {
	parts := strings.Split(singleLine(s), "`")
	var b strings.Builder
	for i, p := range parts {
		switch {
		case i%2 == 0:
			b.WriteString(escapeMarkdown(p))
		case i == len(parts)-1: // no closing backtick
			b.WriteString("&#96;" + escapeMarkdown(p))
		default:
			b.WriteString(code(p))
		}
	}
	return b.String()
}

func escapeMarkdown(s string) string {
	return strings.NewReplacer("\\", "\\\\", "*", "\\*", "_", "\\_", "[", "\\[", "]", "\\]", "(", "\\(", ")", "\\)", "|", "\\|").Replace(html.EscapeString(s))
}

// code wraps text in a code span, where backslash escapes would be printed.
// Text that could be a link, HTML or the end of the span is escaped instead:
// a span makes it inert, but only in a renderer that agrees on where it ends.
func code(s string) string {
	s = singleLine(s)
	if strings.TrimSpace(s) == "" || strings.ContainsAny(s, "`<>") || strings.Contains(s, "](") {
		return "&#96;" + strings.ReplaceAll(escapeMarkdown(s), "`", "&#96;") + "&#96;"
	}
	return "`" + s + "`"
}

func singleLine(s string) string {
	var out strings.Builder
	for _, r := range s {
		if unicode.IsControl(r) {
			out.WriteString(strconv.QuoteRune(r)[1 : len(strconv.QuoteRune(r))-1])
		} else {
			out.WriteRune(r)
		}
	}
	return out.String()
}
