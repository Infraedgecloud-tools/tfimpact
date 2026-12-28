package rules

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/infraedgecloud-tools/tfimpact/internal/findings"
	"github.com/infraedgecloud-tools/tfimpact/internal/knowledge"
	"github.com/infraedgecloud-tools/tfimpact/internal/plan"
)

type action struct{ Address, Action string }

// outcome is what Terraform did when the plan was applied. generate.sh
// records it; nobody writes one by hand.
type outcome struct {
	Failed, Completed []action
	Errors            []string
	Vanished          []string // in the state, but gone
}

func (o outcome) did(addr, act string) bool {
	for _, c := range o.Completed {
		if c.Address == addr && (act == "" || c.Action == act) {
			return true
		}
	}
	return false
}

// TestAppliesMatchPrediction compares what tfimpact says about each plan in
// testdata/applies with what happened when Terraform applied it.
func TestAppliesMatchPrediction(t *testing.T) {
	kb, err := knowledge.Load()
	if err != nil {
		t.Fatal(err)
	}
	dirs, _ := filepath.Glob("../../testdata/applies/*/plan.json")
	if len(dirs) < 40 {
		t.Fatalf("found %d recorded applies, want at least 40", len(dirs))
	}
	failing, caught, clean, conditional, lost := 0, 0, 0, 0, 0
	for _, path := range dirs {
		dir := filepath.Dir(path)
		name := filepath.Base(dir)
		t.Run(name, func(t *testing.T) {
			f, err := os.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			p, err := plan.Load(f)
			if err != nil {
				t.Fatal(err)
			}
			var got outcome
			raw, err := os.ReadFile(filepath.Join(dir, "outcome.json"))
			if err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(raw, &got); err != nil {
				t.Fatal(err)
			}
			if len(got.Failed) == 0 != (len(got.Errors) == 0) {
				t.Fatalf("outcome is inconsistent: %+v", got)
			}
			res := Analyze(p, kb, Options{})

			type claim struct {
				finding findings.Finding
				used    bool
			}
			var claims []*claim
			for _, f := range res.Findings {
				if f.RuleID == RuleApplyFails || f.RuleID == RuleApplyMayFail {
					claims = append(claims, &claim{finding: f})
				}
			}
			ok := true
			for _, a := range got.Failed {
				found := false
				for _, c := range claims {
					// Of two new objects with one name, either can lose.
					other, _ := c.finding.Metadata["conflicts_with"].(string)
					if c.finding.Metadata["step"] == a.Action && (c.finding.Address() == a.Address || other == a.Address) {
						c.used, found = true, true
					}
				}
				if !found {
					ok = false
					t.Errorf("MISSED: %s %s failed and nothing predicted it: %v", a.Action, a.Address, got.Errors)
				}
			}
			for _, c := range claims {
				if !c.used && c.finding.RuleID == RuleApplyFails {
					ok = false
					t.Errorf("FALSE ALARM: %s, but it applied", c.finding.Title)
				}
			}
			if len(got.Failed) == 0 && strings.Join(res.Apply.Lost, " ") != strings.Join(got.Vanished, " ") {
				t.Errorf("said these would be lost: %v; these were: %v", res.Apply.Lost, got.Vanished)
			}
			lost += len(got.Vanished)
			if strings.HasSuffix(name, "-ok") && len(got.Failed) > 0 {
				t.Errorf("an -ok scenario failed to apply: %v", got.Errors)
			}
			switch {
			case len(got.Failed) > 0:
				failing++
				if ok {
					caught++
				}
			case len(claims) > 0:
				conditional++
			default:
				clean++
			}
			if res.Apply.Verdict != findings.ApplyFails || len(got.Failed) == 0 {
				return
			}
			for _, a := range res.Apply.StillApplied {
				if !got.did(a, "") {
					t.Errorf("said %s changes anyway; it did not", a)
				}
			}
			for _, a := range res.Apply.NotApplied {
				if got.did(a, "") {
					t.Errorf("said %s is never reached; it was", a)
				}
			}
			for _, a := range res.Apply.LeftDestroyed {
				if !got.did(a, "delete") || got.did(a, "create") {
					t.Errorf("said %s is left destroyed; it was not", a)
				}
			}
		})
	}
	t.Logf("%d applies failed, %d predicted; %d applied and drew no warning; %d applied and drew a conditional warning; %d resources lost by an apply that finished", failing, caught, clean, conditional, lost)
}
