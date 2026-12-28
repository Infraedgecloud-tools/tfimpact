package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// Every recorded plan must produce JSON that the published schema accepts, and
// must count each change Terraform lists. Programs act on both.
func TestEveryReportKeepsTheContract(t *testing.T) {
	raw, err := os.ReadFile("../../docs/findings.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	var schema map[string]any
	if err := json.Unmarshal(raw, &schema); err != nil {
		t.Fatal(err)
	}
	plans, _ := filepath.Glob("../../testdata/*/*/plan.json")
	if len(plans) < 60 {
		t.Fatalf("found only %d recorded plans", len(plans))
	}
	for _, p := range plans {
		body, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		checkContract(t, schema, p, body)
	}
}

// A plan may mix AWS with other providers. Their changes were once left out of
// the counts, so the report said "0 to add" about a plan that adds something.
func TestOtherProvidersAreCounted(t *testing.T) {
	raw, _ := os.ReadFile("../../docs/findings.schema.json")
	var schema map[string]any
	if err := json.Unmarshal(raw, &schema); err != nil {
		t.Fatal(err)
	}
	change := func(addr, provider string, actions ...string) map[string]any {
		typ, _, _ := strings.Cut(addr, ".")
		return map[string]any{"address": addr, "mode": "managed", "type": typ, "provider_name": "registry.terraform.io/" + provider, "change": map[string]any{"actions": actions, "before": map[string]any{"name": "a"}, "after": map[string]any{"name": "b"}}}
	}
	body, _ := json.Marshal(map[string]any{"format_version": "1.2", "resource_changes": []any{
		change("random_password.a", "hashicorp/random", "create"),
		change("null_resource.b", "hashicorp/null", "delete", "create"),
		change("null_resource.same", "hashicorp/null", "no-op"),
		change("aws_sqs_queue.q", "hashicorp/aws", "update"),
		change("aws_made_up.x", "hashicorp/aws", "delete"),
	}})
	rep := checkContract(t, schema, "mixed", body)
	cov := rep["coverage"].(map[string]any)
	if cov["complete"] != false || cov["changes"] != 4.0 || cov["assessed"] != 1.0 {
		t.Fatalf("coverage = %v", cov)
	}
	var reasons []string
	for _, u := range cov["unassessed"].([]any) {
		m := u.(map[string]any)
		reasons = append(reasons, fmt.Sprintf("%s: %s", m["address"], m["reason"]))
	}
	want := []string{"random_password.a: other-provider", "null_resource.b: other-provider", "aws_made_up.x: unknown-type"}
	if !slices.Equal(reasons, want) {
		t.Fatalf("unassessed = %v, want %v", reasons, want)
	}
}

func checkContract(t *testing.T, schema map[string]any, name string, body []byte) map[string]any {
	t.Helper()
	var out, stderr bytes.Buffer
	if code := run([]string{"explain", "-", "--format", "json"}, bytes.NewReader(body), &out, &stderr); code != 0 {
		t.Fatalf("%s: exit %d: %s", name, code, stderr.String())
	}
	var rep map[string]any
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	for _, e := range conform(schema, schema, rep, "$") {
		t.Errorf("%s: %s", name, e)
	}
	var plan struct {
		Changes []struct {
			Mode   string `json:"mode"`
			Change struct {
				Actions []string `json:"actions"`
			} `json:"change"`
		} `json:"resource_changes"`
	}
	if err := json.Unmarshal(body, &plan); err != nil {
		t.Fatal(err)
	}
	want := 0
	for _, c := range plan.Changes {
		if c.Mode != "data" && !slices.Equal(c.Change.Actions, []string{"no-op"}) && !slices.Equal(c.Change.Actions, []string{"read"}) {
			want++
		}
	}
	if got := rep["coverage"].(map[string]any)["changes"]; got != float64(want) {
		t.Errorf("%s: counted %v changes, the plan lists %d", name, got, want)
	}
	return rep
}

// conform checks the parts of JSON Schema the published file uses.
func conform(root, s map[string]any, v any, at string) (errs []string) {
	if ref, ok := s["$ref"].(string); ok {
		s = root["$defs"].(map[string]any)[strings.TrimPrefix(ref, "#/$defs/")].(map[string]any)
	}
	bad := func(format string, a ...any) { errs = append(errs, at+": "+fmt.Sprintf(format, a...)) }
	if c, ok := s["const"]; ok && c != v {
		bad("%v is not %v", v, c)
	}
	if e, ok := s["enum"].([]any); ok && !slices.Contains(e, v) {
		bad("%v is not one of %v", v, e)
	}
	if typ, ok := s["type"]; ok {
		allowed, many := typ.([]any)
		if !many {
			allowed = []any{typ}
		}
		kind := map[bool]string{true: "null"}[v == nil]
		switch x := v.(type) {
		case string:
			kind = "string"
		case bool:
			kind = "boolean"
		case float64:
			kind = "number"
			if x == float64(int64(x)) {
				kind = "integer"
			}
		case []any:
			kind = "array"
		case map[string]any:
			kind = "object"
		}
		if !slices.Contains(allowed, any(kind)) {
			bad("%s where the schema wants %v", kind, allowed)
			return errs
		}
	}
	switch x := v.(type) {
	case string:
		if p, ok := s["pattern"].(string); ok && !regexp.MustCompile(p).MatchString(x) {
			bad("%q does not match %s", x, p)
		}
	case []any:
		if items, ok := s["items"].(map[string]any); ok {
			for i, e := range x {
				errs = append(errs, conform(root, items, e, fmt.Sprintf("%s[%d]", at, i))...)
			}
		}
	case map[string]any:
		props, _ := s["properties"].(map[string]any)
		req, _ := s["required"].([]any)
		for _, k := range req {
			if _, ok := x[k.(string)]; !ok {
				bad("%v is missing", k)
			}
		}
		for k, e := range x {
			if p, ok := props[k].(map[string]any); ok {
				errs = append(errs, conform(root, p, e, at+"."+k)...)
			} else if s["additionalProperties"] == false {
				bad("%s is not in the schema", k)
			}
		}
	}
	return errs
}
