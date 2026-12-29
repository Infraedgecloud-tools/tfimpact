// Package knowledge holds what tfimpact knows about AWS resource types: which
// hold data, which attributes mitigate loss, which in-place changes disrupt,
// and where policy documents and ingress rules live.
//
// The knowledge is data, not code: one TOML file per resource type under
// aws/, embedded into the binary. Contributors add a file and a fixture.
package knowledge

import (
	"embed"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/BurntSushi/toml"
)

//go:embed aws/*.toml
var embedded embed.FS

// Resource is everything known about one resource type.
type Resource struct {
	Type    string `toml:"type"`
	Display string `toml:"display"` // short noun phrase, e.g. "RDS database instance"
	Doc     string `toml:"doc"`     // provider documentation URL

	// HoldsData marks a resource whose destruction loses user data. Data is a
	// noun phrase for what is lost, e.g. "the database and its contents".
	HoldsData bool   `toml:"holds_data"`
	Data      string `toml:"data"`
	// LossNote is an optional sentence appended when the data is lost, for
	// consequences that do not fit in the noun phrase.
	LossNote string `toml:"loss_note"`

	// DowntimeOnReplace marks a resource whose replacement interrupts service
	// even though nothing is lost; Downtime says what happens.
	DowntimeOnReplace bool   `toml:"downtime_on_replace"`
	Downtime          string `toml:"downtime"`

	// Identity lists attributes whose equality between a deleted and a created
	// resource of this type indicates a rename without a moved block.
	Identity []string `toml:"identity"`

	// DataSeverity caps the severity of losing this resource's data. The
	// default is critical (high when a safeguard applies); a log group's
	// events are data, but losing them is not the same as losing a database.
	DataSeverity string `toml:"data_severity"`

	// NoObject marks a resource that represents nothing in AWS (a validation
	// wait, a trigger). Replacing it is routine.
	NoObject bool `toml:"no_object"`

	// ReplaceRoutine lists conditions under which replacing this resource
	// changes nothing outside Terraform, such as a DNS record whose name
	// marks it as a validation record.
	ReplaceRoutine []Condition `toml:"replace_routine"`

	// Mitigations are checked on destroy or replace; each one that matches is
	// reported as a reason the loss is real. Safeguards are checked the same way
	// and reported as what will soften or stop the loss.
	Mitigations []Condition `toml:"mitigation"`
	Safeguards  []Condition `toml:"safeguard"`

	// Disruptive lists in-place attribute changes with a service effect.
	Disruptive []Disruptive `toml:"disruptive"`

	// Policies lists attributes that hold IAM policy documents as JSON strings.
	Policies []PolicyAttr `toml:"policy"`

	// Flags are single attributes whose transition to an unsafe value widens
	// exposure or removes protection.
	Flags []Flag `toml:"flag"`

	// Retention lists attributes that say how long data is kept.
	Retention []Retention `toml:"retention"`

	// Delete, when set, raises the severity of destroying this resource and
	// says what stops working (for protective resources such as trails).
	Delete *DeleteNote `toml:"delete"`

	// Blockers are reasons AWS or the provider refuses to delete the resource,
	// read from the state side of the change.
	Blockers []Blocker `toml:"blocker"`

	// Unique lists attribute sets no two objects can share, so creating a
	// second one is refused while the first exists.
	Unique []Unique `toml:"unique"`

	// InUse lists resources that stop this one being deleted while they
	// still refer to it.
	InUse []InUse `toml:"in_use"`

	// Takes lists resources that AWS or the provider removes along with this
	// one. When this is replaced under the same name, a plan that calls them
	// unchanged is wrong: they are gone afterwards and nothing makes them again.
	Takes []Takes `toml:"takes"`
}

// Retention is an attribute that says how long data is kept.
type Retention struct {
	Attr string `toml:"attr"`
	Unit string `toml:"unit"` // days, hours or seconds
	Data string `toml:"data"` // what is deleted when it is older
	// ZeroIsForever marks an attribute where 0 keeps everything.
	ZeroIsForever bool `toml:"zero_is_forever"`
}

// Blocker says when a delete is refused.
type Blocker struct {
	// When lists conditions that must all hold.
	When []Condition `toml:"when"`
	// Certain is true when the plan alone settles it. Otherwise the refusal
	// depends on something the plan cannot show, such as a bucket's contents,
	// and Message must say what.
	Certain bool   `toml:"certain"`
	Error   string `toml:"error"` // what the failed apply prints
	Message string `toml:"message"`
	Fix     string `toml:"fix"`
}

// Unique is a set of attributes AWS keeps unique in one account and region.
type Unique struct {
	Attrs []string `toml:"attrs"` // the first must have a value; the rest may be null
	Error string   `toml:"error"`
	Fix   string   `toml:"fix"` // replaces the general advice to use another name
	// HeldWhen lists conditions under which a deleted object keeps its name.
	HeldWhen    []Condition `toml:"held_when"`
	HeldMessage string      `toml:"held_message"`
}

// InUse names a resource type and the attributes through which it holds on.
type InUse struct {
	By    string   `toml:"by"`
	Attrs []string `toml:"attrs"` // paths; lists are searched
	Key   string   `toml:"key"`   // the attribute of this resource they hold
	Error string   `toml:"error"`
	Fix   string   `toml:"fix"` // replaces the general advice
	// When lists conditions on this resource that must all hold.
	When []Condition `toml:"when"`
}

// Takes names a resource type that is attached by name and goes with this one.
type Takes struct {
	Type string `toml:"type"`
	Attr string `toml:"attr"` // the attribute of the attached resource
	Key  string `toml:"key"`  // the attribute of this resource it holds
	// Severity is medium, or high when access or protection is lost.
	Severity string      `toml:"severity"`
	When     []Condition `toml:"when"`
}

// DeleteNote explains why destroying a non-data resource matters.
type DeleteNote struct {
	Severity string `toml:"severity"` // medium, high or critical
	Message  string `toml:"message"`
	// Domain is security, the default, for a control that goes, or
	// availability for something that stops working.
	Domain string `toml:"domain"`
}

// Condition matches an attribute value on the before side of a destroy.
type Condition struct {
	Attr   string `toml:"attr"`
	Equals any    `toml:"equals"` // match when the value equals this
	// NotEquals matches when the value differs from this or is missing.
	NotEquals any    `toml:"not_equals"`
	Absent    bool   `toml:"absent"`   // match when the value is null or missing
	Present   bool   `toml:"present"`  // match when the value is non-null
	AtLeast   *int64 `toml:"at_least"` // match when the numeric value is >= this
	AtMost    *int64 `toml:"at_most"`  // match when the numeric value is <= this
	// StartsWith matches a string value by prefix.
	StartsWith string `toml:"starts_with"`
	Message    string `toml:"message"`
	// KeepsData, on a safeguard, means the destroy does not lose the data at
	// all (for example skip_destroy): the finding is reported as a state
	// removal rather than a loss.
	KeepsData bool `toml:"keeps_data"`
}

// Disruptive describes an in-place attribute change with an effect.
type Disruptive struct {
	Attr     string `toml:"attr"`
	Effect   string `toml:"effect"`
	Severity string `toml:"severity"` // low, medium, high; default medium
	Advice   string `toml:"advice"`   // what to do first; default: a maintenance window
}

// PolicyAttr names an attribute carrying an IAM policy document.
type PolicyAttr struct {
	Attr string `toml:"attr"`
	Kind string `toml:"kind"` // identity, resource, trust or endpoint
}

// Flag is an attribute whose transition to Unsafe is reported.
type Flag struct {
	Attr     string `toml:"attr"`
	Unsafe   any    `toml:"unsafe"`
	Message  string `toml:"message"`
	Severity string `toml:"severity"` // default high
	// CreateSeverity applies instead when the resource is new, for a value
	// that is an ordinary choice then and only a surprise as a change.
	CreateSeverity string `toml:"create_severity"`
	// Only restricts the flag to resources matching a condition: rotation
	// applies to symmetric KMS keys, header dropping to application load
	// balancers. Its message is not shown.
	Only *Condition `toml:"only"`
}

// Base is the set of resource knowledge, keyed by type.
type Base struct {
	resources map[string]*Resource
}

// Load returns the embedded knowledge base.
func Load() (*Base, error) {
	return loadFS(embedded, "aws")
}

// LoadDir loads knowledge from a directory on disk instead of the embedded
// copy, for contributors testing new files.
func LoadDir(dir string) (*Base, error) {
	return loadFS(os.DirFS(dir), ".")
}

func loadFS(fsys fs.FS, dir string) (*Base, error) {
	entries, err := fs.ReadDir(fsys, dir)
	if err != nil {
		return nil, fmt.Errorf("read knowledge dir: %w", err)
	}
	b := &Base{resources: map[string]*Resource{}}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".toml") {
			continue
		}
		data, err := fs.ReadFile(fsys, filepath.ToSlash(filepath.Join(dir, e.Name())))
		if err != nil {
			return nil, err
		}
		var r Resource
		md, err := toml.Decode(string(data), &r)
		if err != nil {
			return nil, fmt.Errorf("knowledge %s: %w", e.Name(), err)
		}
		if und := md.Undecoded(); len(und) > 0 {
			return nil, fmt.Errorf("knowledge %s: unknown keys %v", e.Name(), und)
		}
		if err := r.validate(e.Name()); err != nil {
			return nil, err
		}
		if _, dup := b.resources[r.Type]; dup {
			return nil, fmt.Errorf("knowledge %s: duplicate type %s", e.Name(), r.Type)
		}
		b.resources[r.Type] = &r
	}
	return b, nil
}

func (r *Resource) validate(file string) error {
	if r.Type == "" {
		return fmt.Errorf("knowledge %s: type is required", file)
	}
	if strings.TrimSuffix(file, ".toml") != r.Type {
		return fmt.Errorf("knowledge %s: file name must equal type %q", file, r.Type)
	}
	if r.Display == "" {
		return fmt.Errorf("knowledge %s: display is required", file)
	}
	if r.HoldsData && r.Data == "" {
		return fmt.Errorf("knowledge %s: data is required when holds_data = true", file)
	}
	if r.DowntimeOnReplace && r.Downtime == "" {
		return fmt.Errorf("knowledge %s: downtime is required when downtime_on_replace = true", file)
	}
	if r.DataSeverity != "" && r.DataSeverity != "medium" && r.DataSeverity != "high" && r.DataSeverity != "critical" {
		return fmt.Errorf("knowledge %s: data_severity must be medium, high or critical", file)
	}
	conds := append(append([]Condition{}, r.Mitigations...), r.Safeguards...)
	for _, c := range r.failureConditions() {
		// The blocker carries the message for all its conditions.
		c.Message = "-"
		conds = append(conds, c)
	}
	for _, c := range append(conds, r.ReplaceRoutine...) {
		n := 0
		if c.StartsWith != "" {
			n++
		}
		if c.Equals != nil {
			n++
		}
		if c.NotEquals != nil {
			n++
		}
		if c.Absent {
			n++
		}
		if c.Present {
			n++
		}
		if c.AtLeast != nil {
			n++
		}
		if c.AtMost != nil {
			n++
		}
		if c.Attr == "" || c.Message == "" || n != 1 {
			return fmt.Errorf("knowledge %s: condition on %q needs attr, message and exactly one of equals/not_equals/absent/present/at_least/at_most/starts_with", file, c.Attr)
		}
	}
	for _, bl := range r.Blockers {
		if len(bl.When) == 0 || bl.Error == "" || bl.Message == "" || bl.Fix == "" {
			return fmt.Errorf("knowledge %s: blocker entries need when, error, message and fix", file)
		}
	}
	for _, u := range r.Unique {
		if len(u.Attrs) == 0 || u.Error == "" || (len(u.HeldWhen) > 0) != (u.HeldMessage != "") {
			return fmt.Errorf("knowledge %s: unique entries need attrs and error, and held_when with held_message", file)
		}
	}
	for _, i := range r.InUse {
		if i.By == "" || len(i.Attrs) == 0 || i.Key == "" || i.Error == "" {
			return fmt.Errorf("knowledge %s: in_use entries need by, attrs, key and error", file)
		}
	}
	for _, t := range r.Takes {
		if t.Type == "" || t.Attr == "" || t.Key == "" || (t.Severity != "medium" && t.Severity != "high") {
			return fmt.Errorf("knowledge %s: takes entries need type, attr, key and severity medium|high", file)
		}
	}
	for _, d := range r.Disruptive {
		if d.Attr == "" || d.Effect == "" {
			return fmt.Errorf("knowledge %s: disruptive entries need attr and effect", file)
		}
		if d.Severity != "" && d.Severity != "low" && d.Severity != "medium" && d.Severity != "high" {
			return fmt.Errorf("knowledge %s: disruptive %s has invalid severity %q", file, d.Attr, d.Severity)
		}
	}
	for _, k := range r.Retention {
		if k.Attr == "" || k.Data == "" || (k.Unit != "days" && k.Unit != "hours" && k.Unit != "seconds") {
			return fmt.Errorf("knowledge %s: retention entries need attr, data and unit days|hours|seconds", file)
		}
	}
	for _, p := range r.Policies {
		if p.Attr == "" || (p.Kind != "endpoint" && p.Kind != "identity" && p.Kind != "resource" && p.Kind != "trust") {
			return fmt.Errorf("knowledge %s: policy entries need attr and kind identity|resource|trust|endpoint", file)
		}
	}
	if r.Delete != nil {
		if r.Delete.Message == "" || (r.Delete.Severity != "medium" && r.Delete.Severity != "high" && r.Delete.Severity != "critical") {
			return fmt.Errorf("knowledge %s: [delete] needs message and severity medium|high|critical", file)
		}
		if d := r.Delete.Domain; d != "" && d != "security" && d != "availability" {
			return fmt.Errorf("knowledge %s: [delete] domain must be security or availability", file)
		}
	}
	for _, f := range r.Flags {
		if f.Attr == "" || f.Unsafe == nil || f.Message == "" {
			return fmt.Errorf("knowledge %s: flag entries need attr, unsafe and message", file)
		}
		if f.Severity != "" && f.Severity != "low" && f.Severity != "medium" && f.Severity != "high" && f.Severity != "critical" {
			return fmt.Errorf("knowledge %s: flag %s has invalid severity %q", file, f.Attr, f.Severity)
		}
		if f.CreateSeverity != "" && f.CreateSeverity != "low" && f.CreateSeverity != "medium" && f.CreateSeverity != "high" && f.CreateSeverity != "critical" {
			return fmt.Errorf("knowledge %s: flag %s has invalid create_severity %q", file, f.Attr, f.CreateSeverity)
		}
	}
	return nil
}

func (r *Resource) failureConditions() []Condition {
	var out []Condition
	for _, b := range r.Blockers {
		out = append(out, b.When...)
	}
	for _, u := range r.Unique {
		out = append(out, u.HeldWhen...)
	}
	for _, u := range r.InUse {
		out = append(out, u.When...)
	}
	for _, t := range r.Takes {
		out = append(out, t.When...)
	}
	return out
}

// Get returns the knowledge for a resource type, or nil.
func (b *Base) Get(resourceType string) *Resource {
	return b.resources[resourceType]
}

// Types lists known resource types in sorted order.
func (b *Base) Types() []string {
	out := make([]string, 0, len(b.resources))
	for t := range b.resources {
		out = append(out, t)
	}
	sort.Strings(out)
	return out
}

// Top returns the top-level attribute name of a path such as a[0].b.
func Top(path string) string {
	if i := strings.IndexAny(path, ".["); i >= 0 {
		return path[:i]
	}
	return path
}

// LookupPath resolves a path such as point_in_time_recovery[0].enabled against
// an attribute map. The second result is false when any step is missing.
func LookupPath(attrs map[string]any, path string) (any, bool) {
	var cur any = attrs
	for _, step := range splitPath(path) {
		switch cur2 := cur.(type) {
		case map[string]any:
			v, ok := cur2[step]
			if !ok {
				return nil, false
			}
			cur = v
		case []any:
			var i int
			if _, err := fmt.Sscanf(step, "%d", &i); err != nil || i < 0 || i >= len(cur2) {
				return nil, false
			}
			cur = cur2[i]
		default:
			return nil, false
		}
	}
	return cur, true
}

func splitPath(path string) []string {
	var steps []string
	for _, part := range strings.Split(path, ".") {
		for part != "" {
			i := strings.IndexByte(part, '[')
			if i < 0 {
				steps = append(steps, part)
				break
			}
			if i > 0 {
				steps = append(steps, part[:i])
			}
			j := strings.IndexByte(part, ']')
			if j < i {
				break
			}
			steps = append(steps, part[i+1:j])
			part = part[j+1:]
		}
	}
	return steps
}

// Matches reports whether the condition holds for the given attribute map.
func (c Condition) Matches(attrs map[string]any) bool {
	v, ok := LookupPath(attrs, c.Attr)
	switch {
	case c.NotEquals != nil:
		return !ok || !equalValue(v, c.NotEquals)
	case c.Absent:
		return !ok || v == nil
	case c.Present:
		return ok && v != nil && v != "" && v != false
	case c.AtLeast != nil:
		f, isNum := v.(float64)
		return ok && isNum && f >= float64(*c.AtLeast)
	case c.AtMost != nil:
		f, isNum := v.(float64)
		return ok && isNum && f <= float64(*c.AtMost)
	case c.StartsWith != "":
		s, isStr := v.(string)
		return ok && isStr && strings.HasPrefix(s, c.StartsWith)
	default:
		return ok && equalValue(v, c.Equals)
	}
}

func equalValue(a, b any) bool {
	switch bv := b.(type) {
	case int64:
		if af, ok := a.(float64); ok {
			return af == float64(bv)
		}
	case float64:
		if af, ok := a.(float64); ok {
			return af == bv
		}
	}
	return fmt.Sprintf("%v", a) == fmt.Sprintf("%v", b)
}
