package plan

import (
	"regexp"
	"sort"
	"strings"
)

// Module is one module of the plan's configuration representation.
type Module struct {
	Resources   []ConfigResource      `json:"resources"`
	ModuleCalls map[string]ModuleCall `json:"module_calls"`
	Outputs     map[string]Output     `json:"outputs"`
}

// ConfigResource is a resource block as written, before count and for_each.
type ConfigResource struct {
	Address           string         `json:"address"`
	Mode              string         `json:"mode"`
	Type              string         `json:"type"`
	Name              string         `json:"name"`
	ProviderConfigKey string         `json:"provider_config_key"`
	Expressions       map[string]any `json:"expressions"`
	CountExpression   any            `json:"count_expression"`
	ForEachExpression any            `json:"for_each_expression"`
	DependsOn         []string       `json:"depends_on"`
}

// ModuleCall is a module block and the module it loads.
type ModuleCall struct {
	Expressions       map[string]any `json:"expressions"`
	CountExpression   any            `json:"count_expression"`
	ForEachExpression any            `json:"for_each_expression"`
	DependsOn         []string       `json:"depends_on"`
	Module            Module         `json:"module"`
}

// Output is a module output.
type Output struct {
	Expression any      `json:"expression"`
	DependsOn  []string `json:"depends_on"`
}

// Configuration is the configuration section of the plan.
type Configuration struct {
	RootModule Module `json:"root_module"`
}

// StateModule is one module of prior_state. Only dependencies are read from
// it: attribute values come from resource_changes, which carry their masks.
type StateModule struct {
	Resources []struct {
		Address   string   `json:"address"`
		DependsOn []string `json:"depends_on"`
	} `json:"resources"`
	ChildModules []StateModule `json:"child_modules"`
}

// PriorState is the state the plan was made against.
type PriorState struct {
	Values struct {
		RootModule StateModule `json:"root_module"`
	} `json:"values"`
}

var indexPattern = regexp.MustCompile(`\[(?:"(?:[^"\\]|\\.)*"|[0-9]+)\]`)

// ConfigAddress drops instance keys: module.a["x"].aws_vpc.v[0] becomes
// module.a.aws_vpc.v, the address of the block that declares it.
func ConfigAddress(address string) string { return indexPattern.ReplaceAllString(address, "") }

// Graph answers dependency questions between resource blocks. It joins what
// the configuration refers to with what the state recorded, because either
// can be missing: a deleted resource has no configuration, a new one no state.
type Graph struct {
	deps      map[string]map[string]bool // direct
	closure   map[string]map[string]bool
	resources map[string]configNode
	calls     map[string]callNode
	opaque    map[string]bool
}

type configNode struct {
	module string
	res    ConfigResource
}

type callNode struct {
	parent string
	call   ModuleCall
}

// NewGraph builds the dependency graph of a plan.
func NewGraph(p *Plan) *Graph {
	g := &Graph{
		deps: map[string]map[string]bool{}, closure: map[string]map[string]bool{},
		resources: map[string]configNode{}, calls: map[string]callNode{}, opaque: map[string]bool{},
	}
	root := p.Configuration.RootModule
	g.index("", root)
	g.calls[""] = callNode{call: ModuleCall{Module: root}}
	for addr, n := range g.resources {
		refs := collectRefs(n.res.Expressions)
		refs = append(refs, collectRefs(n.res.CountExpression)...)
		refs = append(refs, collectRefs(n.res.ForEachExpression)...)
		refs = append(refs, n.res.DependsOn...)
		g.link(addr, n.module, refs)
		// depends_on, count and for_each on a module call hold back
		// everything inside the module.
		for m := n.module; m != ""; m = g.calls[m].parent {
			c := g.calls[m]
			r := append(collectRefs(c.call.CountExpression), collectRefs(c.call.ForEachExpression)...)
			g.link(addr, c.parent, append(r, c.call.DependsOn...))
		}
	}
	g.state(p.PriorState.Values.RootModule)
	return g
}

func (g *Graph) index(module string, m Module) {
	for _, r := range m.Resources {
		addr := r.Type + "." + r.Name
		if r.Mode == "data" {
			addr = "data." + addr
		}
		g.resources[join(module, addr)] = configNode{module, r}
	}
	for name, c := range m.ModuleCalls {
		path := join(module, "module."+name)
		g.calls[path] = callNode{parent: module, call: c}
		g.index(path, c.Module)
	}
}

func (g *Graph) state(m StateModule) {
	for _, r := range m.Resources {
		from := ConfigAddress(r.Address)
		for _, d := range r.DependsOn {
			g.add(from, ConfigAddress(d))
		}
	}
	for _, c := range m.ChildModules {
		g.state(c)
	}
}

func (g *Graph) add(from, to string) {
	if from == to {
		return
	}
	if g.deps[from] == nil {
		g.deps[from] = map[string]bool{}
	}
	g.deps[from][to] = true
}

func (g *Graph) link(addr, module string, refs []string) {
	found, opaque := g.resolve(module, refs, map[string]bool{})
	for _, t := range found {
		g.add(addr, t)
	}
	if opaque {
		g.opaque[addr] = true
	}
}

// resolve follows references through variables and outputs to the resource
// blocks behind them. The plan does not carry the expressions of locals, so a
// reference to one cannot be followed; opaque reports that this happened.
func (g *Graph) resolve(module string, refs []string, seen map[string]bool) (out []string, opaque bool) {
	for _, ref := range refs {
		key := module + "|" + ref
		if seen[key] {
			continue
		}
		seen[key] = true
		steps := strings.Split(ConfigAddress(ref), ".")
		var more []string
		op := false
		switch {
		case steps[0] == "local":
			op = true
		case steps[0] == "var" && len(steps) > 1:
			if module != "" {
				c := g.calls[module]
				more, op = g.resolve(c.parent, collectRefs(c.call.Expressions[steps[1]]), seen)
			}
		case steps[0] == "module" && len(steps) > 1:
			path := join(module, "module."+steps[1])
			if len(steps) == 2 {
				// Terraform lists module.x beside module.x.output; only a
				// reference to the whole module stands alone.
				if !hasPrefix(refs, "module."+steps[1]) {
					more = g.within(path)
				}
				break
			}
			if o, ok := g.calls[path].call.Module.Outputs[steps[2]]; ok {
				more, op = g.resolve(path, append(collectRefs(o.Expression), o.DependsOn...), seen)
			}
		case steps[0] == "data" && len(steps) > 2:
			more = []string{join(module, strings.Join(steps[:3], "."))}
		case len(steps) > 1:
			a := join(module, steps[0]+"."+steps[1])
			if _, ok := g.resources[a]; ok {
				more = []string{a}
			}
		}
		out = append(out, more...)
		opaque = opaque || op
	}
	return out, opaque
}

func hasPrefix(refs []string, module string) bool {
	for _, r := range refs {
		c := ConfigAddress(r)
		if strings.HasPrefix(c, module+".") {
			return true
		}
	}
	return false
}

func (g *Graph) within(module string) []string {
	var out []string
	for a := range g.resources {
		if strings.HasPrefix(a, module+".") {
			out = append(out, a)
		}
	}
	return out
}

// DependsOn reports whether block a depends on block b, directly or not.
func (g *Graph) DependsOn(a, b string) bool { return g.all(a)[b] }

func (g *Graph) all(a string) map[string]bool {
	if c, ok := g.closure[a]; ok {
		return c
	}
	c := map[string]bool{}
	stack := []string{a}
	for len(stack) > 0 {
		n := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		for d := range g.deps[n] {
			if !c[d] {
				c[d] = true
				stack = append(stack, d)
			}
		}
	}
	g.closure[a] = c
	return c
}

// Opaque reports whether the block, or anything it depends on, refers to a
// local value, whose own references the plan does not show.
func (g *Graph) Opaque(a string) bool {
	if g.opaque[a] {
		return true
	}
	for d := range g.all(a) {
		if g.opaque[d] {
			return true
		}
	}
	return false
}

// Provider returns the provider configuration a block uses, or "" when the
// block is no longer in the configuration.
func (g *Graph) Provider(a string) string { return g.resources[a].res.ProviderConfigKey }

// Target names the single resource attribute an argument is taken from, such
// as "aws_vpc.v.id", when the argument is exactly one such reference.
func (g *Graph) Target(a, attr string) (block, attribute string, ok bool) {
	n, found := g.resources[a]
	if !found {
		return "", "", false
	}
	module := n.module
	expr := n.res.Expressions[attr]
	for depth := 0; depth < 32; depth++ {
		ref, ok := singleRef(expr)
		if !ok {
			return "", "", false
		}
		steps := strings.Split(ref, ".")
		switch {
		case steps[0] == "var" && len(steps) == 2 && module != "":
			c := g.calls[module]
			expr, module = c.call.Expressions[steps[1]], c.parent
		case steps[0] == "module" && len(steps) == 3:
			path := join(module, "module."+steps[1])
			o, found := g.calls[path].call.Module.Outputs[steps[2]]
			if !found {
				return "", "", false
			}
			expr, module = o.Expression, path
		case len(steps) == 3 && steps[0] != "data":
			b := join(module, steps[0]+"."+steps[1])
			if _, found := g.resources[b]; !found {
				return "", "", false
			}
			return b, steps[2], true
		default:
			return "", "", false
		}
	}
	return "", "", false
}

// singleRef returns the reference of an expression that mentions one thing.
// Terraform lists a reference followed by its own prefixes. Anything indexed
// is rejected: which instance is meant is not recorded.
func singleRef(expr any) (string, bool) {
	refs := collectRefs(expr)
	if len(refs) == 0 {
		return "", false
	}
	sort.Slice(refs, func(i, j int) bool { return len(refs[i]) > len(refs[j]) })
	for _, r := range refs {
		if strings.Contains(r, "[") || (r != refs[0] && !strings.HasPrefix(refs[0], r+".")) {
			return "", false
		}
	}
	return refs[0], true
}

// collectRefs gathers every "references" list in an expression tree.
func collectRefs(v any) []string {
	var out []string
	switch t := v.(type) {
	case map[string]any:
		if refs, ok := t["references"].([]any); ok {
			for _, r := range refs {
				if s, ok := r.(string); ok {
					out = append(out, s)
				}
			}
		}
		for k, c := range t {
			if k != "references" && k != "constant_value" {
				out = append(out, collectRefs(c)...)
			}
		}
	case []any:
		for _, c := range t {
			out = append(out, collectRefs(c)...)
		}
	}
	return out
}

func join(module, address string) string {
	if module == "" {
		return address
	}
	return module + "." + address
}
