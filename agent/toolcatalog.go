package agent

import (
	"context"
	"encoding/json"

	actool "obsidra-sdk/tool"
)

// This file turns "built-in tools" from plain code into an enumerable catalog that
// the DB can override:
//   - BuiltinToolSeeds(): expands the built-in tool sets of the three execution
//     agents into seed records (key + description + parameter schema + default agent
//     bindings) for the server to seed idempotently into the tools table at startup.
//   - ToolResolve hook: at runtime, applies the tools rows from the DB to the
//     assembled tools - "filter per agent + override description/schema + inject
//     parameter defaults". key/handler stay in the code layer; the DB only changes
//     "the prose and the defaults".
// handler (Call behavior) always comes from code - the DB cannot change it, only the
// description and default arguments the model sees.

// ToolSeed is a seedable snapshot of one built-in tool: key is CoreTool.Name()
// (hard-bound to the handler, read-only in the UI), Desc/Schema come from the tool
// definition in code, and Agents lists which agents code binds it to by default.
type ToolSeed struct {
	Key    string         // = CoreTool.Name(), the primary key, immutable
	Desc   string         // top-level description (overridable in the UI)
	Schema map[string]any // parameter JSON-Schema (structure read-only; description/default editable in the UI)
	Agents []string       // default bound agent keys (worker/planner/mainagent)
}

// builtinToolsByAgent builds each execution agent's domain tool set from a
// "read-only shell" ToolSet (nil stores). The tool constructors only put closures
// into the Spec and never dereference the store while constructing, so nil is safe -
// these tools are only used here to read Name()/Description()/InputSchema() and are
// never Called.
//
// It deliberately [excludes] the SDK's generic tools actool.DefaultTools() (Read/
// Write/Edit/MultiEdit/LS/Glob/Grep/Bash): every agent has them unconditionally with
// no "bound to whom" trade-off, and most of their description lives in Prompt() (this
// table overrides only Description(), which would be a half-override and misleading).
// Not seeded → no DB row → ToolResolve passes them through untouched, so behavior is
// as before. Only obsidra's own domain tools enter the table.
func builtinToolsByAgent() map[string][]actool.CoreTool {
	ts := NewToolSet(nil, "")
	// Seed analyze_image in the DB tool catalog for both mainagent and worker;
	// runtime inclusion is still gated by visionAnalyze != nil.
	ts.SetVisionAnalyzer(func(context.Context, string, string) (string, error) { return "", nil })
	return map[string][]actool.CoreTool{
		"mainagent": ts.MainAgentTools(),
		"planner":   ts.PlannerTools(),
		"worker":    ts.WorkerTools(),
		// goals (the goal decomposer) binds set_goals + set_constraints + add_task_scope
		// by default so AugmentTools("goals", ...) keeps the scope-registration tool.
		"goals": {ts.setGoals(), ts.setConstraints(), ts.addTaskScope()},
		// auto binds the vulnerability reporting + asset management tools by default;
		// other domain tools can be checked in the UI as needed. New databases are seeded
		// from here; older ones are migrated by seedAutoDefaultBindings.
		"auto": {ts.addFinding(), ts.insertAssets(), ts.addCompanyScope(), ts.listAssets(), ts.listCompanies()},
		// pentest (standalone pentest agent) defaults: list assets / insert assets / report finding / list findings / list companies.
		// New databases are seeded from here; older ones are migrated by seedPentestDefaultBindings.
		"pentest": {ts.listAssets(), ts.insertAssets(), ts.addFinding(), ts.listFindings(), ts.listCompanies()},
	}
}

// defaultUnbound: these system tools still enter the catalog as usual (visible in the
// web UI and manually checkable per agent) but are [not bound to any agent] by
// default - ToolResolve drops tools with an empty binding for every agent, so they
// must be opted into explicitly. They stay in some agent's base tool set (e.g.
// goal_met in PlannerTools) for two reasons: it lets the seed construct them and read
// their desc/schema, and once a user binds them back the runtime base contains them,
// so ToolResolve keeps them.
//
// goal_met: skips per-goal prove_goal and declares [the whole task done] globally; it
// carries weight and risks misjudgment, and duplicates "prove_goal marks the last
// goal → automatic finish", so no agent gets it by default and it is bound manually
// when needed.
var defaultUnbound = map[string]bool{"goal_met": true}

// BuiltinToolSeeds merges each agent's built-in tool set into a deduplicated seed
// list: tools with the same name (e.g. list_assets, which several agents have) merge
// into one entry with the union of Agents; tools in defaultUnbound are forced to an
// empty binding.
func BuiltinToolSeeds() []ToolSeed {
	byAgent := builtinToolsByAgent()
	order := []string{"mainagent", "goals", "planner", "worker", "auto", "pentest"}

	type acc struct {
		tool   actool.CoreTool
		agents []string
	}
	m := map[string]*acc{}
	var keys []string
	for _, ak := range order {
		for _, t := range byAgent[ak] {
			a, ok := m[t.Name()]
			if !ok {
				a = &acc{tool: t}
				m[t.Name()] = a
				keys = append(keys, t.Name())
			}
			a.agents = append(a.agents, ak)
		}
	}

	out := make([]ToolSeed, 0, len(keys))
	for _, k := range keys {
		a := m[k]
		agents := a.agents
		if defaultUnbound[k] {
			agents = []string{} // enters the catalog and can be bound manually, but no agent gets it by default (store [] not null, same as other tools)
		}
		out = append(out, ToolSeed{
			Key:    k,
			Desc:   a.tool.Description(),
			Schema: a.tool.InputSchema(),
			Agents: agents,
		})
	}
	return out
}

// ToolResolve, if set, post-processes an agent's fully-assembled tool list against
// the DB tools table: it drops tools not bound to this agent (or globally disabled)
// and wraps the rest so the model sees the DB-overridden description/schema and
// default arguments get injected. Tools with no matching DB row (MCP/skill/host tools like
// traffic) pass through untouched. nil = tools unchanged. Wired in server/assembly.go.
var ToolResolve func(ctx context.Context, agentKey string, tools []actool.CoreTool) []actool.CoreTool

// DecorateTool wraps t so Description()/InputSchema() report the DB overrides and
// Call() injects scalar parameter defaults (from schema's "default" props) whenever
// the model omitted them. Name/Prompt/permission/scheduler flags delegate to t, so
// the tool's identity and handler are unchanged. Empty desc/schema fall back to t's.
func DecorateTool(t actool.CoreTool, desc string, schema map[string]any) actool.CoreTool {
	if desc == "" {
		desc = t.Description()
	}
	if len(schema) == 0 {
		schema = t.InputSchema()
	}
	return &overriddenTool{CoreTool: t, desc: desc, schema: schema}
}

// overriddenTool is a CoreTool decorator: it embeds the original (so all behavioral
// methods — Prompt/IsReadOnly/IsConcurrencySafe/CheckPermissions/Name — delegate)
// and overrides only the model-facing description/schema plus default injection.
type overriddenTool struct {
	actool.CoreTool
	desc   string
	schema map[string]any
}

func (o *overriddenTool) Description() string         { return o.desc }
func (o *overriddenTool) InputSchema() map[string]any { return o.schema }

func (o *overriddenTool) Call(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	return o.CoreTool.Call(ctx, injectDefaults(in, o.schema), tc)
}

// injectDefaults fills scalar parameter defaults declared in the (possibly edited)
// schema into the input JSON whenever the model omitted the field or left it empty/
// null. Structure (names/types/required) is untouched — only the defaults are merged in.
func injectDefaults(in json.RawMessage, schema map[string]any) json.RawMessage {
	defs := scalarDefaults(schema)
	if len(defs) == 0 {
		return in
	}
	m := map[string]json.RawMessage{}
	if len(in) > 0 {
		if err := json.Unmarshal(in, &m); err != nil {
			return in // non-object input: don't touch it
		}
	}
	changed := false
	for k, dv := range defs {
		if cur, ok := m[k]; !ok || isEmptyJSON(cur) {
			m[k] = dv
			changed = true
		}
	}
	if !changed {
		return in
	}
	b, err := json.Marshal(m)
	if err != nil {
		return in
	}
	return b
}

// scalarDefaults extracts properties[k]["default"] for scalar params (string/
// integer/number/boolean). Array/object defaults are skipped: merging them is
// ambiguous and not worth the surprise.
func scalarDefaults(schema map[string]any) map[string]json.RawMessage {
	props, _ := schema["properties"].(map[string]any)
	if len(props) == 0 {
		return nil
	}
	out := map[string]json.RawMessage{}
	for name, raw := range props {
		p, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		dv, ok := p["default"]
		if !ok || dv == nil {
			continue
		}
		switch p["type"] {
		case "string", "integer", "number", "boolean":
			if b, err := json.Marshal(dv); err == nil {
				out[name] = b
			}
		}
	}
	return out
}

func isEmptyJSON(raw json.RawMessage) bool {
	s := string(raw)
	return s == "null" || s == `""`
}
