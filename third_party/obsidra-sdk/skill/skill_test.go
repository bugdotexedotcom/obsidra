package skill

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"obsidra-sdk/llm"
	"obsidra-sdk/tool"
)

func TestSkillToolReturnsInstructions(t *testing.T) {
	r := NewRegistry(Skill{
		Name:         "release",
		Description:  "cut a release",
		WhenToUse:    "when the user wants to ship a version",
		Instructions: "1. bump version\n2. tag\n3. push",
	})
	st := r.Tool()
	// Description is the primary discovery field (agentskills.io); WhenToUse is a
	// fallback only when Description is empty.
	if !strings.Contains(st.Prompt(), "release") {
		t.Fatalf("tool prompt missing the skill in its category index: %q", st.Prompt())
	}
	if !strings.Contains(st.Prompt(), "load one with Skill") {
		t.Fatalf("tool prompt must tell the model to load a skill by name: %q", st.Prompt())
	}
	res, _ := st.Call(context.Background(), []byte(`{"name":"release","args":"v2.0"}`), &tool.ToolContext{})
	// A1: instructions travel as an independent user message (Result.Extra), not
	// in the tool_result — the tool_result is a short acknowledgement.
	if !strings.Contains(res.Flatten(), "loaded") {
		t.Fatalf("expected ack in tool_result, got: %q", res.Flatten())
	}
	if len(res.Extra) != 1 {
		t.Fatalf("expected 1 extra message, got %d", len(res.Extra))
	}
	body := res.Extra[0].Text()
	if !strings.Contains(body, "1. bump version") || !strings.Contains(body, "v2.0") {
		t.Fatalf("skill instructions message: %q", body)
	}
	if name, ok := llm.SkillInvocationName(res.Extra[0]); !ok || name != "release" {
		t.Fatalf("extra message not a skill invocation for release: name=%q ok=%v", name, ok)
	}
	res, _ = st.Call(context.Background(), []byte(`{"name":"nope"}`), &tool.ToolContext{})
	if !res.IsError {
		t.Fatal("unknown skill should error")
	}
}

func TestParseRealYAML(t *testing.T) {
	// Things the old hand-rolled parser could not handle: a quoted colon in the
	// value, and a multi-line block scalar.
	src := "---\n" +
		"name: deploy\n" +
		"description: \"ship it: fast and safe\"\n" +
		"whenToUse: |\n" +
		"  line one\n" +
		"  line two\n" +
		"mcps:\n" +
		"  - browser\n" +
		"  - nmap\n" +
		"---\n" +
		"Body here."
	sk := parse(src)
	if sk.Description != "ship it: fast and safe" {
		t.Fatalf("quoted-colon description mishandled: %q", sk.Description)
	}
	if !strings.Contains(sk.WhenToUse, "line one") || !strings.Contains(sk.WhenToUse, "line two") {
		t.Fatalf("multi-line block scalar mishandled: %q", sk.WhenToUse)
	}
	if strings.Join(sk.MCPs, ",") != "browser,nmap" {
		t.Fatalf("block-list mcps mishandled: %v", sk.MCPs)
	}
	if sk.Instructions != "Body here." {
		t.Fatalf("body mishandled: %q", sk.Instructions)
	}
}

func TestParseMalformedYAMLDegrades(t *testing.T) {
	// Broken YAML in the header must not drop the skill: fields empty, body loads.
	sk := parse("---\n: : : not valid\n\t- bad indent\n---\nStill loads.")
	if sk.Instructions != "Still loads." {
		t.Fatalf("body should still load on bad frontmatter, got %q", sk.Instructions)
	}
}

// The index that rides in the Skill prompt must stay small: it is paid for on every request.
// It lists categories, not every skill, so this is the budget the old flat listing blew.
func TestIndexIsBounded(t *testing.T) {
	r := NewRegistry()
	for i := 0; i < 400; i++ {
		r.Add(Skill{
			Name:        "skill-" + strconv.Itoa(i),
			Description: strings.Repeat("d", 400),
			Category:    "cat-" + strconv.Itoa(i%12),
		})
	}
	prompt := r.Tool().Prompt()
	if len(prompt) > maxSkillIndexChars+500 {
		t.Fatalf("index not bounded: %d chars", len(prompt))
	}
	// Every category appears, so the model can see the shape of the library.
	for i := 0; i < 12; i++ {
		if !strings.Contains(prompt, "cat-"+strconv.Itoa(i)+" (") {
			t.Fatalf("category cat-%d missing from the index", i)
		}
	}
}

// A skill whose name or description matches must be reachable through search, including when
// the index only lists a few examples of its category.
func TestSearchFindsSkillsByNameAndDescription(t *testing.T) {
	r := NewRegistry(
		Skill{Name: "race-condition", Category: "vulnerabilities", Description: "Race two requests against a coupon redemption."},
		Skill{Name: "xss", Category: "vulnerabilities", Description: "Cross-site scripting in reflected and stored contexts."},
		Skill{Name: "browser-session", Category: "methodology", Description: "Driving the supervised browser and capturing evidence."},
	)
	cases := []struct{ query, want string }{
		{"race condition", "race-condition"},
		{"coupon redemption", "race-condition"},
		{"cross-site scripting", "xss"},
		{"capturing evidence from a browser", "browser-session"},
	}
	for _, c := range cases {
		matches := r.Search(c.query, "", 3)
		if len(matches) == 0 {
			t.Errorf("%q found nothing", c.query)
			continue
		}
		if matches[0].Name != c.want {
			t.Errorf("%q ranked %q first, want %q", c.query, matches[0].Name, c.want)
		}
	}
	// The category filter narrows, and a category that holds nothing returns nothing.
	if got := r.Search("xss", "methodology", 3); len(got) != 0 {
		t.Errorf("category filter leaked: %v", got)
	}
	if got := r.Search("nonsense query with no skill", "", 3); len(got) != 0 {
		t.Errorf("a query with no match returned %d skills", len(got))
	}
	// A no-match result still teaches the model where to look next.
	tool := r.SearchTool()
	res, err := tool.Call(context.Background(), []byte(`{"query":"zzzz"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.Flatten(), "No skill matched") || !strings.Contains(res.Flatten(), "Categories") {
		t.Errorf("no-match guidance = %q", res.Flatten())
	}
}

// Search must respect its own limits, since the model pays for every line it gets back.
func TestSearchLimitsAndShortDescriptions(t *testing.T) {
	r := NewRegistry()
	for i := 0; i < 20; i++ {
		r.Add(Skill{Name: "skill-" + strconv.Itoa(i), Category: "c", Description: "matching description"})
	}
	if got := r.Search("matching", "", 5); len(got) != 5 {
		t.Fatalf("limit ignored: %d matches", len(got))
	}
	if got := r.Search("matching", "", 100); len(got) != 15 {
		t.Fatalf("limit not capped: %d matches", len(got))
	}
	tool := r.SearchTool()
	res, err := tool.Call(context.Background(), []byte(`{"query":"matching","limit":2}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(res.Flatten(), "\n- ") != 2 {
		t.Errorf("tool returned the wrong number of lines: %q", res.Flatten())
	}
}

func TestLoadDir(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "audit.md"), []byte("---\nname: audit\ndescription: security audit\nwhenToUse: when reviewing for vulns\n---\n\nReview the code for OWASP top 10."), 0o644)
	// A subdirectory skill.
	sub := filepath.Join(dir, "deploy")
	os.MkdirAll(sub, 0o755)
	os.WriteFile(filepath.Join(sub, "SKILL.md"), []byte("---\nname: deploy\n---\nRun make deploy."), 0o644)

	r, err := LoadDir(dir)
	if err != nil {
		t.Fatalf("LoadDir: %v", err)
	}
	a, ok := r.Get("audit")
	if !ok || !strings.Contains(a.Instructions, "OWASP") || a.WhenToUse == "" {
		t.Fatalf("audit skill: %+v ok=%v", a, ok)
	}
	d, ok := r.Get("deploy")
	if !ok || !strings.Contains(d.Instructions, "make deploy") {
		t.Fatalf("deploy skill: %+v ok=%v", d, ok)
	}
}

// Aliases are written for discovery: a hunter searches "port scanning" or "naabu-cli", not the
// skill's canonical name. They must parse and they must rank.
func TestAliasesParseAndRank(t *testing.T) {
	src := "---\nname: naabu\naliases: [\"naabu-cli\", \"port-scanning\"]\ncategory: tooling\ndescription: port scanner\n---\nBody."
	sk := parse(src)
	if len(sk.Aliases) != 2 || sk.Aliases[0] != "naabu-cli" || sk.Aliases[1] != "port-scanning" {
		t.Fatalf("aliases = %v", sk.Aliases)
	}
	if sk.Category != "tooling" {
		t.Fatalf("category = %q", sk.Category)
	}
	r := NewRegistry(
		Skill{Name: "naabu", Category: "tooling", Aliases: []string{"naabu-cli", "port-scanning"}, Description: "Port scanner for hosts in scope."},
		Skill{Name: "recon-mapping", Category: "reconnaissance", Description: "Map a target's surface before testing."},
	)
	for _, q := range []string{"naabu-cli", "port-scanning"} {
		matches := r.Search(q, "", 2)
		if len(matches) == 0 || matches[0].Name != "naabu" {
			t.Errorf("%q ranked %v, want naabu first", q, names(matches))
		}
	}
	// An alias hit must not beat an exact name hit for another skill.
	r2 := NewRegistry(
		Skill{Name: "naabu", Aliases: []string{"scanner"}, Description: "port scanner"},
		Skill{Name: "scanner", Description: "a skill literally called scanner"},
	)
	if matches := r2.Search("scanner", "", 2); len(matches) == 0 || matches[0].Name != "scanner" {
		t.Errorf("an exact name must outrank an alias hit, got %v", names(matches))
	}
}

func names(skills []Skill) []string {
	out := make([]string, 0, len(skills))
	for _, s := range skills {
		out = append(out, s.Name)
	}
	return out
}

// depends_on was declared by most of the library and parsed by nothing, so the field was
// decoration. It must parse in both YAML forms and reach the agent when a skill is loaded.
func TestDependsOnParsesAndResolves(t *testing.T) {
	inline := parse("---\nname: a\ndepends_on: [race-conditions, \"business-logic\"]\n---\nBody.")
	if strings.Join(inline.DependsOn, ",") != "race-conditions,business-logic" {
		t.Fatalf("inline depends_on = %v", inline.DependsOn)
	}
	block := parse("---\nname: a\ndepends_on:\n  - race-conditions\n  - business-logic\n---\nBody.")
	if strings.Join(block.DependsOn, ",") != "race-conditions,business-logic" {
		t.Fatalf("block depends_on = %v", block.DependsOn)
	}
	empty := parse("---\nname: a\ndepends_on: []\n---\nBody.")
	if len(empty.DependsOn) != 0 {
		t.Fatalf("empty depends_on = %v", empty.DependsOn)
	}

	r := NewRegistry(
		Skill{Name: "race-conditions", Description: "races"},
		Skill{Name: "business-logic", Description: "logic"},
		Skill{Name: "toctou-attacks", Description: "toctou", DependsOn: []string{"race_conditions", "Business_Logic", "gone-skill"}},
	)
	s, _ := r.Get("toctou-attacks")
	resolved, unresolved := r.Dependencies(s)
	if len(resolved) != 2 {
		t.Fatalf("resolved = %v, want the two skills addressed in the other spelling", resolved)
	}
	if len(unresolved) != 1 || unresolved[0] != "gone-skill" {
		t.Fatalf("unresolved = %v, want gone-skill", unresolved)
	}

	// A skill that lists itself is not told to load itself again.
	r2 := NewRegistry(Skill{Name: "loop", DependsOn: []string{"loop"}})
	s2, _ := r2.Get("loop")
	if resolved, _ := r2.Dependencies(s2); len(resolved) != 0 {
		t.Fatalf("self dependency resolved = %v", resolved)
	}
}

// Load must tell the agent what else to load, since a procedure applied without its
// prerequisites is the failure this field was written to prevent.
func TestLoadReportsPrerequisites(t *testing.T) {
	r := NewRegistry(
		Skill{Name: "race-conditions", Description: "races", Instructions: "go fast"},
		Skill{Name: "business-logic", Description: "logic", Instructions: "think"},
		Skill{Name: "toctou-attacks", Description: "toctou", Instructions: "check time",
			DependsOn: []string{"race-conditions", "business-logic"}},
	)
	res, err := r.Tool().Call(context.Background(), []byte(`{"name":"toctou-attacks"}`), &tool.ToolContext{})
	if err != nil {
		t.Fatal(err)
	}
	out := res.Flatten()
	if !strings.Contains(out, "Prerequisites") || !strings.Contains(out, "business-logic") || !strings.Contains(out, "race-conditions") {
		t.Fatalf("load acknowledgement missing prerequisites: %q", out)
	}
	// A skill without dependencies must not gain a prerequisite line.
	res, err = r.Tool().Call(context.Background(), []byte(`{"name":"race-conditions"}`), &tool.ToolContext{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(res.Flatten(), "Prerequisites") {
		t.Fatalf("prerequisite line on a skill with none: %q", res.Flatten())
	}
}

func TestGetResolvesDeclaredAliases(t *testing.T) {
	r := NewRegistry(Skill{Name: "race-conditions", Aliases: []string{"race-condition"}})
	got, ok := r.Get("race-condition")
	if !ok || got.Name != "race-conditions" {
		t.Fatalf("alias lookup = %+v ok=%v", got, ok)
	}
	if _, ok := r.Get("missing"); ok {
		t.Fatal("unknown name resolved")
	}
}
