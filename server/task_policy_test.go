package server

import (
	"strings"
	"testing"

	"obsidra/db"
)

func TestParseRequiredUASuffix(t *testing.T) {
	cases := []struct{ desc, want string }{
		{"**Append the string `(h1)` to your user-agent as follows:** - `User-Agent: [..] (h1)`", "(h1)"},
		{"Program requires a unique string in the User-Agent. Append (acme7) to every request.", "(acme7)"},
		{"No user-agent rule in this description.", ""},
		{"Company name (K Health) and scope table only", ""},
	}
	for _, c := range cases {
		if got := parseRequiredUASuffix(c.desc); got != c.want {
			t.Errorf("parseRequiredUASuffix(%q) = %q, want %q", c.desc, got, c.want)
		}
	}
}

func TestParsePolicyConstraints(t *testing.T) {
	desc := `# Policy
Do not perform denial-of-service or stress testing.
Brute forcing credentials is prohibited.
Social engineering is forbidden.
You must not interact with any medical professional or clinical staff.
Find critical vulnerabilities on the listed assets.
Users may not be spammed.`
	got := parsePolicyConstraints(desc)
	want := map[string]bool{
		"Denial-of-service, stress, or availability testing is prohibited by the program policy.":           true,
		"Brute-force or credential-stuffing activity is prohibited by the program policy.":                  true,
		"Social engineering of staff or users is prohibited by the program policy.":                         true,
		"Interaction with clinicians, medical staff, or real patients is prohibited by the program policy.": true,
		"Spam or phishing activity is prohibited by the program policy.":                                    true,
	}
	if len(got) != len(want) {
		t.Fatalf("got %d constraints, want %d: %+v", len(got), len(want), got)
	}
	for _, c := range got {
		if !want[c.Text] || c.Kind != "deny" {
			t.Fatalf("unexpected constraint: %+v", c)
		}
	}
	scopeOnly := "| URL | app.example.com | critical | yes | yes |\nScope table only, no operation rules."
	if got := parsePolicyConstraints(scopeOnly); len(got) != 0 {
		t.Fatalf("scope prose must not become constraints: %+v", got)
	}
}

func TestSeedPolicyConstraintsIdempotent(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	task, err := m.CreateTaskWithOptions(`Do not perform denial-of-service testing.
Brute forcing is prohibited.
Only test the declared in-scope assets.`, "test", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	s := &Server{m: m}
	s.seedPolicyConstraints(task)
	s.seedPolicyConstraints(task)
	got, err := task.Store.ListConstraints()
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d constraints, want 2 after idempotent seed: %+v", len(got), got)
	}
	for _, c := range got {
		if c.Kind != "deny" || c.Origin != "system" {
			t.Fatalf("unexpected constraint: %+v", c)
		}
	}
}

func TestParseOutOfScopeClasses(t *testing.T) {
	desc := `## Out of Scope
- Findings from the APK manifest or hardcoded API keys in the mobile app.
- Network security configuration issues.
- Reports about software version disclosure.

## In Scope
- Authentication and access-control flaws.`
	got := parsePolicyConstraints(desc)
	if len(got) != 3 {
		t.Fatalf("got %d out-of-scope constraints, want 3: %+v", len(got), got)
	}
	for _, c := range got {
		if c.Kind != "deny" || !strings.HasPrefix(c.Text, "Out of scope by program policy: ") {
			t.Fatalf("unexpected constraint: %+v", c)
		}
	}
	if strings.Contains(got[len(got)-1].Text, "Authentication") {
		t.Fatal("in-scope section leaked into constraints")
	}
}

func TestResolveTaskUASuffixIdentityRules(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	literal := `Append the string "(h1)" to your user-agent.`
	if got := resolveTaskUASuffix(m.pg, literal); got != "(h1)" {
		t.Fatalf("literal rule = %q, want (h1)", got)
	}
	placeholder := `You must append your HackerOne username to the User-Agent of every request.`
	// The test DB is shared with other tests; start from a clean identity state.
	for _, key := range []string{"hackerone_username", "programs.hackerone.username", "test_email.researcher_alias"} {
		if err := m.pg.SetSetting(key, ""); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("OBSIDRA_HACKERONE_USERNAME", "")
	if got := resolveTaskUASuffix(m.pg, placeholder); got != "" {
		t.Fatalf("unconfigured username rule = %q, want empty (fail closed)", got)
	}
	// The platform already stores the HackerOne identity and researcher alias; a
	// username rule must resolve from those without a new operator field.
	if err := m.pg.SetSetting("programs.hackerone.username", "bugdotexe"); err != nil {
		t.Fatal(err)
	}
	if got := resolveTaskUASuffix(m.pg, placeholder); got != "(bugdotexe)" {
		t.Fatalf("program identity rule = %q, want (bugdotexe)", got)
	}
	if err := m.pg.SetSetting("hackerone_username", ""); err != nil {
		t.Fatal(err)
	}
	if err := m.pg.SetSetting("programs.hackerone.username", ""); err != nil {
		t.Fatal(err)
	}
	if err := m.pg.SetSetting("test_email.researcher_alias", "bugdotexe+task123@wearehackerone.com"); err != nil {
		t.Fatal(err)
	}
	if got := resolveTaskUASuffix(m.pg, placeholder); got != "(bugdotexe)" {
		t.Fatalf("researcher alias rule = %q, want (bugdotexe)", got)
	}
	if err := m.pg.SetSetting("hackerone_username", "alice7"); err != nil {
		t.Fatal(err)
	}
	if got := resolveTaskUASuffix(m.pg, placeholder); got != "(alice7)" {
		t.Fatalf("configured username rule = %q, want (alice7)", got)
	}
	if got := resolveTaskUASuffix(m.pg, `Append (username) to your user-agent.`); got != "(alice7)" {
		t.Fatalf("placeholder literal = %q, want resolved (alice7)", got)
	}
}
