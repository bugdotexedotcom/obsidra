package intercept

import (
	"testing"

	"obsidra/db"
)

// pathRule is a tool_input "contains" rule, the shape a path blocklist rule takes.
func pathRule(pattern string) compiledRule {
	return compiledRule{InterceptRule: db.InterceptRule{
		MatchTarget: "tool_input",
		MatchType:   "contains",
		Pattern:     pattern,
	}}
}

// TestRuleMatchingResolvesRelativeTraversal: a rule written for /etc/passwd never
// sees that string when the call says ../../../../etc/passwd. Once the call's
// working directory is known, the resolved form is matched too.
func TestRuleMatchingResolvesRelativeTraversal(t *testing.T) {
	rule := pathRule("/app/jwt.key")
	input := []byte(`{"command":"cat ../../jwt.key"}`)
	if ruleMatches(rule, "Bash", input, "") {
		t.Fatal("without a working directory the relative call must not match")
	}
	if !ruleMatches(rule, "Bash", input, "/app/tasks/x") {
		t.Fatal("the traversal resolves to a path the rule names, but it was not matched")
	}
}

// TestRuleMatchingResolvesRelativeFlagValues covers the common tool shape where
// the path is attached to a flag or an assignment.
func TestRuleMatchingResolvesRelativeFlagValues(t *testing.T) {
	rule := pathRule("/var/obsidra/jwt.key")
	input := []byte(`{"command":"cp --source=../../../jwt.key /tmp/x"}`)
	if !ruleMatches(rule, "Bash", input, "/var/obsidra/tasks/a/b") {
		t.Fatal("a relative argument attached to --source= was not resolved for matching")
	}
}

// TestRuleMatchingLeavesAbsoluteAndOrdinaryTextAlone pins that the resolver adds
// a candidate and does not rewrite the behaviour everything else relies on.
func TestRuleMatchingLeavesAbsoluteAndOrdinaryTextAlone(t *testing.T) {
	abs := pathRule("/etc/passwd")
	if !ruleMatches(abs, "Bash", []byte(`{"command":"cat /etc/passwd"}`), "/app") {
		t.Fatal("an absolute path stopped matching")
	}
	plain := pathRule("echo hello")
	if !ruleMatches(plain, "Bash", []byte(`{"command":"echo hello"}`), "/app") {
		t.Fatal("ordinary text stopped matching")
	}
}

// TestResolvedPathForm covers the resolver itself.
func TestResolvedPathForm(t *testing.T) {
	cases := []struct {
		name, in, workDir, want string
	}{
		{"traversal", "cat ../../jwt.key", "/app/tasks/x", "cat /app/jwt.key"},
		{"dot relative", "ls ./a/../b", "/app/tasks/1", "ls /app/tasks/1/b"},
		{"absolute is already resolved", "cat /etc/passwd", "/app", ""},
		{"url is not a path", "curl https://example.com/a/b", "/app", ""},
		{"no working directory", "cat ../../etc/passwd", "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := resolvedPathForm(tc.in, tc.workDir); got != tc.want {
				t.Fatalf("resolvedPathForm(%q, %q) = %q, want %q", tc.in, tc.workDir, got, tc.want)
			}
		})
	}
}
