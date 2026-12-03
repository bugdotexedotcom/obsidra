//go:build ignore

// Factory Mutation Testing Harness (Principle 3: plant deliberate faults in
// Obsidra's deterministic security & factory gates and prove that `go test`
// kills 100% of mutants — zero silent regressions).
//
// Usage (from repo root):
//   go run scripts/mutation_check.go
package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

type mutant struct {
	name    string
	file    string
	find    string
	replace string
	pkg     string
	testRun string
}

var mutants = []mutant{
	{
		name:    "scope_exclusion_bypass",
		file:    "guard/guard.go",
		find:    `if g.exclusionCheck != nil`,
		replace: `if false && g.exclusionCheck != nil`,
		pkg:     "./guard",
		testRun: "Test",
	},
	{
		name:    "secret_redaction_skip",
		file:    "jsanalysis/redact.go",
		find:    `for _, pat := range secretValuePatterns {`,
		replace: `for _, pat := range []*regexp.Regexp{} { _ = secretValuePatterns;`,
		pkg:     "./jsanalysis",
		testRun: "TestDeepPipelineMinifiedChunksTemplatesDataflowsAndDepConf",
	},
	{
		name:    "learning_opinion_admission_bypass",
		file:    "db/target_learnings.go",
		find:    `if strings.TrimSpace(l.EvidenceExchangeID) == "" {`,
		replace: `if false && strings.TrimSpace(l.EvidenceExchangeID) == "" {`,
		pkg:     "./db",
		testRun: "TestTargetLearningAdmissionGateAndDeathConditions",
	},
	{
		name:    "learning_death_condition_disabled",
		file:    "db/target_learnings.go",
		find:    `if dc.ExpectedStatus > 0 && obs.StatusCode > 0 && obs.StatusCode != dc.ExpectedStatus {`,
		replace: `if false && dc.ExpectedStatus > 0 && obs.StatusCode > 0 && obs.StatusCode != dc.ExpectedStatus {`,
		pkg:     "./db",
		testRun: "TestTargetLearningAdmissionGateAndDeathConditions",
	},
	{
		name:    "single_page_budget_disabled",
		file:    "agent/output_budget.go",
		find:    `if len(raw) <= w.maxBytes {`,
		replace: `if true || len(raw) <= w.maxBytes {`,
		pkg:     "./agent",
		testRun: "TestSinglePageOutputBudgetSpillsAndCollapsesUnchangedPolls",
	},
	{
		name:    "waf_circuit_breaker_disabled",
		file:    "traffic/waf_breaker.go",
		find:    `if !isThrottle {`,
		replace: `if true || !isThrottle {`,
		pkg:     "./traffic",
		testRun: "TestWAFBreakerExponentialBackoffRetryAfterAndApp403Distinction",
	},
	{
		name:    "cold_reader_mutating_tool_leak",
		file:    "server/cold_review.go",
		find:    `MaxTokens: 900,`,
		replace: `MaxTokens: 900, Tools: []llm.ToolSchema{{Name: "update_finding_report"}},`,
		pkg:     "./server",
		testRun: "TestColdReaderHasZeroToolsAndRejectsDecoy",
	},
}

func main() {
	killed := 0
	survived := 0
	for i, m := range mutants {
		// Pre-flight: prove the baseline test genuinely PASSES before mutating.
		baseCmd := exec.Command("go", "test", "-count=1", "-run", m.testRun, m.pkg)
		if baseOut, baseErr := baseCmd.CombinedOutput(); baseErr != nil {
			fmt.Printf("[%d/%d] BASELINE_FAIL %-32s (%s):\n%s\n", i+1, len(mutants), m.name, m.pkg, string(baseOut))
			os.Exit(2)
		}
		orig, err := os.ReadFile(m.file)
		if err != nil {
			fmt.Printf("[%d/%d] ERROR reading %s: %v\n", i+1, len(mutants), m.file, err)
			os.Exit(2)
		}
		if !strings.Contains(string(orig), m.find) {
			fmt.Printf("[%d/%d] ERROR pattern not found in %s for mutant %s\n", i+1, len(mutants), m.file, m.name)
			os.Exit(2)
		}
		mutated := strings.Replace(string(orig), m.find, m.replace, 1)
		if err := os.WriteFile(m.file, []byte(mutated), 0o644); err != nil {
			fmt.Printf("[%d/%d] ERROR writing mutant %s: %v\n", i+1, len(mutants), m.name, err)
			os.Exit(2)
		}
		// Always restore immediately after running the test.
		cmd := exec.Command("go", "test", "-count=1", "-run", m.testRun, m.pkg)
		out, runErr := cmd.CombinedOutput()
		_ = os.WriteFile(m.file, orig, 0o644)

		if runErr != nil && !strings.Contains(string(out), "[build failed]") && strings.Contains(string(out), "--- FAIL:") {
			killed++
			fmt.Printf("[%d/%d] KILLED   %-36s (%s)\n", i+1, len(mutants), m.name, filepath.ToSlash(m.file))
		} else if runErr != nil {
			fmt.Printf("[%d/%d] BUILD_ERR %-35s (%s) — mutant did not compile cleanly:\n%s\n", i+1, len(mutants), m.name, filepath.ToSlash(m.file), string(out))
			os.Exit(2)
		} else {
			survived++
			fmt.Printf("[%d/%d] SURVIVED %-36s (%s) — tests FAILED to catch regression!\n%s\n", i+1, len(mutants), m.name, filepath.ToSlash(m.file), string(out))
		}
	}
	fmt.Printf("\nMutation score: %d/%d killed, %d survived\n", killed, len(mutants), survived)
	if survived > 0 {
		os.Exit(1)
	}
}
