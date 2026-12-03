package server

import (
	"slices"
	"strings"
	"testing"

	"obsidra/db"
)

func TestEnsureBrowserIsolatedArgAddsIsolatedWithoutClobberingUserDataDir(t *testing.T) {
	// Default seeded/runtime args missing --isolated MUST receive it so concurrent
	// workers do not crash with "Browser is already in use for .../mcp-chrome-*".
	in := []string{"--headless", "--no-sandbox", "--proxy-server", "http://127.0.0.1:8788", "--ignore-https-errors"}
	got := ensureBrowserIsolatedArg(in)
	if !slices.Contains(got, "--isolated") {
		t.Fatalf("expected --isolated to be appended, got %v", got)
	}
	// Idempotent: calling twice must not duplicate --isolated.
	got2 := ensureBrowserIsolatedArg(got)
	count := 0
	for _, a := range got2 {
		if a == "--isolated" {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("expected exactly one --isolated flag, got %d in %v", count, got2)
	}
	// If an operator explicitly pinned --user-data-dir, respect that explicit choice.
	custom := []string{"--headless", "--user-data-dir", "/tmp/custom-profile"}
	gotCustom := ensureBrowserIsolatedArg(custom)
	if slices.Contains(gotCustom, "--isolated") {
		t.Fatalf("explicit --user-data-dir must not be overridden with --isolated, got %v", gotCustom)
	}
}

func TestBuildNeedsEvidenceHintIncludesExactChecklistAndFindingID(t *testing.T) {
	f := &db.DBFinding{
		ID:        2149,
		VulnClass: "secret-exposure",
		Name:      "Exposed Twitter OAuth 1.0a credentials in Regions bundle",
	}
	missing := []string{
		"Prove the consumer_key/consumer_secret pair is live via a read-only API call",
		"Bind the verification HTTP exchange with role=verification",
	}
	hint := buildNeedsEvidenceHint(f, "key format seen in JS but liveness unproven", missing)
	for _, want := range []string{
		"#2149",
		"secret-exposure",
		"needs_evidence",
		"Prove the consumer_key/consumer_secret pair is live",
		"Bind the verification HTTP exchange",
	} {
		if !strings.Contains(hint, want) {
			t.Fatalf("needs_evidence hint missing %q:\n%s", want, hint)
		}
	}
}
