package agent

import (
	"strings"
	"testing"
)

// TestAccountGuidanceTellsWorkersToRecordDirectRegistrations: the tool already
// supports action=import, but the prompt never told workers to use it for accounts
// they registered by hand — that is why task accounts were unrecorded.
func TestAccountGuidanceTellsWorkersToRecordDirectRegistrations(t *testing.T) {
	for _, want := range []string{"action=import", "provider=manual", "obsidra_test_account", "host, email"} {
		if !strings.Contains(accountWorkerGuidance, want) {
			t.Fatalf("account guidance lacks %q", want)
		}
	}
}
