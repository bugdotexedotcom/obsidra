package db

import "testing"

// The prior table is the frontier's gatekeeper: workers claim by ev_score DESC, so a
// class with no prior (defaultPrior score 100) was mechanically banned from the top of
// the frontier against the 600-900 scores of the classic classes. Every high-payout
// class must have a prior that can compete.
func TestHighPayoutClassesHaveCompetitivePriors(t *testing.T) {
	for _, class := range []string{
		"command-injection", "ssti", "request-smuggling", "account-takeover",
		"privilege-escalation", "file-upload", "mass-assignment", "oauth-oidc",
		"deserialization", "xxe", "nosql", "secret-exposure",
	} {
		v := IntentValueOf(IntentValueInput{Class: class})
		if v.Score <= 100 {
			t.Fatalf("class %q scores %.2f (default prior) — it would never lead the frontier", class, v.Score)
		}
	}
}

// Aliases and the summary classifier must map real planner phrasings onto the new
// classes, or the class never reaches the prior table.
func TestNewClassAliasesAndSignalsResolve(t *testing.T) {
	for raw, want := range map[string]string{
		"mass assignment": "mass-assignment", "oauth": "oauth-oidc", "rce": "command-injection",
		"desync": "request-smuggling", "privesc": "privilege-escalation", "file upload": "file-upload",
	} {
		if got := NormalizeIntentClass(raw); got != want {
			t.Fatalf("NormalizeIntentClass(%q) = %q, want %q", raw, got, want)
		}
	}
	if got := IntentClassFromSummary("test the avatar file upload for a webshell"); got != "file-upload" {
		t.Fatalf("classifier = %q, want file-upload", got)
	}
	if got := IntentClassFromSummary("probe mass assignment on the profile update JSON body"); got != "mass-assignment" {
		t.Fatalf("classifier = %q, want mass-assignment", got)
	}
}
