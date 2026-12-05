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

func TestUnlistedAndModernClassesCompeteFairlyOnFrontier(t *testing.T) {
	// Novel/unlisted classes must NOT be starved to score 100.
	novel := IntentValueOf(IntentValueInput{Class: "custom-protocol-smuggle"})
	if novel.Score < 300 {
		t.Fatalf("novel unlisted class score = %.2f, want >= 300 so it competes fairly", novel.Score)
	}
	for raw, want := range map[string]string{
		"payment bypass":   "payment-bypass",
		"billing bypass":   "payment-bypass",
		"quota bypass":     "payment-bypass",
		"prompt injection": "prompt-injection",
		"saml":             "saml",
		"bfla":             "bfla",
		"websocket":        "websocket",
	} {
		if got := NormalizeIntentClass(raw); got != want {
			t.Errorf("NormalizeIntentClass(%q) = %q, want %q", raw, got, want)
		}
		if v := IntentValueOf(IntentValueInput{Class: want}); v.Score < 300 {
			t.Errorf("modern class %q score = %.2f, want >= 300", want, v.Score)
		}
	}
}
