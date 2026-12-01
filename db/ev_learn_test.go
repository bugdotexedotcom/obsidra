package db

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
)

// classTestDB gives these tests a schema-ready handle plus a fresh exploration they can
// delete afterwards (the scratch database is shared by the package).
func classTestDB(t *testing.T) (*DB, context.Context, *ExplorationStore) {
	t.Helper()
	d := costDB(t)
	expID, err := d.CreateExploration(fmt.Sprintf("ev-class-%d", time.Now().UnixNano()), "measure classes")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM exploration_nodes WHERE exploration_id = $1`, expID) })
	return d, context.Background(), d.Exploration(expID)
}

// addSettledIntent creates an intent in the given terminal state.
func addSettledIntent(t *testing.T, st *ExplorationStore, payload map[string]any, state string) int64 {
	t.Helper()
	id, err := st.AddIntent(payload, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if state != "" && state != "open" {
		if err := st.SetNodeState(id, state); err != nil {
			t.Fatalf("set state %s: %v", state, err)
		}
	}
	return id
}

// The planner's own spellings and the OWASP-style names findings use must normalize onto the
// same canonical classes.
func TestNormalizeIntentClass(t *testing.T) {
	cases := map[string]string{
		"IDOR":                                "idor",
		"  broken   access control ":          "auth-bypass",
		"Broken-Function-Level-Authorization": "auth-bypass",
		"information-disclosure":              "info-disclosure",
		"Information Disclosure":              "info-disclosure",
		"sql-injection":                       "sqli",
		"SQL Injection":                       "sqli",
		"open redirect":                       "open-redirect",
		"path traversal":                      "path-traversal",
		"race condition":                      "race-condition",
		"Business Logic":                      "business-logic",
		"":                                    "",
		// Unknown classes keep their own squeezed name rather than being forced into one.
		"prototype pollution": "prototype-pollution",
	}
	for raw, want := range cases {
		if got := NormalizeIntentClass(raw); got != want {
			t.Errorf("NormalizeIntentClass(%q) = %q, want %q", raw, got, want)
		}
	}
}

// Derivation from the summary is what fills the class when the planner forgets it.
func TestIntentClassFromSummary(t *testing.T) {
	cases := map[string]string{
		"Test the image importer for SSRF against internal metadata":             "ssrf",
		"Probe /api/orders/{id} for IDOR by swapping the object id":              "idor",
		"Look for SQL injection in the product search parameter":                 "sqli",
		"Check whether the login flow allows an auth bypass via JWT alg=none":    "jwt-weakness",
		"Try stored XSS in the admin comment field":                              "xss",
		"Test GraphQL introspection against the gateway":                         "graphql",
		"Look for an open redirect in the return url parameter":                  "open-redirect",
		"Check for directory traversal in the file download":                     "path-traversal",
		"Test coupon stacking business logic on checkout":                        "business-logic",
		"Probe the password reset for a race condition with concurrent requests": "race-condition",
		"Check whether the dangling CNAME allows a subdomain takeover":           "subdomain-takeover",
		"Look for CSRF on the email change form":                                 "csrf",
		"Search the JS bundle for information disclosure":                        "info-disclosure",
		// No class name: must stay unknown, never invent one.
		"Map the login page and enumerate endpoints": "",
		"": "",
	}
	for summary, want := range cases {
		if got := IntentClassFromSummary(summary); got != want {
			t.Errorf("IntentClassFromSummary(%q) = %q, want %q", summary, got, want)
		}
	}
}

// IntentClassOf reports the class AND where it came from, which is what the compliance
// measurement needs.
func TestIntentClassOfReportsTheSource(t *testing.T) {
	cases := []struct {
		payload map[string]any
		summary string
		class   string
		source  string
	}{
		{map[string]any{"vuln_class": "IDOR"}, "id swap on orders", "idor", "planner"},
		{map[string]any{"vuln_class": "sqli", "vuln_class_source": "derived-from-summary"}, "sql injection", "sqli", "derived-from-summary"},
		{map[string]any{}, "test the image importer for ssrf", "ssrf", "derived"},
		{map[string]any{}, "map the endpoints", "", ""},
	}
	for _, c := range cases {
		class, source := IntentClassOf(c.payload, c.summary)
		if class != c.class || source != c.source {
			t.Errorf("IntentClassOf(%v, %q) = (%q,%q), want (%q,%q)", c.payload, c.summary, class, source, c.class, c.source)
		}
	}
}

// The compliance measurement is the number the guidance is judged by.
func TestIntentClassCompliance(t *testing.T) {
	d, ctx, st := classTestDB(t)
	addSettledIntent(t, st, map[string]any{"summary": "named by planner", "vuln_class": "idor", "vuln_class_source": "planner"}, "done")
	addSettledIntent(t, st, map[string]any{"summary": "derived at write time", "vuln_class": "sqli", "vuln_class_source": "derived-from-summary"}, "done")
	addSettledIntent(t, st, map[string]any{"summary": "map the login page"}, "done") // unknown

	before, err := d.IntentClassCompliance(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// The measurement is global, so compare against a baseline rather than absolute counts.
	addSettledIntent(t, st, map[string]any{"summary": "another named one", "vuln_class": "ssrf", "vuln_class_source": "planner"}, "open")
	after, err := d.IntentClassCompliance(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if after.Intents != before.Intents+1 {
		t.Fatalf("intents %d -> %d, want +1", before.Intents, after.Intents)
	}
	if after.Explicit != before.Explicit+1 {
		t.Fatalf("explicit %d -> %d, want +1", before.Explicit, after.Explicit)
	}
	if after.Unknown != before.Unknown {
		t.Fatalf("unknown %d -> %d, want unchanged (the new intent is named)", before.Unknown, after.Unknown)
	}
	if after.KnownPrior < after.Explicit+after.Derived {
		t.Fatalf("known-prior intents %d < explicit+derived %d", after.KnownPrior, after.Explicit+after.Derived)
	}
}

// Learning moves the likelihood toward the observed rate, but only after enough attempts and
// only part of the way: two unlucky rounds must not teach the wrong lesson.
func TestLearnClassPriors(t *testing.T) {
	base := map[string]classPrior{
		"sqli":            {3000, 0.20},
		"idor":            {3000, 0.30},
		"info-disclosure": {600, 0.40},
	}
	observed := map[string]ClassOutcome{
		// 100 attempts, 5 successes: a 5% rate against a 20% prior.
		"sqli": {Class: "sqli", Attempts: 100, Successes: 5, ObservedLikelihood: 0.05},
		// Too few attempts to learn from.
		"idor": {Class: "idor", Attempts: 3, Successes: 3, ObservedLikelihood: 1.0},
		// Enough observations to move the payout from recorded severities.
		"info-disclosure": {Class: "info-disclosure", Attempts: 40, Successes: 20, Findings: 40, MeanPayoutUSD: 400, ObservedLikelihood: 0.5},
	}
	learned := LearnClassPriors(observed, base)

	sqli, ok := learned["sqli"]
	if !ok {
		t.Fatal("sqli did not learn despite 100 attempts")
	}
	if !(sqli.likelihood < 0.20 && sqli.likelihood > 0.05) {
		t.Fatalf("sqli likelihood = %.4f, want strictly between the observed 0.05 and the prior 0.20", sqli.likelihood)
	}
	if _, ok := learned["idor"]; ok {
		t.Fatal("idor learned from only 3 attempts; the minimum-attempts floor must hold")
	}
	info, ok := learned["info-disclosure"]
	if !ok {
		t.Fatal("info-disclosure did not learn a payout despite 40 findings")
	}
	if !(info.payout < 600 && info.payout > 400) {
		t.Fatalf("info-disclosure payout = %.1f, want between observed 400 and prior 600", info.payout)
	}
}

// End to end: settled intents plus the findings they yielded produce the observed stats, and
// a quarantined finding is not a win.
func TestClassOutcomesCountsSettledIntentsAndSurvivingFindings(t *testing.T) {
	d, ctx, st := classTestDB(t)
	host := fmt.Sprintf("ev-%d.test", time.Now().UnixNano())
	winIntent := addSettledIntent(t, st, map[string]any{"summary": "sqli in product search", "vuln_class": "sqli", "vuln_class_source": "planner"}, "done")
	quarantinedIntent := addSettledIntent(t, st, map[string]any{"summary": "more sqli on the filter", "vuln_class": "sqli", "vuln_class_source": "planner"}, "done")
	failedIntent := addSettledIntent(t, st, map[string]any{"summary": "another sqli attempt", "vuln_class": "sqli", "vuln_class_source": "planner"}, "exhausted")
	openIntent := addSettledIntent(t, st, map[string]any{"summary": "sqli on the export", "vuln_class": "sqli", "vuln_class_source": "planner"}, "open")

	// A real finding recorded through the store: it links intent→finding and sets severity.
	if _, err := st.RecordFinding(ctx, RecordFindingInput{
		ExplorationID: st.ID(), TaskID: 0, IntentID: winIntent, VulnClass: "sqli", Name: "SQLi in product search",
		Severity: "high", Summary: "confirmed", Evidence: "sleep reproduced", Worker: "test",
	}); err != nil {
		t.Fatal(err)
	}
	// A quarantined finding must not count as a win.
	if _, err := st.RecordFinding(ctx, RecordFindingInput{
		ExplorationID: st.ID(), IntentID: quarantinedIntent, VulnClass: "sqli", Name: "inconclusive",
		Severity: "high", Summary: "quarantined", Evidence: "x", Worker: "test",
		Status: FindingQuarantined, AcceptanceReason: "test",
	}); err != nil {
		t.Fatal(err)
	}
	// One more finding on the same winning intent: successes count INTENTS, findings count
	// findings, so a second report from the same direction does not double its hit rate.
	if _, err := st.RecordFinding(ctx, RecordFindingInput{
		ExplorationID: st.ID(), IntentID: winIntent, VulnClass: "sqli", Name: "second finding",
		Severity: "critical", Summary: "confirmed too", Evidence: "x", Worker: "test",
	}); err != nil {
		t.Fatal(err)
	}
	_ = openIntent
	_ = host

	outcomes, err := d.ClassOutcomes(ctx)
	if err != nil {
		t.Fatal(err)
	}
	st2, ok := outcomes["sqli"]
	if !ok {
		t.Fatalf("no sqli outcome in %+v", outcomes)
	}
	// Three settled sqli intents were created here; the scratch database may hold more from
	// other tests, so assert on the deltas this fixture must contribute.
	if st2.Attempts < 3 || st2.Successes < 1 {
		t.Fatalf("sqli outcome = %+v, want at least 3 attempts and 1 success", st2)
	}
	if st2.Findings < 2 {
		t.Fatalf("sqli findings = %d, want the two surviving ones (quarantined excluded)", st2.Findings)
	}
	if st2.MeanPayoutUSD <= 0 {
		t.Fatalf("mean payout = %.1f, want a severity-derived payout", st2.MeanPayoutUSD)
	}
	if st2.ObservedLikelihood <= 0 || st2.ObservedLikelihood > 1 {
		t.Fatalf("observed likelihood = %.3f, want a rate", st2.ObservedLikelihood)
	}
	_ = failedIntent
}

// The frontier must actually USE a learned prior, and say so in the basis so the number stays
// auditable.
func TestIntentValueOfUsesLearnedPriors(t *testing.T) {
	defer SetLearnedPriors(nil)
	base := IntentValueOf(IntentValueInput{Class: "sqli"})
	if !strings.Contains(strings.Join(base.Basis, " "), "class prior for sqli") {
		t.Fatalf("before learning, basis = %v, want the hand-written class prior", base.Basis)
	}
	SetLearnedPriors(map[string]classPrior{"sqli": {payout: 2000, likelihood: 0.5}})
	learned := IntentValueOf(IntentValueInput{Class: "sqli"})
	basis := strings.Join(learned.Basis, " ")
	if !strings.Contains(basis, "learned prior for sqli") {
		t.Fatalf("after learning, basis = %v, want it to name the learned prior", learned.Basis)
	}
	if learned.Likelihood != 0.5 || learned.PayoutUSD != 2000 {
		t.Fatalf("learned value = %+v, want payout 2000 likelihood 0.5", learned)
	}
	// An explicit planner dilution still wins over the learned prior.
	overridden := IntentValueOf(IntentValueInput{Class: "sqli", Likelihood: 0.05})
	if overridden.Likelihood != 0.05 {
		t.Fatalf("planner likelihood = %v, want it to override the learned prior", overridden.Likelihood)
	}
	SetLearnedPriors(nil)
	restored := IntentValueOf(IntentValueInput{Class: "sqli"})
	if restored.Likelihood != base.Likelihood {
		t.Fatalf("after reset likelihood = %v, want the base %v", restored.Likelihood, base.Likelihood)
	}
}

func TestIsEvaluatedIntentAttemptExcludesCancelledStoppedIntentsWithoutFindings(t *testing.T) {
	if !isEvaluatedIntentAttempt("done", false) {
		t.Fatal("done intent must count as an evaluated attempt")
	}
	if !isEvaluatedIntentAttempt("exhausted", false) {
		t.Fatal("exhausted intent must count as an evaluated attempt")
	}
	if isEvaluatedIntentAttempt("stopped", false) {
		t.Fatal("cancelled/stopped intent without a finding must not count as a failed class attempt")
	}
	if !isEvaluatedIntentAttempt("stopped", true) {
		t.Fatal("stopped intent that already yielded a surviving finding must count")
	}
	if isEvaluatedIntentAttempt("blocked", false) || isEvaluatedIntentAttempt("open", false) || isEvaluatedIntentAttempt("running", false) {
		t.Fatal("blocked/open/running intent must not count as an evaluated attempt")
	}
}
