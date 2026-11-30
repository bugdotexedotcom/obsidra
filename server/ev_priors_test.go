package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"obsidra/db"
)

// seedSettledIntents creates n intents of one class, marks them settled, and records findings
// on the first wins of them (so the observed hit rate is wins/n).
func seedSettledIntents(t *testing.T, e *insightEnv, class string, n, wins int) {
	t.Helper()
	expID, err := e.pg.CreateExploration(fmt.Sprintf("ev-priors-%d", time.Now().UnixNano()), "learn priors")
	if err != nil {
		t.Fatal(err)
	}
	st := e.pg.Exploration(expID)
	var nodeIDs []int64
	for i := 0; i < n; i++ {
		id, err := st.AddIntent(map[string]any{
			"summary":           fmt.Sprintf("%s direction %d", class, i),
			"vuln_class":        class,
			"vuln_class_source": "planner",
		}, 5, nil, "planner")
		if err != nil {
			t.Fatal(err)
		}
		if err := st.SetNodeState(id, "done"); err != nil {
			t.Fatal(err)
		}
		nodeIDs = append(nodeIDs, id)
	}
	t.Cleanup(func() {
		for _, id := range nodeIDs {
			_, _ = e.pg.Exec(`DELETE FROM findings WHERE node_id = $1`, id)
		}
		_, _ = e.pg.Exec(`DELETE FROM exploration_nodes WHERE exploration_id = $1`, expID)
	})
	for i := 0; i < wins; i++ {
		if _, err := st.RecordFinding(t.Context(), db.RecordFindingInput{
			ExplorationID: st.ID(), IntentID: nodeIDs[i], VulnClass: class,
			Name: "confirmed " + class, Severity: "medium", Summary: "confirmed", Evidence: "x", Worker: "test",
		}); err != nil {
			t.Fatal(err)
		}
	}
}

// The audit view must answer both questions: is the planner naming classes, and what did the
// data do to the hand-written priors.
func TestEvPriorsEndpointReportsComplianceAndClasses(t *testing.T) {
	e := newInsightEnv(t)
	e.s.registerEvPriors(e.mux)
	rec := httptest.NewRecorder()
	e.mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/settings/ev-priors", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET ev-priors = %d (%s)", rec.Code, rec.Body.String())
	}
	var report db.EvPriorsReport
	if err := json.Unmarshal(rec.Body.Bytes(), &report); err != nil {
		t.Fatalf("decode: %v (%s)", err, rec.Body.String())
	}
	if len(report.Classes) < len(classPriorNamesForTest()) {
		t.Fatalf("classes = %d, want one row per hand-written prior", len(report.Classes))
	}
	seen := map[string]bool{}
	for _, c := range report.Classes {
		seen[c.Class] = true
		if c.Base.Likelihood <= 0 || c.Base.PayoutUSD <= 0 {
			t.Fatalf("class %s base prior = %+v, want the hand-written value", c.Class, c.Base)
		}
		if c.Learned.Likelihood <= 0 {
			t.Fatalf("class %s learned prior = %+v, want a value (base when nothing was learned)", c.Class, c.Learned)
		}
	}
	for _, want := range []string{"idor", "ssrf", "sqli", "xss"} {
		if !seen[want] {
			t.Errorf("report is missing class %s", want)
		}
	}
	if report.Compliance.Intents < 0 || report.Compliance.ExplicitPct < 0 || report.Compliance.ExplicitPct > 100 {
		t.Fatalf("compliance = %+v, want a percentage", report.Compliance)
	}
}

// classPriorNamesForTest is the canonical class list the report must cover, duplicated here
// so a class removed from the prior table fails this test instead of shrinking it silently.
func classPriorNamesForTest() []string {
	return []string{"auth-bypass", "business-logic", "csrf", "graphql", "idor", "info-disclosure",
		"jwt-weakness", "open-redirect", "path-traversal", "race-condition", "sqli", "ssrf",
		"subdomain-takeover", "xss"}
}

// Refresh must install what it learned, and the frontier must then score on the learned
// value: that is the whole point of the item, not just a report.
func TestEvPriorsRefreshInstallsLearnedPriors(t *testing.T) {
	e := newInsightEnv(t)
	defer db.SetLearnedPriors(nil)
	// A class with a decisively bad observed rate: ten attempts, one success.
	seedSettledIntents(t, e, "sqli", 10, 1)

	report := e.s.refreshEvPriors(t.Context())
	var sqli *db.EvClassReport
	for i := range report.Classes {
		if report.Classes[i].Class == "sqli" {
			sqli = &report.Classes[i]
		}
	}
	if sqli == nil {
		t.Fatalf("no sqli entry in report: %+v", report.Classes)
	}
	if !sqli.LearnedFromData {
		t.Fatalf("sqli did not learn despite 10 settled attempts: %+v", *sqli)
	}
	if sqli.Observed.Attempts < 10 || sqli.Observed.Successes < 1 {
		t.Fatalf("observed sqli = %+v, want the seeded attempts", sqli.Observed)
	}
	if !(sqli.Learned.Likelihood < sqli.Base.Likelihood) {
		t.Fatalf("learned sqli likelihood %.3f is not below the base %.3f after a 1/10 record",
			sqli.Learned.Likelihood, sqli.Base.Likelihood)
	}
	// The installed prior is what the scorer uses now.
	value := db.IntentValueOf(db.IntentValueInput{Class: "sqli"})
	if !strings.Contains(strings.Join(value.Basis, " "), "learned prior for sqli") {
		t.Fatalf("scorer basis = %v, want the learned prior after a refresh", value.Basis)
	}
	if value.Likelihood >= sqli.Base.Likelihood {
		t.Fatalf("scorer likelihood %.3f did not drop below the base %.3f", value.Likelihood, sqli.Base.Likelihood)
	}
}

// The startup hook must never take the instance down: with no database it is a no-op, and with
// one it logs rather than panicking.
func TestEvPriorLearningCopesWithoutADatabase(t *testing.T) {
	s := &Server{}
	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	if report := s.refreshEvPriors(ctx); report.Compliance.Intents != 0 {
		t.Fatalf("no database should learn nothing, got %+v", report)
	}
}
