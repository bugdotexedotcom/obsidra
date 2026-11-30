package server

import (
	"context"
	"log"
	"net/http"
	"time"

	"obsidra/db"
)

// EV prior learning, run next to the other background maintenance.
//
// The frontier is ordered by score = payout x likelihood / cost, and both priors start as
// hand-written estimates. This loop replaces them with the observed rates: every settled
// intent is an attempt, and an intent whose yields edge reaches a surviving finding is a
// success. Two things need it:
//
//   - the priors drift. A class that looked like a 20% hit rate may be 6% on the programs
//     this install actually hunts, and the frontier then keeps serving the wrong direction.
//   - the class-compliance number must be VISIBLE. Measured before this item: 579 intents,
//     zero with a vuln_class, so every direction scored on the same default prior. The loop
//     logs the compliance rate on every refresh, which is what would have caught that.
const evPriorRefreshInterval = 6 * time.Hour

// runEvPriorLearning refreshes the learned priors at startup and then on a slow cadence.
// A failure is logged and retried on the next tick: worst case the hand-written priors stay
// in force, which is exactly the pre-learning behaviour.
func (s *Server) runEvPriorLearning(ctx context.Context) {
	s.refreshEvPriors(ctx)
	ticker := time.NewTicker(evPriorRefreshInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.refreshEvPriors(ctx)
		}
	}
}

// refreshEvPriors recomputes and installs the learned priors, logging the compliance number
// and which classes moved.
func (s *Server) refreshEvPriors(ctx context.Context) db.EvPriorsReport {
	pg := s.programsDB()
	if pg == nil {
		return db.EvPriorsReport{}
	}
	report, err := pg.RefreshLearnedPriors(ctx)
	if err != nil {
		if ctx.Err() == nil {
			log.Printf("[ev] learning priors from observed outcomes: %v", err)
		}
		return db.EvPriorsReport{}
	}
	if report.Compliance.Intents > 0 {
		log.Printf("[ev] intent class compliance: %d intents, %d named by the planner (%.0f%%), %d derived, %d unknown; learned priors: %s",
			report.Compliance.Intents, report.Compliance.Explicit, report.Compliance.ExplicitPct,
			report.Compliance.Derived, report.Compliance.Unknown, db.DescribePriors(report))
	}
	return report
}

// registerEvPriors exposes the audit view: compliance, the hand-written prior, the learned
// prior and the observations behind both, per class. Read-only: the numbers are derived.
func (s *Server) registerEvPriors(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/settings/ev-priors", s.evPriorsSettingsGet)
}

// evPriorsSettingsGet reports the current priors and the data they were learned from.
func (s *Server) evPriorsSettingsGet(w http.ResponseWriter, r *http.Request) {
	pg := s.programsDB()
	if pg == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	report, err := pg.EvPriorsReport(r.Context())
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, report)
}
