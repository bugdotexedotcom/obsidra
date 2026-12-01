package db

import (
	"context"
	"fmt"
	"strings"
	"sync/atomic"
	"time"
)

// Learning EV priors from observed outcomes.
//
// intent_value.go says the priors are estimates and that "when enough intents have run,
// LikelihoodFor should be replaced by the observed hit rate per class from activity +
// findings rather than tuned by hand; the interface is designed so that swap is local". This
// file is that swap.
//
// An intent is an ATTEMPT; it succeeded when it yielded a finding that survived recording
// (quarantined, duplicate, false-positive and ignored findings are not wins). The observed
// rate is smoothed toward the hand-written prior with a pseudo-count, so a class with two
// attempts cannot swing its own likelihood, and a class with hundreds can move it a lot.
//
// Payout is refined the same way from the severities actually recorded for that class, using
// a deliberately conservative severity-to-payout table: it is a bug-bounty-wide median, not
// this program's table, which is why the planner's per-intent expected_payout_usd still
// overrides it.

const (
	// learnPseudoAttempts is the weight of the hand-written prior in the likelihood blend:
	// the observed rate only takes over after roughly this many attempts.
	learnPseudoAttempts = 20
	// minLearnAttempts is the floor below which a class keeps its prior unchanged, so a
	// couple of unlucky rounds cannot teach the wrong lesson.
	minLearnAttempts = 8
	// payoutPseudoFindings is the same idea for payout: a class needs this many recorded
	// findings before its observed severity mix moves the estimate much.
	payoutPseudoFindings = 10
	// minLearnPayout is a sanity floor: an observed payout of a few dollars is not a prior.
	minLearnPayout = 100.0
)

// severityPayoutUSD is the median payout a valid report of each severity earns across
// bug-bounty programs. Conservative on purpose: it is a prior, and an inflated one would put
// information-disclosure above IDOR.
var severityPayoutUSD = map[string]float64{
	"critical": 5000,
	"high":     3000,
	"medium":   1200,
	"low":      400,
}

// ClassOutcome is one class's observed record.
type ClassOutcome struct {
	Class     string `json:"class"`
	Attempts  int    `json:"attempts"`
	Successes int    `json:"successes"`
	// Findings is how many accepted findings this class produced (a class can produce more
	// than one finding from the same intent).
	Findings int `json:"findings"`
	// MeanPayoutUSD is the average severity-implied payout of those findings.
	MeanPayoutUSD float64 `json:"mean_payout_usd,omitempty"`
	// ObservedLikelihood is successes/attempts, for display only: the learned value is
	// smoothed toward the prior, so the two differ on purpose.
	ObservedLikelihood float64 `json:"observed_likelihood"`
}

// ClassPrior is the public shape of a prior, for the settings report.
type ClassPrior struct {
	PayoutUSD  float64 `json:"payout_usd"`
	Likelihood float64 `json:"likelihood"`
}

// EvClassReport compares the hand-written prior with what the data says, per class.
type EvClassReport struct {
	Class           string       `json:"class"`
	Base            ClassPrior   `json:"base"`
	Learned         ClassPrior   `json:"learned"`
	LearnedFromData bool         `json:"learned_from_data"`
	Observed        ClassOutcome `json:"observed"`
}

// EvPriorsReport is the auditable view of the EV inputs plus the class-compliance number.
type EvPriorsReport struct {
	Compliance   IntentClassCompliance `json:"compliance"`
	Classes      []EvClassReport       `json:"classes"`
	LearnedCount int                   `json:"learned_classes"`
	LearnedAt    string                `json:"learned_at,omitempty"`
}

// learnedPriors holds the last installed priors. It is an atomic value because the frontier
// scores intents on worker goroutines while the learner refreshes in the background.
var learnedPriors atomic.Value // map[string]classPrior

// learnedPriorsAt records when the installed priors were computed, for the report.
var learnedPriorsAt atomic.Value // time.Time

// SetLearnedPriors installs learned priors for use by IntentValueOf. An empty map restores
// the hand-written priors (the zero value of the atomic is a no-op).
func SetLearnedPriors(priors map[string]classPrior) {
	if len(priors) == 0 {
		learnedPriors.Store(map[string]classPrior(nil))
		learnedPriorsAt.Store(time.Time{})
		return
	}
	installed := make(map[string]classPrior, len(priors))
	for k, v := range priors {
		installed[k] = v
	}
	learnedPriors.Store(installed)
	learnedPriorsAt.Store(time.Now())
}

// LearnedPriors returns the installed priors and when they were computed (zero map when the
// hand-written priors are in force).
func LearnedPriors() (map[string]classPrior, time.Time) {
	m, _ := learnedPriors.Load().(map[string]classPrior)
	at, _ := learnedPriorsAt.Load().(time.Time)
	return m, at
}

// isEvaluatedIntentAttempt reports whether an intent node state represents an
// actual vulnerability-class test outcome. A cancelled/stopped intent that did
// not already produce a finding was aborted before completion (e.g. task end or
// operator cancel) and must not depress the class hit-rate prior.
func isEvaluatedIntentAttempt(state string, yieldedFinding bool) bool {
	switch state {
	case "done", "exhausted":
		return true
	case "stopped":
		return yieldedFinding
	default:
		return false
	}
}

// priorFor resolves the prior for a class: the learned value when one was installed for it,
// otherwise the hand-written one. The bool reports whether the learned value was used.
func priorFor(class string) (classPrior, bool, bool) {
	if learned, _ := LearnedPriors(); learned != nil {
		if p, ok := learned[class]; ok {
			return p, true, true
		}
	}
	p, known := intentClassPriors[class]
	return p, known, false
}

// ClassOutcomes aggregates every stored intent by class, deriving the class from the
// description when the planner did not name one. Attempts are settled intents only: an open
// intent has not been tested yet, so counting it would depress every rate.
func (d *DB) ClassOutcomes(ctx context.Context) (map[string]ClassOutcome, error) {
	// Findings that count as wins: anything that survived recording.
	rows, err := d.QueryContext(ctx, `
SELECT id, node_id, lower(trim(vulnclass)), lower(trim(severity))
FROM findings
WHERE node_id IS NOT NULL
  AND status NOT IN ('quarantined','duplicate','false_positive','ignored')`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	findingClass := map[int64]string{}
	payoutByNode := map[int64]float64{}
	var findingPerClass = map[string][]float64{}
	for rows.Next() {
		var id int64
		var nodeID *int64
		var class, severity string
		if err := rows.Scan(&id, &nodeID, &class, &severity); err != nil {
			return nil, err
		}
		if nodeID == nil {
			continue
		}
		if class == "" {
			continue
		}
		canon := NormalizeIntentClass(class)
		findingClass[*nodeID] = canon
		if p, ok := severityPayoutUSD[severity]; ok {
			payoutByNode[*nodeID] = p
			findingPerClass[canon] = append(findingPerClass[canon], p)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	// Intent → succeeded when one of its yields edges points at a winning finding node.
	yielded := map[int64]bool{}
	yrows, err := d.QueryContext(ctx, `
SELECT DISTINCT e.src_id, e.dst_id FROM exploration_edges e WHERE e.rel = 'yields'`)
	if err != nil {
		return nil, err
	}
	defer yrows.Close()
	for yrows.Next() {
		var src, dst int64
		if err := yrows.Scan(&src, &dst); err != nil {
			return nil, err
		}
		if _, ok := findingClass[dst]; ok {
			yielded[src] = true
		}
	}
	if err := yrows.Err(); err != nil {
		return nil, err
	}

	out := map[string]ClassOutcome{}
	irows, err := d.QueryContext(ctx, `
SELECT id, state, payload FROM exploration_nodes WHERE kind='intent'`)
	if err != nil {
		return nil, err
	}
	defer irows.Close()
	for irows.Next() {
		var id int64
		var state string
		var raw []byte
		if err := irows.Scan(&id, &state, &raw); err != nil {
			return nil, err
		}
		if !isEvaluatedIntentAttempt(state, yielded[id]) {
			continue // open/running/blocked, or cancelled ('stopped') without a finding
		}
		payload := decodeJSONMap(raw)
		summary, _ := payload["summary"].(string)
		class, _ := IntentClassOf(payload, summary)
		if class == "" {
			continue
		}
		st := out[class]
		st.Class = class
		st.Attempts++
		if yielded[id] {
			st.Successes++
		}
		out[class] = st
	}
	if err := irows.Err(); err != nil {
		return nil, err
	}

	for class, st := range out {
		if st.Attempts > 0 {
			st.ObservedLikelihood = float64(st.Successes) / float64(st.Attempts)
		}
		if pays := findingPerClass[class]; len(pays) > 0 {
			var sum float64
			for _, p := range pays {
				sum += p
			}
			st.Findings = len(pays)
			st.MeanPayoutUSD = sum / float64(len(pays))
		}
		out[class] = st
	}
	return out, nil
}

// LearnClassPriors blends observed outcomes into the hand-written priors. It returns only
// the classes that learned something; everything else keeps the base prior. Pure function so
// the arithmetic is testable without a database.
func LearnClassPriors(observed map[string]ClassOutcome, base map[string]classPrior) map[string]classPrior {
	learned := map[string]classPrior{}
	for _, class := range classNames(base) {
		prior := base[class]
		st, ok := observed[class]
		if !ok {
			continue
		}
		changed := false
		if st.Attempts >= minLearnAttempts {
			// Beta-style smoothing: the prior acts like learnPseudoAttempts observations at
			// its own likelihood.
			prior.likelihood = (float64(st.Successes) + prior.likelihood*learnPseudoAttempts) /
				(float64(st.Attempts) + learnPseudoAttempts)
			changed = true
		}
		if st.Findings > 0 && st.MeanPayoutUSD >= minLearnPayout {
			prior.payout = (prior.payout*payoutPseudoFindings + st.MeanPayoutUSD*float64(st.Findings)) /
				(float64(st.Findings) + payoutPseudoFindings)
			changed = true
		}
		if changed {
			learned[class] = prior
		}
	}
	return learned
}

// RefreshLearnedPriors computes the priors from the current data and installs them. It
// returns the report either way, so the caller can log the compliance number even when
// nothing changed.
func (d *DB) RefreshLearnedPriors(ctx context.Context) (EvPriorsReport, error) {
	report, err := d.evPriorsReport(ctx)
	if err != nil {
		return report, err
	}
	learned := map[string]classPrior{}
	for _, c := range report.Classes {
		if c.LearnedFromData {
			learned[c.Class] = classPrior{payout: c.Learned.PayoutUSD, likelihood: c.Learned.Likelihood}
		}
	}
	SetLearnedPriors(learned)
	return report, nil
}

// EvPriorsReport builds the audit view without installing anything.
func (d *DB) EvPriorsReport(ctx context.Context) (EvPriorsReport, error) {
	return d.evPriorsReport(ctx)
}

func (d *DB) evPriorsReport(ctx context.Context) (EvPriorsReport, error) {
	compliance, err := d.IntentClassCompliance(ctx)
	if err != nil {
		return EvPriorsReport{}, err
	}
	observed, err := d.ClassOutcomes(ctx)
	if err != nil {
		return EvPriorsReport{}, err
	}
	learned := LearnClassPriors(observed, intentClassPriors)
	report := EvPriorsReport{Compliance: compliance, LearnedCount: len(learned)}
	for _, class := range classNames(intentClassPriors) {
		base := intentClassPriors[class]
		entry := EvClassReport{
			Class:    class,
			Base:     ClassPrior{PayoutUSD: base.payout, Likelihood: base.likelihood},
			Observed: observed[class],
		}
		entry.Observed.Class = class
		entry.Learned = entry.Base
		if p, ok := learned[class]; ok {
			entry.Learned = ClassPrior{PayoutUSD: p.payout, Likelihood: p.likelihood}
			entry.LearnedFromData = true
		}
		report.Classes = append(report.Classes, entry)
	}
	if _, at := LearnedPriors(); !at.IsZero() {
		report.LearnedAt = at.UTC().Format(time.RFC3339)
	}
	return report, nil
}

// DescribePriors renders a one-line summary of which classes moved, for the startup log.
func DescribePriors(report EvPriorsReport) string {
	if len(report.Classes) == 0 {
		return "no classes"
	}
	var moved []string
	for _, c := range report.Classes {
		if c.LearnedFromData {
			moved = append(moved, fmt.Sprintf("%s %.2f->%.2f", c.Class, c.Base.Likelihood, c.Learned.Likelihood))
		}
	}
	if len(moved) == 0 {
		return "no class had enough observations; hand-written priors in force"
	}
	return strings.Join(moved, ", ")
}
