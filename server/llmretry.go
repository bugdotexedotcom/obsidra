package server

import (
	"time"

	"obsidra/agent"
	"obsidra/db"
)

// Server-side resolution of the retry policy; see the LLM retry design doc. Of the five layers:
//   - connect / empty response / same-provider safety window "follow the endpoint", and each LLM profile can override
//     the global default (an empty field on the profile inherits the global; if the global is unset, the built-in default is used);
//   - circuit breaker / intent re-run are process-level, with a single global copy.
//
// The global policy reads one settings row per call, and the call sites are all low-frequency paths (building a provider, work wrap-up,
// saving config), so an extra cache layer is not worth it; the circuit-breaker parameters are the exception -- they are read on every
// failure path, so applyRetryPolicy pushes them into the Registry.

// retryPolicy reads the global policy; a nil DB yields the zero policy (all
// layers on their built-in defaults).
func (s *Server) retryPolicy() db.LLMRetryPolicy {
	if s.m == nil || s.m.pg == nil {
		return db.LLMRetryPolicy{}
	}
	return s.m.pg.LLMRetryPolicy()
}

// resolveRetry layers one profile's override on top of the global policy and
// converts the result into the form agent.Config carries. Rules combine field by
// field, so a profile that only pins an interval still inherits the global count.
func resolveRetry(o db.RetryOverride, pol db.LLMRetryPolicy) agent.RetryConfig {
	connect := o.Connect.Or(pol.Connect)
	empty := o.Empty.Or(pol.Empty)
	stream := o.Stream.Or(pol.Stream)
	return agent.RetryConfig{
		// The attempt count keeps its original semantics here (0 = default / negative = off): the SDK's MaxRetries /
		// EmptyResponseRetries are structurally identical, so it can resolve them itself.
		ConnectAttempts: connect.Attempts, ConnectInterval: connect.Interval(),
		EmptyAttempts: empty.Attempts, EmptyInterval: empty.Interval(),
		StreamAttempts: stream.Attempts, StreamInterval: stream.Interval(),
	}
}

// applyProfileRetry fills cfg.Retry for a profile read from the DB.
func (s *Server) applyProfileRetry(cfg *agent.Config, p *db.LLMProfile) {
	if p == nil {
		return
	}
	cfg.Retry = resolveRetry(p.Retry, s.retryPolicy())
}

// Defaults for the circuit breaker (round-robin cooldown), matching llmpool's built-ins -- overridden here only when the user configured a value.
// The defaults for intent re-runs live in engine.go as modelErrorRetries / modelErrorRetryBackoff.

// applyRetryPolicy pushes the process-wide layers of the policy into the objects
// that consume them on a hot path: the circuit-breaker registry. Called at
// startup and whenever the policy is saved.
func (s *Server) applyRetryPolicy() {
	pol := s.retryPolicy()
	if s.llmHealth != nil {
		s.llmHealth.SetPolicy(pol.Breaker.Attempts, pol.Breaker.Interval())
	}
}

// modelErrorRetryPolicy resolves the intent-level replay knobs (layer 5): how
// many times a model_error work is re-run and how long to back off between runs.
func (e *Engine) modelErrorRetryPolicy() (retries int, backoff time.Duration) {
	retries, backoff = modelErrorRetries, modelErrorRetryBackoff
	if e == nil || e.m == nil || e.m.pg == nil {
		return retries, backoff
	}
	rule := e.m.pg.LLMRetryPolicy().Intent
	if rule.Attempts != 0 {
		retries = max(rule.Attempts, 0)
	}
	if d := rule.Interval(); d > 0 {
		backoff = d
	}
	return retries, backoff
}

// emptyTurnNudgeLimit resolves how many empty-turn continuations one work may
// inject (see steerHooks.Stop). It deliberately reuses layer 2's knob -- the "empty response
// retry count": the two are two means to the same end. That SDK layer handles "not a single content block", and its means is
// resending the same request as-is; this one handles "only thinking, no text and no tools", and its means is appending an instruction so
// the model continues with the thinking it already has (a plain resend is pointless against this kind of idle turn that depends on the context shape). The empty-turn
// criterion differs because the SDK counts "whether any event was yielded", and thinking deltas are themselves events -- but when a user configures
// "how many times to retry an empty response" they mean "run it again if the model produced no real content", so both layers sharing one count
// matches that mental model.
//
// Reads the global policy rather than one profile's override: a run can switch profiles mid-way because of failover, and this
// is the overall budget gate for the whole intent, so it should not change with the endpoint. Semantics match the SDK's emptyRetries():
// 0 = default defaultEmptyTurnNudges; -1 (negative) = disable idle-turn continuation; >0 = use that value.
func (e *Engine) emptyTurnNudgeLimit() int {
	if e == nil || e.m == nil || e.m.pg == nil {
		return defaultEmptyTurnNudges
	}
	switch n := e.m.pg.LLMRetryPolicy().Empty.Attempts; {
	case n == 0:
		return defaultEmptyTurnNudges
	case n < 0:
		return 0
	default:
		return n
	}
}
