package db

import (
	"regexp"
	"strings"
)

// TokenUsageFromLedger is the authoritative whole-task token total, read from the
// per-call llm_usage ledger rather than the activity graph. The activity ledger
// stores ONE usage object per run (its last turn) on kind='result', which undercounts
// output by ~4x, and kind='usage' rows carry cumulative session usage (which
// overcounts by ~11x). llm_usage is written per HTTP call from provider-reported
// usage, so its sums match what the provider actually billed.
func (d *DB) TokenUsageFromLedger(taskID string) (TokenUsage, error) {
	var u TokenUsage
	err := d.QueryRow(`
SELECT COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0),
       COALESCE(SUM(cache_read),0), COALESCE(SUM(cache_write),0)
FROM llm_usage WHERE COALESCE(task_id,'') = $1`, strings.TrimSpace(taskID)).
		Scan(&u.InputTokens, &u.OutputTokens, &u.CacheReadTokens, &u.CacheWriteTokens)
	return u, err
}

// SessionTokenUsageFromLedger returns per-session token totals from the per-call
// ledger, keyed the way the task UI addresses sessions:
//
//	exp<N>-planner          -> "plan"
//	exp<N>-worker-i<ID>     -> "intent:<ID>"
//	exp<N>-mainagent...     -> "main:0"
//	anything else           -> the raw session id
func (d *DB) SessionTokenUsageFromLedger(taskID string) ([]SessionTokenUsage, error) {
	rows, err := d.Query(`
SELECT COALESCE(session_id,'') AS session,
       COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0),
       COALESCE(SUM(cache_read),0), COALESCE(SUM(cache_write),0)
FROM llm_usage WHERE COALESCE(task_id,'') = $1
GROUP BY COALESCE(session_id,'')`, strings.TrimSpace(taskID))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	merged := map[string]TokenUsage{}
	order := []string{}
	for rows.Next() {
		var session string
		var u TokenUsage
		if err := rows.Scan(&session, &u.InputTokens, &u.OutputTokens, &u.CacheReadTokens, &u.CacheWriteTokens); err != nil {
			return nil, err
		}
		key := sessionKeyFor(session)
		acc, ok := merged[key]
		if !ok {
			order = append(order, key)
			acc = TokenUsage{Worker: key}
		}
		acc.InputTokens += u.InputTokens
		acc.OutputTokens += u.OutputTokens
		acc.CacheReadTokens += u.CacheReadTokens
		acc.CacheWriteTokens += u.CacheWriteTokens
		merged[key] = acc
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]SessionTokenUsage, 0, len(order))
	for _, key := range order {
		u := merged[key]
		out = append(out, SessionTokenUsage{
			Session:          key,
			InputTokens:      u.InputTokens,
			OutputTokens:     u.OutputTokens,
			CacheReadTokens:  u.CacheReadTokens,
			CacheWriteTokens: u.CacheWriteTokens,
		})
	}
	return out, nil
}

var workerIntentSessionRe = regexp.MustCompile(`-worker-i(\d+)$`)

// sessionKeyFor maps a transcript session id onto the UI's session key.
func sessionKeyFor(session string) string {
	s := strings.TrimSpace(session)
	if s == "" {
		return ""
	}
	if m := workerIntentSessionRe.FindStringSubmatch(s); len(m) == 2 {
		return "intent:" + m[1]
	}
	if strings.HasSuffix(s, "-planner") {
		return "plan"
	}
	if strings.Contains(s, "-mainagent") || strings.HasSuffix(s, "-main") {
		return "main:0"
	}
	return s
}
