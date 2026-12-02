package agent

import (
	"encoding/json"

	"obsidra/db"
)

// Target lifecycle awareness for the reasoning agents.
//
// server/target_state.go detects instance resets and records an epoch fact. The
// planner must both SEE that epoch and be unable to close goals with evidence that
// predates it: a "we found nothing" sweep from the previous epoch describes a state
// that no longer exists.

// latestTargetEpoch returns the newest epoch-reset fact of this task (0 = none).
func latestTargetEpoch(ts *db.ExplorationStore) (id int64, summary string, epoch float64) {
	if ts == nil {
		return 0, "", 0
	}
	facts, err := ts.ListByKind(db.KindFact, 200) // newest first
	if err != nil {
		return 0, "", 0
	}
	for _, n := range facts {
		var p map[string]any
		if json.Unmarshal(n.Payload, &p) != nil {
			continue
		}
		v, ok := p["target_epoch"]
		if !ok {
			continue
		}
		if f, ok := v.(float64); ok {
			epoch = f
		}
		s, _ := p["summary"].(string)
		return n.ID, s, epoch
	}
	return 0, "", 0
}
