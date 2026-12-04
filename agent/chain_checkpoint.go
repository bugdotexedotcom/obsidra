package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	actool "obsidra-sdk/tool"
	"obsidra/db"
)

// FactSubtypeChainCheckpoint marks a structured multi-stage handover fact node so
// a continuation worker resumes at Hop N+1 with exact traffic IDs, live account/token
// state, and ruled-out dead ends instead of losing progress to an 800-rune summary.
const FactSubtypeChainCheckpoint = "chain_checkpoint"

// ChainCheckpoint is the durable handover payload for a mid-chain worker.
type ChainCheckpoint struct {
	IntentID    int64    `json:"intent_id"`
	ProvenRungs []string `json:"proven_rungs"`
	TrafficIDs  []string `json:"traffic_ids,omitempty"`
	LiveState   string   `json:"live_state,omitempty"`
	NextHop     string   `json:"next_hop"`
	RuledOut    []string `json:"ruled_out,omitempty"`
}

func (c ChainCheckpoint) Validate() error {
	if len(nonEmptyTrimmed(c.ProvenRungs)) == 0 {
		return fmt.Errorf("proven_rungs requires at least one confirmed rung or observation")
	}
	if strings.TrimSpace(c.NextHop) == "" {
		return fmt.Errorf("next_hop is required so the continuation worker knows where to resume")
	}
	return nil
}

func (c ChainCheckpoint) CompactSummary() string {
	rungs := nonEmptyTrimmed(c.ProvenRungs)
	first := ""
	if len(rungs) > 0 {
		first = clipChainStr(rungs[len(rungs)-1], 110)
	}
	return fmt.Sprintf("Chain checkpoint (intent #%d, %d rung(s)): %s -> next: %s",
		c.IntentID, len(rungs), first, clipChainStr(c.NextHop, 110))
}

// ParseChainCheckpointNode extracts a ChainCheckpoint from a fact node if present.
func ParseChainCheckpointNode(n *db.Node) (ChainCheckpoint, bool) {
	if n == nil || n.Kind != db.KindFact || len(n.Payload) == 0 {
		return ChainCheckpoint{}, false
	}
	var p struct {
		Subtype    string           `json:"subtype"`
		Checkpoint *ChainCheckpoint `json:"checkpoint"`
	}
	if json.Unmarshal(n.Payload, &p) != nil || p.Subtype != FactSubtypeChainCheckpoint || p.Checkpoint == nil {
		return ChainCheckpoint{}, false
	}
	return *p.Checkpoint, true
}

// RenderChainCheckpointBlock formats a checkpoint verbatim for push-injection into
// a continuation worker's launch prompt.
func RenderChainCheckpointBlock(nodeID int64, cp ChainCheckpoint) string {
	var b strings.Builder
	b.WriteString(fmt.Sprintf("\n\n### Chain continuation checkpoint #%d (resume directly at next_hop; do NOT re-prove completed rungs)\n", nodeID))
	b.WriteString("Proven rungs:\n")
	for _, r := range nonEmptyTrimmed(cp.ProvenRungs) {
		b.WriteString("  - " + clipChainStr(r, 240) + "\n")
	}
	if tids := nonEmptyTrimmed(cp.TrafficIDs); len(tids) > 0 {
		b.WriteString("Proving traffic IDs (inspect via traffic_get): " + strings.Join(tids, ", ") + "\n")
	}
	if ls := strings.TrimSpace(cp.LiveState); ls != "" {
		b.WriteString("Live state (accounts/tokens/objects): " + clipChainStr(ls, 320) + "\n")
	}
	b.WriteString("Next hop to execute NOW: " + clipChainStr(cp.NextHop, 320) + "\n")
	if ro := nonEmptyTrimmed(cp.RuledOut); len(ro) > 0 {
		b.WriteString("Already ruled out (do not repeat):\n")
		for _, r := range ro {
			b.WriteString("  - " + clipChainStr(r, 200) + "\n")
		}
	}
	return b.String()
}

// renderContinuationCheckpointBlock checks whether intent references a prior
// ChainCheckpoint (explicit continuation_checkpoint_id or via derived_from parent)
// and renders it for launch-time push injection.
func renderContinuationCheckpointBlock(ts *db.ExplorationStore, intent *db.Node) string {
	if ts == nil || intent == nil || len(intent.Payload) == 0 {
		return ""
	}
	var p struct {
		ContinuationCheckpointID int64 `json:"continuation_checkpoint_id"`
	}
	_ = json.Unmarshal(intent.Payload, &p)
	if p.ContinuationCheckpointID > 0 {
		if n, err := ts.GetNodeWithSources(p.ContinuationCheckpointID); err == nil {
			if cp, ok := ParseChainCheckpointNode(n); ok {
				return RenderChainCheckpointBlock(n.ID, cp)
			}
		}
	}
	// Fallback: check direct upstream derived_from parents for a checkpoint fact.
	edges, err := ts.Edges(2000)
	if err != nil {
		return ""
	}
	for _, e := range edges {
		if e.To == intent.ID && e.Rel == db.RelDerivedFrom {
			if n, gerr := ts.GetNode(e.From); gerr == nil {
				if cp, ok := ParseChainCheckpointNode(n); ok {
					return RenderChainCheckpointBlock(n.ID, cp)
				}
			}
		}
	}
	return ""
}

func (t *ToolSet) recordChainCheckpoint() actool.CoreTool {
	return t.writeExpTool("record_chain_checkpoint",
		"Persist a structured multi-stage chain handover checkpoint before wrap-up or when pausing mid-chain, so a continuation worker resumes directly at next_hop without re-proving earlier rungs. Pass proven_rungs, exact traffic_ids, live_state (accounts/tokens/IDs), next_hop, and ruled_out dead ends.",
		obj(map[string]any{
			"proven_rungs": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "confirmed rungs/steps already proven (include exact URLs/values)"},
			"traffic_ids":  map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "recorded traffic exchange IDs proving the earlier rungs"},
			"live_state":   str("reusable live state: leased test account roles, active tokens/object IDs, workspace script paths"),
			"next_hop":     str("exact next request/pivot/hypothesis the continuation worker should execute immediately"),
			"ruled_out":    map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "paths/payloads already disproven so continuation does not repeat them"},
		}, "proven_rungs", "next_hop"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var cp ChainCheckpoint
			if err := json.Unmarshal(in, &cp); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			cp.IntentID = t.ownerNode
			if err := cp.Validate(); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			payload := map[string]any{
				"subtype":    FactSubtypeChainCheckpoint,
				"checkpoint": cp,
				"summary":    cp.CompactSummary(),
				"confidence": "observed",
				"evidence":   strings.Join(nonEmptyTrimmed(cp.TrafficIDs), ", "),
			}
			id, err := t.ts.AddNode(db.KindFact, payload, 7, "confirmed", t.worker, nil)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if t.ownerNode > 0 {
				_ = t.ts.Link(t.ownerNode, db.RelYields, id)
			}
			t.writes.Facts++
			return jsonResult(map[string]any{"checkpoint_node_id": id, "summary": cp.CompactSummary()})
		})
}

// harvestFallbackChainCheckpoint guarantees that a truncated worker (timeout or
// max_turns) that produced facts/findings never drops its mid-chain state even if
// it failed to call record_chain_checkpoint during wrap-up.
func harvestFallbackChainCheckpoint(ts *db.ExplorationStore, intentID int64, roundText string, wrote WriteCounts) int64 {
	if ts == nil || intentID <= 0 || wrote.Total() == 0 {
		return 0
	}
	fids, err := ts.FactsYielded(intentID)
	if err != nil {
		return 0
	}
	var rungs []string
	for _, fid := range fids {
		n, nerr := ts.GetNode(fid)
		if nerr != nil || n == nil {
			continue
		}
		if _, isCP := ParseChainCheckpointNode(n); isCP {
			return n.ID // worker already recorded an explicit checkpoint
		}
		var p struct {
			Summary string `json:"summary"`
		}
		if json.Unmarshal(n.Payload, &p) == nil && strings.TrimSpace(p.Summary) != "" {
			rungs = append(rungs, fmt.Sprintf("fact#%d: %s", n.ID, clipChainStr(p.Summary, 180)))
		}
	}
	if len(rungs) == 0 {
		return 0
	}
	nextHop := strings.TrimSpace(roundText)
	if nextHop == "" {
		nextHop = fmt.Sprintf("Inspect facts %v and continue from the latest proven rung on intent #%d.", fids, intentID)
	}
	cp := ChainCheckpoint{
		IntentID:    intentID,
		ProvenRungs: rungs,
		NextHop:     clipChainStr(nextHop, 300),
	}
	payload := map[string]any{
		"subtype":    FactSubtypeChainCheckpoint,
		"checkpoint": cp,
		"summary":    cp.CompactSummary(),
		"confidence": "observed",
		"auto":       true,
	}
	id, err := ts.AddNode(db.KindFact, payload, 6, "confirmed", "system", nil)
	if err != nil {
		return 0
	}
	_ = ts.Link(intentID, db.RelYields, id)
	return id
}
