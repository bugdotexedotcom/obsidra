package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	actool "obsidra-sdk/tool"
	"obsidra/db"
)

// The capability ledger records what the OPERATOR can now do to the target — an
// actor holding a verb over an object — not a permission granted to this agent.
// Scope, constraints and the intercept gate remain the agent's permission model.
// It exists so chain-building has durable state: a goal that needs a capability
// can see it as required, and a capability nobody proved cannot close that goal.

type capabilityPayload struct {
	Subtype      string   `json:"subtype"`
	Status       string   `json:"status"` // held | required | closed
	Holder       string   `json:"holder"`
	Verb         string   `json:"verb"`
	Object       string   `json:"object"`
	Precondition string   `json:"precondition,omitempty"`
	Evidence     string   `json:"evidence"`
	Confidence   string   `json:"confidence"`
	Verified     bool     `json:"verified"`
	CloseReason  string   `json:"close_reason,omitempty"`
	ProvingIDs   []int64  `json:"proving_ids,omitempty"`
	TrafficRefs  []string `json:"traffic_refs,omitempty"`
}

func isCapabilityNode(n *db.Node) (capabilityPayload, bool) {
	if n == nil || n.Kind != db.KindFact {
		return capabilityPayload{}, false
	}
	var p capabilityPayload
	if json.Unmarshal(n.Payload, &p) != nil || p.Subtype != db.FactSubtypeCapability {
		return capabilityPayload{}, false
	}
	if p.Status == "" {
		p.Status = "held"
	}
	return p, true
}

func (t *ToolSet) recordCapability() actool.CoreTool {
	return t.writeExpTool("record_capability",
		"Record an exploitation capability in the capability ledger: a power the operator has obtained over the target (an actor can now do an action on an object), NOT a permission granted to you. status=held (acquired) | required (an open goal needs it) | closed (proven unreachable, needs close_reason). "+
			"A held capability is stored verified only when proving_ids (finding/fact node ids) or traffic_refs back it; an unverified capability cannot prove a goal. Also use it to state the capability a chain step needs (status=required) so the planner can dispatch the step that obtains it.",
		obj(map[string]any{
			"status":       map[string]any{"type": "string", "enum": []string{"held", "required", "closed"}, "description": "held (acquired), required (needed by an open goal), or closed (proven unreachable)"},
			"holder":       str("actor/principal holding or needing the capability (e.g. member_session, edge_peer, anonymous)"),
			"verb":         str("action verb (e.g. retire_cert, read_enrolment, impersonate_edge)"),
			"object":       str("target object/resource"),
			"precondition": str("optional precondition"),
			"evidence":     str("mandatory: observed evidence, or the goal requirement rationale for status=required"),
			"confidence":   map[string]any{"type": "string", "enum": []string{"observed", "inferred"}, "description": "mandatory confidence level"},
			"proving_ids":  map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "optional: finding/fact node IDs proving this capability"},
			"asset_ids":    map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "optional: related asset IDs"},
			"traffic_refs": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "optional: proving traffic IDs"},
			"close_reason": str("required when status=closed"),
		}, "status", "holder", "verb", "object", "evidence", "confidence"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Status       string            `json:"status"`
				Holder       string            `json:"holder"`
				Verb         string            `json:"verb"`
				Object       string            `json:"object"`
				Precondition string            `json:"precondition"`
				Evidence     string            `json:"evidence"`
				Confidence   string            `json:"confidence"`
				ProvingIDs   []json.RawMessage `json:"proving_ids"`
				AssetIDs     []json.RawMessage `json:"asset_ids"`
				TrafficRefs  []string          `json:"traffic_refs"`
				CloseReason  string            `json:"close_reason"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			status := strings.ToLower(strings.TrimSpace(a.Status))
			if status == "" {
				status = "held"
			}
			if status != "held" && status != "required" && status != "closed" {
				return actool.Errorf("status must be held, required, or closed"), nil
			}
			if strings.TrimSpace(a.Holder) == "" || strings.TrimSpace(a.Verb) == "" || strings.TrimSpace(a.Object) == "" {
				return actool.Errorf("holder, verb, and object are required"), nil
			}
			if strings.TrimSpace(a.Evidence) == "" || strings.TrimSpace(a.Confidence) == "" {
				return actool.Errorf("evidence and confidence are mandatory on a capability"), nil
			}
			if status == "closed" && strings.TrimSpace(a.CloseReason) == "" {
				return actool.Errorf("close_reason is required when status=closed"), nil
			}

			var validProving []int64
			for _, raw := range pidList(a.ProvingIDs) {
				n, err := t.ts.GetNodeWithSources(raw)
				if err != nil || n == nil || (n.Kind != db.KindFinding && n.Kind != db.KindFact) {
					return actool.Errorf(fmt.Sprintf("proving_id %d must be an existing finding or fact node", raw)), nil
				}
				validProving = append(validProving, raw)
			}
			// Only a HELD capability can be verified: a required one is a wish and a
			// closed one is a negative result.
			verified := status == "held" && (len(validProving) > 0 || len(a.TrafficRefs) > 0)

			p := map[string]any{
				"subtype":      db.FactSubtypeCapability,
				"status":       status,
				"holder":       strings.TrimSpace(a.Holder),
				"verb":         strings.TrimSpace(a.Verb),
				"object":       strings.TrimSpace(a.Object),
				"precondition": strings.TrimSpace(a.Precondition),
				"evidence":     strings.TrimSpace(a.Evidence),
				"confidence":   strings.TrimSpace(a.Confidence),
				"verified":     verified,
				"summary":      compactCapabilitySummary(status, a.Holder, a.Verb, a.Object, verified),
			}
			if status == "closed" {
				p["close_reason"] = strings.TrimSpace(a.CloseReason)
			}
			if len(validProving) > 0 {
				p["proving_ids"] = validProving
			}
			if len(a.TrafficRefs) > 0 {
				p["traffic_refs"] = a.TrafficRefs
			}
			author := "planner"
			if t.ownerNode > 0 {
				author = "worker"
			}
			id, err := t.ts.AddNode(db.KindFact, p, 0, "confirmed", author, pidList(a.AssetIDs))
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if t.ownerNode > 0 {
				_ = t.ts.Link(t.ownerNode, db.RelDerivedFrom, id)
			}
			for _, provID := range validProving {
				_ = t.ts.Link(provID, db.RelDerivedFrom, id)
			}
			reopened := 0
			if status == "held" && verified && t.ts.DB() != nil && t.taskID > 0 {
				reopened, _ = t.ts.DB().ReopenEscalationsForNewCapability(t.taskID, fmt.Sprintf("%s %s %s", p["holder"], p["verb"], p["object"]), 3)
			}
			// Wake the planner immediately when a worker records a held/required capability
			// so cross-worker chaining happens in the very next planning round.
			if author == "worker" && (status == "held" || status == "required") {
				msg := fmt.Sprintf("[capability %s #%d] %s %s %s", status, id, p["holder"], p["verb"], p["object"])
				if reopened > 0 {
					msg += fmt.Sprintf(" (reopened %d prior finding escalation(s))", reopened)
				}
				switch {
				case t.notifyHint != nil:
					t.notifyHint([]string{msg})
				case t.notify != nil:
					t.notify()
				}
			}
			return jsonResult(map[string]any{
				"id": id, "status": status, "verified": verified, "reopened_escalations": reopened,
				"holder": p["holder"], "verb": p["verb"], "object": p["object"],
			})
		})
}

// compactCapabilitySummary keeps the node readable in list_facts/recent_facts,
// where the payload summary is what the planner actually sees.
func compactCapabilitySummary(status, holder, verb, object string, verified bool) string {
	mark := ""
	if status == "held" {
		if verified {
			mark = " [verified]"
		} else {
			mark = " [unverified]"
		}
	}
	return fmt.Sprintf("capability %s: %s %s %s%s", status, strings.TrimSpace(holder), strings.TrimSpace(verb), strings.TrimSpace(object), mark)
}

// capabilityOverview groups the ledger for graph_overview so the planner can see
// what is already obtained, what a goal still needs, and what is out of reach.
func (t *ToolSet) capabilityOverview() (held, required, closed []map[string]any) {
	if t.ts == nil {
		return nil, nil, nil
	}
	nodes, err := t.ts.ListByKind(db.KindFact, 500)
	if err != nil {
		return nil, nil, nil
	}
	for _, n := range nodes {
		p, ok := isCapabilityNode(n)
		if !ok {
			continue
		}
		m := map[string]any{"id": n.ID, "holder": p.Holder, "verb": p.Verb, "object": p.Object, "verified": p.Verified}
		if p.Precondition != "" {
			m["precondition"] = p.Precondition
		}
		switch p.Status {
		case "required":
			required = append(required, m)
		case "closed":
			m["close_reason"] = p.CloseReason
			closed = append(closed, m)
		default:
			held = append(held, m)
		}
	}
	return held, required, closed
}
