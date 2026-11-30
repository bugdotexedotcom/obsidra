package server

import (
	"testing"
)

func triggerToolNames(f *apiFixture, agentKey string) map[string]bool {
	f.t.Helper()
	triggers, err := f.pg.ListTriggersFor(agentKey)
	if err != nil {
		f.t.Fatalf("list triggers for %s: %v", agentKey, err)
	}
	out := map[string]bool{}
	for _, tr := range triggers {
		if !tr.OnToolCall {
			continue
		}
		for _, name := range tr.ToolNames {
			out[name] = tr.Enabled
		}
	}
	return out
}

// TestTriagePipelineTriggersAreRestored: the triager/escalation/reporter triggers used to
// be seeded once. When the rows are lost the pipeline silently stops (no triage, no
// escalation confirmation, no report), and a restart could not fix it. A restart must
// reconcile them, while leaving an operator's enabled/disabled choice alone.
func TestTriagePipelineTriggersAreRestored(t *testing.T) {
	f := newAPIFixture(t)
	s := &Server{m: &Manager{pg: f.pg}}
	s.seedReporterAgent()
	s.seedTriagerAgent()

	// Simulate the lost rows (the live database reproduced exactly this state).
	if _, err := f.pg.Exec(`DELETE FROM agent_triggers WHERE agent_key IN ('triager','reporter')`); err != nil {
		t.Fatal(err)
	}
	// Restart: seeds are flag-guarded and skip, but the reconcile must restore them.
	s.seedTriagerAgent()

	triager := triggerToolNames(f, "triager")
	if !triager["report_finding"] {
		t.Fatalf("triager report_finding trigger missing or disabled: %v", triager)
	}
	if !triager["update_finding_escalation"] {
		t.Fatalf("triager escalation trigger missing or disabled: %v", triager)
	}
	reporter := triggerToolNames(f, "reporter")
	if enabled, ok := reporter["report_finding"]; !ok || enabled {
		t.Fatalf("reporter trigger must exist and stay disabled while the triager owns reports: %v", reporter)
	}

	// Idempotent: another restart must not duplicate rows.
	if err := f.pg.SetSetting("triager_agent_seed_v1", "true"); err != nil {
		t.Fatal(err)
	}
	s.seedTriagerAgent()
	triggers, err := f.pg.ListTriggersFor("triager")
	if err != nil {
		t.Fatal(err)
	}
	want := 0
	for _, tr := range triggers {
		if tr.OnToolCall {
			for _, name := range tr.ToolNames {
				if name == "report_finding" || name == "update_finding_escalation" {
					want++
				}
			}
		}
	}
	if want != 2 {
		t.Fatalf("expected exactly 2 triager tool-call triggers, got %d", want)
	}

	// An operator-disabled trigger is not re-enabled by a restart.
	var reportTriggerID int64
	if err := f.pg.QueryRow(`SELECT id FROM agent_triggers WHERE agent_key='triager' AND tool_names LIKE '%report_finding%' LIMIT 1`).Scan(&reportTriggerID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pg.Exec(`UPDATE agent_triggers SET enabled=false WHERE id=$1`, reportTriggerID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = f.pg.Exec(`UPDATE agent_triggers SET enabled=true WHERE id=$1`, reportTriggerID)
	})
	s.seedTriagerAgent()
	var enabled bool
	if err := f.pg.QueryRow(`SELECT enabled FROM agent_triggers WHERE id=$1`, reportTriggerID).Scan(&enabled); err != nil {
		t.Fatal(err)
	}
	if enabled {
		t.Fatal("a restart re-enabled a trigger the operator disabled")
	}
}
