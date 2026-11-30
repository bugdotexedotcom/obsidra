package server

import (
	"testing"

	"obsidra/agent"
)

// TestTriageGateFollowsTriagerEnabledState: report_finding routes every finding to the
// triager only while that agent is actually enabled. The seed used to set the gate
// unconditionally, so a disabled/deleted triager still left findings "pending" with
// nobody to triage them.
func TestTriageGateFollowsTriagerEnabledState(t *testing.T) {
	f := newAPIFixture(t)
	if _, err := f.pg.Exec(`UPDATE agents SET enabled=true WHERE key='triager'`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = f.pg.Exec(`UPDATE agents SET enabled=true WHERE key='triager'`)
		agent.TriageAgentEnabled = false
	})
	s := &Server{m: &Manager{pg: f.pg}}
	s.seedReporterAgent()
	s.seedTriagerAgent()
	if !agent.TriageAgentEnabled {
		t.Fatal("gate off while the triager is enabled")
	}

	if _, err := f.pg.Exec(`UPDATE agents SET enabled=false WHERE key='triager'`); err != nil {
		t.Fatal(err)
	}
	s.seedTriagerAgent()
	if agent.TriageAgentEnabled {
		t.Fatal("gate stayed on while the triager is disabled: findings would wait forever")
	}

	if _, err := f.pg.Exec(`UPDATE agents SET enabled=true WHERE key='triager'`); err != nil {
		t.Fatal(err)
	}
	s.seedTriagerAgent()
	if !agent.TriageAgentEnabled {
		t.Fatal("gate stayed off after the triager was re-enabled")
	}
}

// TestReporterTriggerChoiceSurvivesRestart: the triager seed disables the reporter trigger
// while the triager owns reports, but that is a one-time hand-off. An operator who later
// enables the reporter (fallback lane) must not have that choice silently reverted on the
// next restart.
func TestReporterTriggerChoiceSurvivesRestart(t *testing.T) {
	f := newAPIFixture(t)
	s := &Server{m: &Manager{pg: f.pg}}
	s.seedReporterAgent()
	s.seedTriagerAgent()

	if _, err := f.pg.Exec(`UPDATE agent_triggers SET enabled=true WHERE agent_key='reporter'`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = f.pg.Exec(`UPDATE agent_triggers SET enabled=false WHERE agent_key='reporter'`)
	})

	s.seedTriagerAgent() // restart
	var enabled bool
	if err := f.pg.QueryRow(`SELECT bool_or(enabled) FROM agent_triggers WHERE agent_key='reporter'`).Scan(&enabled); err != nil {
		t.Fatal(err)
	}
	if !enabled {
		t.Fatal("restart re-disabled a reporter trigger the operator enabled")
	}
}
