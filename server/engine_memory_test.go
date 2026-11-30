package server

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"obsidra/agent"
	"obsidra/db"
)

// TestDeadEndIntentWritesHuntMemory: an exhausted intent that produced nothing must leave a
// failed memory for its hosts, which is what stops the next task from re-walking it.
func TestDeadEndIntentWritesHuntMemory(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	if m.PG() == nil {
		t.Skip("no database")
	}
	task, err := m.CreateTask("memory", "remember a dead end", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	// The host must be unique per run: a fixed name collides with the row an earlier run
	// left behind (assets are global), and the INSERT fails before the test can prove
	// anything.
	host := fmt.Sprintf("deadend.mem3-%d.test", time.Now().UnixNano())
	rootDomain := "mem3-" + strings.TrimSuffix(strings.TrimPrefix(host, "deadend."), ".test") + ".test"
	if _, err := m.PG().Exec(`INSERT INTO assets (type, domain, root_domain) VALUES ('subdomain',$1,$2)`, host, rootDomain); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = m.PG().Exec(`DELETE FROM hunt_memory WHERE scope_host=$1`, host)
		_, _ = m.PG().Exec(`DELETE FROM assets WHERE domain=$1`, host)
	})
	var assetID int64
	if err := m.PG().QueryRow(`SELECT id FROM assets WHERE domain=$1`, host).Scan(&assetID); err != nil {
		t.Fatal(err)
	}
	payload := map[string]any{
		"summary":    "try the legacy admin panel",
		"vuln_class": "auth-bypass",
		"asset_ids":  []int64{assetID},
	}
	raw, _ := json.Marshal(payload)
	intentID, err := task.Store.AddIntent(payload, 0, []int64{assetID}, "planner")
	if err != nil {
		t.Fatal(err)
	}
	node, err := task.Store.GetNode(intentID)
	if err != nil {
		t.Fatal(err)
	}

	eng := &Engine{m: m}
	eng.rememberIntentOutcome(task, node, "exhausted", agent.WriteCounts{})

	class := "auth-bypass"
	got, err := m.PG().SearchHuntMemory(t.Context(), db.HuntMemoryQuery{Host: host, Class: &class})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("memory rows = %d, want one failed direction", len(got))
	}
	if got[0].Failures != 1 || got[0].LastOutcome != db.HuntFailed || got[0].Technique != "try the legacy admin panel" {
		t.Fatalf("memory = %+v, want a failed auth-bypass direction", got[0])
	}
	// A run that wrote findings is not a dead end and must not be recorded as one.
	eng.rememberIntentOutcome(task, node, "exhausted", agent.WriteCounts{Findings: 1})
	got, _ = m.PG().SearchHuntMemory(t.Context(), db.HuntMemoryQuery{Host: host, Class: &class})
	if got[0].Failures != 1 {
		t.Fatalf("failures = %d, a run that produced a finding must not count as a failure", got[0].Failures)
	}
	_ = raw
}
