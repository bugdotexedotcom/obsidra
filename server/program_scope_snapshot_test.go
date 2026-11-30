package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"
)

// TestScopeUpdateRefreshesLinkedCompanySnapshot: a program linked while it had no scope
// must show the scope that arrives later, without a manual company refresh. The old
// behavior kept the link-time snapshot, which is how a program showed "0 scope" in the
// New-task dialog.
func TestScopeUpdateRefreshesLinkedCompanySnapshot(t *testing.T) {
	f := newAPIFixture(t)
	programID := seedSnapshotProgram(t, f) // three scope rows at link time

	code, body := f.do(http.MethodPost, fmt.Sprintf("/api/programs/%d/company", programID),
		fmt.Sprintf(`{"create_name":"Late Scope Co %d"}`, time.Now().UnixNano()))
	if code != http.StatusOK {
		t.Fatalf("link = %d: %s", code, body)
	}
	var link struct {
		CompanyID int64 `json:"company_id"`
	}
	if err := json.Unmarshal([]byte(body), &link); err != nil || link.CompanyID == 0 {
		t.Fatalf("link response = %s (%v)", body, err)
	}
	t.Cleanup(func() { _, _ = f.pg.Exec(`DELETE FROM companies WHERE id = $1`, link.CompanyID) })

	// The poller later reads two more assets for this program.
	for _, ident := range []string{"https://new.acme.test", "https://api.acme.test"} {
		if _, err := f.pg.Exec(`INSERT INTO program_scope(program_id, asset_type, identifier,
			eligible_for_submission, eligible_for_bounty, max_severity)
			VALUES ($1,'URL',$2,true,true,'high')`, programID, ident); err != nil {
			t.Fatal(err)
		}
	}

	s := &Server{m: &Manager{pg: f.pg}}
	s.refreshCompanySnapshotsForProgram(programID)

	snap, err := f.pg.GetCompanyProgram(link.CompanyID, programID)
	if err != nil || snap == nil {
		t.Fatalf("GetCompanyProgram = (%+v, %v)", snap, err)
	}
	if snap.ScopeTotal != 5 {
		t.Fatalf("snapshot scope_total = %d, want 5", snap.ScopeTotal)
	}
	rows, err := f.pg.ListCompanyProgramScope(snap.ID)
	if err != nil || len(rows) != 5 {
		t.Fatalf("snapshot scope rows = %d (err %v), want 5", len(rows), err)
	}
}
