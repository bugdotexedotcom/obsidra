package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"obsidra/db"
)

// seedSnapshotProgram creates a program with a policy and three scope rows (one
// ineligible) directly, so the link endpoint has something real to snapshot.
func seedSnapshotProgram(t *testing.T, f *apiFixture) (programID int64) {
	t.Helper()
	handle := fmt.Sprintf("snap-%d", time.Now().UnixNano())
	if err := f.pg.QueryRow(`INSERT INTO bounty_programs(platform, handle, name, policy, policy_hash, offers_bounties)
		VALUES ('hackerone', $1, 'Snapshot Program', 'No DoS. Only in-scope hosts.', 'ph', true) RETURNING id`, handle).Scan(&programID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = f.pg.Exec(`DELETE FROM bounty_programs WHERE id = $1`, programID) })
	for _, row := range []struct {
		assetType, ident string
		sub, bounty      bool
		severity         string
	}{
		{"URL", "https://app.acme.test", true, true, "critical"},
		{"URL", "https://old.acme.test", false, false, ""},
		{"WILDCARD", "*.acme.test", true, true, "high"},
	} {
		if _, err := f.pg.Exec(`INSERT INTO program_scope(program_id, asset_type, identifier,
			eligible_for_submission, eligible_for_bounty, max_severity)
			VALUES ($1,$2,$3,$4,$5,$6)`, programID, row.assetType, row.ident, row.sub, row.bounty, row.severity); err != nil {
			t.Fatal(err)
		}
	}
	return programID
}

func TestLinkProgramStoresFullSnapshot(t *testing.T) {
	f := newAPIFixture(t)
	programID := seedSnapshotProgram(t, f)
	code, body := f.do(http.MethodPost, fmt.Sprintf("/api/programs/%d/company", programID),
		fmt.Sprintf(`{"create_name":"Snapshot Co %d"}`, time.Now().UnixNano()))
	if code != http.StatusOK {
		t.Fatalf("link = %d: %s", code, body)
	}
	var resp struct {
		CompanyID     int64  `json:"company_id"`
		SnapshotScope int    `json:"snapshot_scope"`
		PolicyHash    string `json:"policy_hash"`
	}
	if err := json.Unmarshal([]byte(body), &resp); err != nil {
		t.Fatalf("decode response: %v (%s)", err, body)
	}
	if resp.CompanyID == 0 || resp.SnapshotScope != 3 || resp.PolicyHash == "" {
		t.Fatalf("response = %+v, want a 3-row snapshot with a policy hash", resp)
	}
	t.Cleanup(func() { _, _ = f.pg.Exec(`DELETE FROM companies WHERE id = $1`, resp.CompanyID) })

	snap, err := f.pg.GetCompanyProgram(resp.CompanyID, programID)
	if err != nil || snap == nil {
		t.Fatalf("GetCompanyProgram = (%+v, %v)", snap, err)
	}
	if snap.Policy != "No DoS. Only in-scope hosts." || snap.ScopeTotal != 3 {
		t.Fatalf("snapshot = %+v", snap)
	}
	rows, err := f.pg.ListCompanyProgramScope(snap.ID)
	if err != nil || len(rows) != 3 {
		t.Fatalf("snapshot scope = %d rows, err %v", len(rows), err)
	}
	var ineligible int
	for _, row := range rows {
		if !row.EligibleForSubmission {
			ineligible++
		}
	}
	if ineligible != 1 {
		t.Fatalf("ineligible rows stored = %d, want 1", ineligible)
	}
}

type snapshotRefreshResp struct {
	Refreshed          bool `json:"refreshed"`
	Added              int  `json:"added"`
	Removed            int  `json:"removed"`
	EligibilityChanged int  `json:"eligibility_changed"`
	ScopeTotal         int  `json:"scope_total"`
}

func linkSnapshotProgram(t *testing.T, f *apiFixture, programID int64) int64 {
	t.Helper()
	code, body := f.do(http.MethodPost, fmt.Sprintf("/api/programs/%d/company", programID),
		fmt.Sprintf(`{"create_name":"Refresh Co %d"}`, time.Now().UnixNano()))
	if code != http.StatusOK {
		t.Fatalf("link = %d: %s", code, body)
	}
	var resp struct {
		CompanyID int64 `json:"company_id"`
	}
	if err := json.Unmarshal([]byte(body), &resp); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = f.pg.Exec(`DELETE FROM companies WHERE id = $1`, resp.CompanyID) })
	return resp.CompanyID
}

func TestRefreshProgramSnapshotDiff(t *testing.T) {
	f := newAPIFixture(t)
	programID := seedSnapshotProgram(t, f)
	companyID := linkSnapshotProgram(t, f, programID)

	// Change the program's scope: add one, remove one, flip one eligibility.
	if _, err := f.pg.Exec(`DELETE FROM program_scope WHERE program_id=$1 AND identifier='https://old.acme.test'`, programID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pg.Exec(`UPDATE program_scope SET eligible_for_submission=false WHERE program_id=$1 AND identifier='https://app.acme.test'`, programID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pg.Exec(`INSERT INTO program_scope(program_id, asset_type, identifier, eligible_for_submission, eligible_for_bounty)
		VALUES ($1,'URL','https://new.acme.test',true,true)`, programID); err != nil {
		t.Fatal(err)
	}
	var companyScopeBefore int
	if err := f.pg.QueryRow(`SELECT count(*) FROM company_scope WHERE company_id=$1`, companyID).Scan(&companyScopeBefore); err != nil {
		t.Fatal(err)
	}

	code, body := f.do(http.MethodPost, fmt.Sprintf("/api/programs/%d/company/refresh", programID), "")
	if code != http.StatusOK {
		t.Fatalf("refresh = %d: %s", code, body)
	}
	var resp snapshotRefreshResp
	if err := json.Unmarshal([]byte(body), &resp); err != nil {
		t.Fatal(err)
	}
	if !resp.Refreshed || resp.Added != 1 || resp.Removed != 1 || resp.EligibilityChanged != 1 || resp.ScopeTotal != 3 {
		t.Fatalf("refresh report = %+v", resp)
	}
	snap, err := f.pg.GetCompanyProgram(companyID, programID)
	if err != nil || snap == nil || snap.RefreshedAt == nil {
		t.Fatalf("snapshot after refresh = (%+v, %v)", snap, err)
	}
	var companyScopeAfter int
	if err := f.pg.QueryRow(`SELECT count(*) FROM company_scope WHERE company_id=$1`, companyID).Scan(&companyScopeAfter); err != nil {
		t.Fatal(err)
	}
	if companyScopeAfter != companyScopeBefore {
		t.Fatalf("refresh changed company_scope: %d -> %d", companyScopeBefore, companyScopeAfter)
	}
}

func TestRefreshIsIdempotent(t *testing.T) {
	f := newAPIFixture(t)
	programID := seedSnapshotProgram(t, f)
	linkSnapshotProgram(t, f, programID)
	code, body := f.do(http.MethodPost, fmt.Sprintf("/api/programs/%d/company/refresh", programID), "")
	if code != http.StatusOK {
		t.Fatalf("first refresh = %d: %s", code, body)
	}
	code, body = f.do(http.MethodPost, fmt.Sprintf("/api/programs/%d/company/refresh", programID), "")
	var resp snapshotRefreshResp
	if err := json.Unmarshal([]byte(body), &resp); err != nil {
		t.Fatal(err)
	}
	if code != http.StatusOK || resp.Added != 0 || resp.Removed != 0 || resp.EligibilityChanged != 0 {
		t.Fatalf("second refresh = %d %+v", code, resp)
	}
}

func TestRefreshRequiresCompany(t *testing.T) {
	f := newAPIFixture(t)
	programID := seedSnapshotProgram(t, f)
	if code, body := f.do(http.MethodPost, fmt.Sprintf("/api/programs/%d/company/refresh", programID), ""); code != http.StatusBadRequest {
		t.Fatalf("refresh unlinked = %d: %s", code, body)
	}
}

func TestListAndDetailCompanyPrograms(t *testing.T) {
	f := newAPIFixture(t)
	programID := seedSnapshotProgram(t, f)
	companyID := linkSnapshotProgram(t, f, programID)

	code, body := f.do(http.MethodGet, fmt.Sprintf("/api/companies/%d/programs", companyID), "")
	if code != http.StatusOK {
		t.Fatalf("list = %d: %s", code, body)
	}
	var list struct {
		Programs []db.CompanyProgram `json:"programs"`
	}
	if err := json.Unmarshal([]byte(body), &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Programs) != 1 || list.Programs[0].Handle == "" || list.Programs[0].ScopeTotal != 3 {
		t.Fatalf("list = %+v", list.Programs)
	}

	code, body = f.do(http.MethodGet, fmt.Sprintf("/api/companies/%d/programs/%d", companyID, programID), "")
	if code != http.StatusOK {
		t.Fatalf("detail = %d: %s", code, body)
	}
	var detail struct {
		Policy         string                      `json:"policy"`
		Facts          string                      `json:"facts"`
		ScopeTotal     int                         `json:"scope_total"`
		ScopeLines     []db.CompanyProgramScopeRow `json:"scope_lines"`
		ScopeTruncated bool                        `json:"scope_truncated"`
	}
	if err := json.Unmarshal([]byte(body), &detail); err != nil {
		t.Fatal(err)
	}
	if detail.Policy != "No DoS. Only in-scope hosts." || detail.ScopeTotal != 3 || len(detail.ScopeLines) != 3 || detail.ScopeTruncated {
		t.Fatalf("detail = %+v", detail)
	}
	if !strings.Contains(detail.Facts, "Snapshot Program") {
		t.Fatalf("facts = %q", detail.Facts)
	}
}

func TestComposeFillParts(t *testing.T) {
	p := &db.CompanyProgram{Name: "Acme", Platform: "hackerone", Handle: "acme", URL: "https://hackerone.com/acme", Policy: "rules", ScopeTotal: 3}
	scope := []db.CompanyProgramScopeRow{
		{AssetType: "URL", Identifier: "https://a.acme.test", EligibleForSubmission: true},
		{AssetType: "URL", Identifier: "https://b.acme.test", EligibleForSubmission: true},
		{AssetType: "URL", Identifier: "https://old.acme.test", EligibleForSubmission: false},
	}
	facts, policy, lines, truncated := composeFillParts(p, scope, 500)
	if policy != "rules" || !strings.Contains(facts, "Acme") || len(lines) != 2 || truncated {
		t.Fatalf("parts = (%q, %q, %v, %v)", facts, policy, lines, truncated)
	}
	_, _, lines, truncated = composeFillParts(p, scope, 1)
	if len(lines) != 1 || !truncated {
		t.Fatalf("capped parts = (%v, %v)", lines, truncated)
	}
}

func TestCompanyProgramDetailTruncatesScope(t *testing.T) {
	f := newAPIFixture(t)
	programID := seedSnapshotProgram(t, f)
	for i := 0; i < 600; i++ {
		if _, err := f.pg.Exec(`INSERT INTO program_scope(program_id, asset_type, identifier, eligible_for_submission, eligible_for_bounty)
			VALUES ($1,'URL',$2,true,true)`, programID, fmt.Sprintf("https://bulk-%d.acme.test", i)); err != nil {
			t.Fatal(err)
		}
	}
	companyID := linkSnapshotProgram(t, f, programID)
	code, body := f.do(http.MethodGet, fmt.Sprintf("/api/companies/%d/programs/%d", companyID, programID), "")
	if code != http.StatusOK {
		t.Fatalf("detail = %d: %s", code, body)
	}
	var detail struct {
		ScopeTotal     int                         `json:"scope_total"`
		ScopeLines     []db.CompanyProgramScopeRow `json:"scope_lines"`
		ScopeTruncated bool                        `json:"scope_truncated"`
	}
	if err := json.Unmarshal([]byte(body), &detail); err != nil {
		t.Fatal(err)
	}
	if detail.ScopeTotal != 603 || len(detail.ScopeLines) != 500 || !detail.ScopeTruncated {
		t.Fatalf("detail = total %d, lines %d, truncated %v", detail.ScopeTotal, len(detail.ScopeLines), detail.ScopeTruncated)
	}
}

// A snapshot is context, never authorization: creating a task with the company must not
// copy snapshot rows into task_scope, and the ineligible asset must stay out.
func TestSnapshotNeverFeedsTaskScope(t *testing.T) {
	f := newGoalCreateFixture(t)
	handle := fmt.Sprintf("scope-check-%d", time.Now().UnixNano())
	var programID int64
	if err := f.m.pg.QueryRow(`INSERT INTO bounty_programs(platform, handle, name, policy, policy_hash)
		VALUES ('hackerone', $1, 'Scope Check', 'rules', 'ph') RETURNING id`, handle).Scan(&programID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = f.m.pg.Exec(`DELETE FROM bounty_programs WHERE id = $1`, programID) })
	for _, row := range []struct {
		ident string
		sub   bool
	}{
		{"https://app.scopecheck.test", true},
		{"https://old.scopecheck.test", false},
	} {
		if _, err := f.m.pg.Exec(`INSERT INTO program_scope(program_id, asset_type, identifier, eligible_for_submission, eligible_for_bounty)
			VALUES ($1,'URL',$2,$3,$3)`, programID, row.ident, row.sub); err != nil {
			t.Fatal(err)
		}
	}
	code, out := f.post(fmt.Sprintf("/api/programs/%d/company", programID), map[string]string{
		"create_name": fmt.Sprintf("Scope Check Co %d", time.Now().UnixNano()),
	})
	if code != http.StatusOK {
		t.Fatalf("link = %d (%v)", code, out)
	}
	companyID := int64(out["company_id"].(float64))
	t.Cleanup(func() { _, _ = f.m.pg.Exec(`DELETE FROM companies WHERE id = $1`, companyID) })

	code, created := f.post("/api/tasks", map[string]any{"description": "target.com", "company_ids": []int64{companyID}})
	if code != http.StatusCreated {
		t.Fatalf("create task = %d (%v)", code, created)
	}
	taskID := created["id"].(string)
	t.Cleanup(func() { _, _ = f.m.pg.Exec(`DELETE FROM tasks WHERE id = $1`, taskID) })
	rows, err := f.m.pg.Query(`SELECT kind, COALESCE(domain,''), COALESCE(value,''), source FROM task_scope WHERE task_id = $1`, taskID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var kind, domain, value, source string
		if err := rows.Scan(&kind, &domain, &value, &source); err != nil {
			t.Fatal(err)
		}
		if source == "program" {
			t.Fatalf("snapshot row copied into task scope: kind=%s source=%s", kind, source)
		}
		if strings.Contains(domain, "old.scopecheck.test") || strings.Contains(value, "old.scopecheck.test") {
			t.Fatalf("ineligible snapshot asset reached task scope: %s %s", domain, value)
		}
	}
}

func TestRelinkRemovesOldCompanySnapshot(t *testing.T) {
	f := newAPIFixture(t)
	programID := seedSnapshotProgram(t, f)
	first := linkSnapshotProgram(t, f, programID)
	secondName := fmt.Sprintf("Second Co %d", time.Now().UnixNano())
	code, body := f.do(http.MethodPost, fmt.Sprintf("/api/programs/%d/company", programID),
		fmt.Sprintf(`{"create_name":%q}`, secondName))
	if code != http.StatusOK {
		t.Fatalf("relink = %d: %s", code, body)
	}
	var second struct {
		CompanyID int64 `json:"company_id"`
	}
	if err := json.Unmarshal([]byte(body), &second); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = f.pg.Exec(`DELETE FROM companies WHERE id = $1`, second.CompanyID) })
	old, err := f.pg.ListCompanyPrograms(first)
	if err != nil || len(old) != 0 {
		t.Fatalf("old company still carries the program: %+v, %v", old, err)
	}
	kept, err := f.pg.ListCompanyPrograms(second.CompanyID)
	if err != nil || len(kept) != 1 {
		t.Fatalf("new company snapshot = %+v, %v", kept, err)
	}
}

func TestCompanyProgramDetailFillLines(t *testing.T) {
	f := newAPIFixture(t)
	programID := seedSnapshotProgram(t, f)
	companyID := linkSnapshotProgram(t, f, programID)
	code, body := f.do(http.MethodGet, fmt.Sprintf("/api/companies/%d/programs/%d", companyID, programID), "")
	if code != http.StatusOK {
		t.Fatalf("detail = %d: %s", code, body)
	}
	var detail struct {
		FillLines     []string `json:"fill_lines"`
		EligibleTotal int      `json:"eligible_total"`
		FillTruncated bool     `json:"fill_truncated"`
	}
	if err := json.Unmarshal([]byte(body), &detail); err != nil {
		t.Fatal(err)
	}
	if len(detail.FillLines) != 2 || detail.EligibleTotal != 2 || detail.FillTruncated {
		t.Fatalf("fill lines = %v, eligible %d, truncated %v", detail.FillLines, detail.EligibleTotal, detail.FillTruncated)
	}
}

func TestCompanyProgramReadEndpoints404(t *testing.T) {
	f := newAPIFixture(t)
	if code, _ := f.do(http.MethodGet, "/api/companies/99999999/programs", ""); code != http.StatusNotFound {
		t.Fatalf("unknown company list = %d, want 404", code)
	}
	if code, _ := f.do(http.MethodGet, "/api/companies/99999999/programs/1", ""); code != http.StatusNotFound {
		t.Fatalf("unknown company detail = %d, want 404", code)
	}
}

func TestRefreshUpdatesPolicyAndName(t *testing.T) {
	f := newAPIFixture(t)
	programID := seedSnapshotProgram(t, f)
	companyID := linkSnapshotProgram(t, f, programID)
	if _, err := f.pg.Exec(`UPDATE bounty_programs SET name='Renamed Program', policy='New policy', policy_hash='newhash' WHERE id=$1`, programID); err != nil {
		t.Fatal(err)
	}
	if code, body := f.do(http.MethodPost, fmt.Sprintf("/api/programs/%d/company/refresh", programID), ""); code != http.StatusOK {
		t.Fatalf("refresh = %d: %s", code, body)
	}
	snap, err := f.pg.GetCompanyProgram(companyID, programID)
	if err != nil || snap == nil {
		t.Fatal(err)
	}
	if snap.Name != "Renamed Program" || snap.Policy != "New policy" || snap.PolicyHash == "" {
		t.Fatalf("snapshot after refresh = %+v", snap)
	}
}
