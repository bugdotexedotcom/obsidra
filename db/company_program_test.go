package db

import (
	"fmt"
	"testing"
	"time"
)

func TestCompanyProgramSchema(t *testing.T) {
	d := openScratchDB(t, "_companyprog_it")
	for _, col := range [][2]string{
		{"company_programs", "policy"},
		{"company_programs", "policy_hash"},
		{"company_programs", "scope_total"},
		{"company_program_scope", "eligible_for_submission"},
		{"company_program_scope", "max_severity"},
	} {
		var n int
		if err := d.QueryRow(`SELECT count(*) FROM information_schema.columns
			WHERE table_name=$1 AND column_name=$2`, col[0], col[1]).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 1 {
			t.Fatalf("%s.%s missing", col[0], col[1])
		}
	}
}

func seedCompanyProgramFixture(t *testing.T, d *DB) (companyID, programID int64) {
	t.Helper()
	cid, _, err := d.Companies().UpsertCompany(fmt.Sprintf("Snapshot Co %d", time.Now().UnixNano()), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM companies WHERE id = $1`, cid) })
	pid, _, err := d.UpsertBountyProgram(&BountyProgram{Platform: "hackerone", Handle: fmt.Sprintf("snap-%d", time.Now().UnixNano()), Name: "Snap Program"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM bounty_programs WHERE id = $1`, pid) })
	return cid, pid
}

func TestCompanyProgramSnapshotRoundTrip(t *testing.T) {
	d := openScratchDB(t, "_companyprog_it")
	cid, pid := seedCompanyProgramFixture(t, d)
	snap := CompanyProgram{
		CompanyID: cid, ProgramID: pid, Platform: "hackerone", Handle: "acme", Name: "Acme",
		URL: "https://hackerone.com/acme", Policy: "no DoS", PolicyHash: "ph", ScopeHash: "sh", ScopeTotal: 3,
	}
	scope := []CompanyProgramScopeRow{
		{AssetType: "URL", Identifier: "https://app.acme.test", EligibleForBounty: true, EligibleForSubmission: true, MaxSeverity: "critical"},
		{AssetType: "URL", Identifier: "https://old.acme.test", EligibleForBounty: false, EligibleForSubmission: false},
		{AssetType: "WILDCARD", Identifier: "*.acme.test", EligibleForBounty: true, EligibleForSubmission: true, Instruction: "prod"},
	}
	got, err := d.UpsertCompanyProgramSnapshot(snap, scope)
	if err != nil {
		t.Fatalf("UpsertCompanyProgramSnapshot: %v", err)
	}
	if got.ID == 0 || got.ScopeTotal != 3 {
		t.Fatalf("stored snapshot = %+v", got)
	}
	read, err := d.GetCompanyProgram(cid, pid)
	if err != nil || read == nil || read.Policy != "no DoS" || read.ScopeTotal != 3 {
		t.Fatalf("GetCompanyProgram = (%+v, %v)", read, err)
	}
	rows, err := d.ListCompanyProgramScope(got.ID)
	if err != nil || len(rows) != 3 {
		t.Fatalf("scope rows = %d, err %v", len(rows), err)
	}
	var sawIneligible bool
	for _, row := range rows {
		if row.Identifier == "https://old.acme.test" {
			if row.EligibleForSubmission {
				t.Fatal("ineligible row was stored as eligible")
			}
			sawIneligible = true
		}
	}
	if !sawIneligible {
		t.Fatal("ineligible scope row was dropped")
	}

	// A second upsert replaces the whole scope set.
	if _, err := d.UpsertCompanyProgramSnapshot(snap, scope[:2]); err != nil {
		t.Fatal(err)
	}
	rows, err = d.ListCompanyProgramScope(got.ID)
	if err != nil || len(rows) != 2 {
		t.Fatalf("scope rows after replace = %d, err %v", len(rows), err)
	}
	if again, _ := d.GetCompanyProgram(cid, pid); again == nil || again.ScopeTotal != 3 {
		t.Fatalf("stored scope_total = %+v", again)
	}
}

func TestListCompanyProgramsAndMissing(t *testing.T) {
	d := openScratchDB(t, "_companyprog_it")
	cid, pid := seedCompanyProgramFixture(t, d)
	if _, err := d.UpsertCompanyProgramSnapshot(CompanyProgram{CompanyID: cid, ProgramID: pid, Platform: "hackerone", Handle: "acme", Name: "Zeta"}, nil); err != nil {
		t.Fatal(err)
	}
	list, err := d.ListCompanyPrograms(cid)
	if err != nil || len(list) != 1 || list[0].Name != "Zeta" {
		t.Fatalf("list = %+v, err %v", list, err)
	}
	missing, err := d.GetCompanyProgram(cid, pid+100000)
	if err != nil || missing != nil {
		t.Fatalf("missing = (%+v, %v), want nil, nil", missing, err)
	}
}

func TestDeleteOtherCompanyProgramsKeepsOnlyTheCurrentCompany(t *testing.T) {
	d := openScratchDB(t, "_companyprog_it")
	cid, pid := seedCompanyProgramFixture(t, d)
	otherID, _, err := d.Companies().UpsertCompany(fmt.Sprintf("Other Co %d", time.Now().UnixNano()), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM companies WHERE id = $1`, otherID) })
	for _, company := range []int64{cid, otherID} {
		if _, err := d.UpsertCompanyProgramSnapshot(CompanyProgram{CompanyID: company, ProgramID: pid, Platform: "hackerone", Handle: "acme", Name: "Acme"}, nil); err != nil {
			t.Fatal(err)
		}
	}
	if err := d.DeleteOtherCompanyPrograms(pid, otherID); err != nil {
		t.Fatal(err)
	}
	if left, _ := d.ListCompanyPrograms(cid); len(left) != 0 {
		t.Fatalf("old company still carries the program: %+v", left)
	}
	if kept, _ := d.ListCompanyPrograms(otherID); len(kept) != 1 {
		t.Fatalf("new company lost the snapshot: %+v", kept)
	}
}
