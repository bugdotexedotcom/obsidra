package db

import (
	"database/sql"
	"time"
)

// CompanyProgram is one program's snapshot under a company: the facts, policy and
// scope a task is created against. The program keeps evolving on its own schedule;
// this row is the company's refreshable copy.
type CompanyProgram struct {
	ID          int64      `json:"id"`
	CompanyID   int64      `json:"company_id"`
	ProgramID   int64      `json:"program_id"`
	Platform    string     `json:"platform"`
	Handle      string     `json:"handle"`
	Name        string     `json:"name"`
	URL         string     `json:"url"`
	Policy      string     `json:"policy"`
	PolicyHash  string     `json:"policy_hash"`
	ScopeHash   string     `json:"scope_hash"`
	ScopeTotal  int        `json:"scope_total"`
	LinkedAt    time.Time  `json:"linked_at"`
	RefreshedAt *time.Time `json:"refreshed_at,omitempty"`
}

// CompanyProgramScopeRow is one snapshot scope entry, with the platform's eligibility
// and severity kept intact. Ineligible rows are stored and shown, never used as task
// authorization.
type CompanyProgramScopeRow struct {
	AssetType             string `json:"asset_type"`
	Identifier            string `json:"identifier"`
	EligibleForBounty     bool   `json:"eligible_for_bounty"`
	EligibleForSubmission bool   `json:"eligible_for_submission"`
	MaxSeverity           string `json:"max_severity"`
	Instruction           string `json:"instruction"`
}

const companyProgramColumns = `id, company_id, program_id, platform, handle, name, url, policy,
	policy_hash, scope_hash, scope_total, linked_at, refreshed_at`

func scanCompanyProgram(row interface{ Scan(...any) error }) (*CompanyProgram, error) {
	var p CompanyProgram
	var refreshed sql.NullTime
	if err := row.Scan(&p.ID, &p.CompanyID, &p.ProgramID, &p.Platform, &p.Handle, &p.Name, &p.URL,
		&p.Policy, &p.PolicyHash, &p.ScopeHash, &p.ScopeTotal, &p.LinkedAt, &refreshed); err != nil {
		return nil, err
	}
	if refreshed.Valid {
		t := refreshed.Time
		p.RefreshedAt = &t
	}
	return &p, nil
}

// UpsertCompanyProgramSnapshot writes the program row and replaces its whole scope
// set in one transaction. ScopeTotal is the caller's count of the program's full
// scope (which can exceed len(scope) only if the caller truncated, which it must not).
func (d *DB) UpsertCompanyProgramSnapshot(p CompanyProgram, scope []CompanyProgramScopeRow) (*CompanyProgram, error) {
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after commit
	var id int64
	if err := tx.QueryRow(`
INSERT INTO company_programs
    (company_id, program_id, platform, handle, name, url, policy, policy_hash, scope_hash, scope_total, refreshed_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
ON CONFLICT (company_id, program_id) DO UPDATE SET
    platform = EXCLUDED.platform, handle = EXCLUDED.handle, name = EXCLUDED.name, url = EXCLUDED.url,
    policy = EXCLUDED.policy, policy_hash = EXCLUDED.policy_hash, scope_hash = EXCLUDED.scope_hash,
    scope_total = EXCLUDED.scope_total,
    refreshed_at = COALESCE(EXCLUDED.refreshed_at, company_programs.refreshed_at)
RETURNING id`,
		p.CompanyID, p.ProgramID, p.Platform, p.Handle, p.Name, p.URL, p.Policy,
		p.PolicyHash, p.ScopeHash, p.ScopeTotal, p.RefreshedAt).Scan(&id); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(`DELETE FROM company_program_scope WHERE company_program_id=$1`, id); err != nil {
		return nil, err
	}
	seen := make(map[string]bool, len(scope))
	for _, row := range scope {
		key := row.AssetType + "\x1f" + row.Identifier
		if seen[key] {
			continue
		}
		seen[key] = true
		if _, err := tx.Exec(`
INSERT INTO company_program_scope
    (company_program_id, asset_type, identifier, eligible_for_bounty, eligible_for_submission, max_severity, instruction)
VALUES ($1,$2,$3,$4,$5,$6,$7)`,
			id, row.AssetType, row.Identifier, row.EligibleForBounty, row.EligibleForSubmission,
			row.MaxSeverity, row.Instruction); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	stored, err := d.GetCompanyProgram(p.CompanyID, p.ProgramID)
	if err != nil {
		return nil, err
	}
	return stored, nil
}

// ListCompanyPrograms returns a company's program snapshots, by name then handle.
func (d *DB) ListCompanyPrograms(companyID int64) ([]CompanyProgram, error) {
	rows, err := d.Query(`SELECT `+companyProgramColumns+` FROM company_programs
		WHERE company_id=$1 ORDER BY name, handle`, companyID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CompanyProgram
	for rows.Next() {
		p, err := scanCompanyProgram(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *p)
	}
	return out, rows.Err()
}

// GetCompanyProgram returns one company's program snapshot; nil, nil when absent.
func (d *DB) GetCompanyProgram(companyID, programID int64) (*CompanyProgram, error) {
	row := d.QueryRow(`SELECT `+companyProgramColumns+` FROM company_programs
		WHERE company_id=$1 AND program_id=$2`, companyID, programID)
	p, err := scanCompanyProgram(row)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return p, nil
}

// ListCompanyProgramScope returns a snapshot's scope rows in a stable order.
func (d *DB) ListCompanyProgramScope(companyProgramID int64) ([]CompanyProgramScopeRow, error) {
	rows, err := d.Query(`SELECT asset_type, identifier, eligible_for_bounty, eligible_for_submission,
		max_severity, instruction FROM company_program_scope
		WHERE company_program_id=$1 ORDER BY asset_type, identifier`, companyProgramID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CompanyProgramScopeRow
	for rows.Next() {
		var row CompanyProgramScopeRow
		if err := rows.Scan(&row.AssetType, &row.Identifier, &row.EligibleForBounty,
			&row.EligibleForSubmission, &row.MaxSeverity, &row.Instruction); err != nil {
			return nil, err
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

// DeleteOtherCompanyPrograms removes a program's snapshots from every company except
// the one it is now linked to. Re-linking is a move: the old company must not keep a
// phantom program it can never refresh.
func (d *DB) DeleteOtherCompanyPrograms(programID, keepCompanyID int64) error {
	_, err := d.Exec(`DELETE FROM company_programs WHERE program_id=$1 AND company_id<>$2`, programID, keepCompanyID)
	return err
}
