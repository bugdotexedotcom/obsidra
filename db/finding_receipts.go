package db

import (
	"context"
	"database/sql"
	"errors"
)

// FindingReceipt is one host-executed artifact receipt: the host fetched the artifact
// itself, ran the reviewer's command against the real bytes and against a host-mutated
// copy, and recorded the run only when the expected output appeared from the real
// artifact and vanished from the mutated one. It is the evidence kind for findings whose
// proof is a file/artifact rather than HTTP traffic (APK static analysis, offline crypto,
// binary reversing), where a bound HTTP response body can never carry the claim.
type FindingReceipt struct {
	ID             int64  `json:"id"`
	FindingID      int64  `json:"finding_id"`
	ArtifactURL    string `json:"artifact_url"`
	ArtifactSHA256 string `json:"artifact_sha256"`
	Command        string `json:"command"`
	Expected       string `json:"expected"`
	OutputDigest   string `json:"output_digest"`
	OutputExcerpt  string `json:"output_excerpt,omitempty"`
	ControlOK      bool   `json:"control_ok"`
	CreatedBy      string `json:"created_by"`
	CreatedAt      string `json:"created_at"`
}

// CreateFindingReceipt records one passing receipt. The caller only stores receipts whose
// mutation control passed, so control_ok is part of the row rather than assumed.
func (d *DB) CreateFindingReceipt(ctx context.Context, r FindingReceipt) (int64, error) {
	var id int64
	err := d.QueryRowContext(ctx, `INSERT INTO finding_receipts
(finding_id,artifact_url,artifact_sha256,command,expected,output_digest,output_excerpt,control_ok,created_by)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING id`,
		r.FindingID, r.ArtifactURL, r.ArtifactSHA256, r.Command, r.Expected,
		r.OutputDigest, r.OutputExcerpt, r.ControlOK, r.CreatedBy).Scan(&id)
	return id, err
}

// FindingReceipts lists a finding's receipts newest first.
func (d *DB) FindingReceipts(ctx context.Context, findingID int64) ([]FindingReceipt, error) {
	rows, err := d.QueryContext(ctx, `SELECT id,finding_id,artifact_url,artifact_sha256,command,expected,
	output_digest,output_excerpt,control_ok,created_by,created_at::text
FROM finding_receipts WHERE finding_id=$1 ORDER BY id DESC`, findingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]FindingReceipt, 0, 4)
	for rows.Next() {
		var r FindingReceipt
		if err := rows.Scan(&r.ID, &r.FindingID, &r.ArtifactURL, &r.ArtifactSHA256, &r.Command,
			&r.Expected, &r.OutputDigest, &r.OutputExcerpt, &r.ControlOK, &r.CreatedBy, &r.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// HasPassingReceipt reports whether a finding already carries a receipt whose mutation
// control passed. It is what derivePOE and the verification assessment consult; a receipt
// that failed the control is never stored, but the flag is checked rather than assumed so
// an older row with control_ok=false can never promote a finding.
func (d *DB) HasPassingReceipt(ctx context.Context, findingID int64) (bool, int64, error) {
	var id int64
	err := d.QueryRowContext(ctx, `SELECT id FROM finding_receipts
WHERE finding_id=$1 AND control_ok ORDER BY id DESC LIMIT 1`, findingID).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return false, 0, nil
	}
	if err != nil {
		return false, 0, err
	}
	return true, id, nil
}
