package db

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestDecodeArchiveRowsRejectsTrailingContent(t *testing.T) {
	if _, err := decodeArchiveRows(json.RawMessage(`[{"id":1}] trailing`)); err == nil {
		t.Fatal("valid array plus trailing content was accepted")
	}
}

func TestReconRestoreRejectsTrailingObservationContent(t *testing.T) {
	d := openReconTestDB(t)
	task, err := d.CreateTask("observation trailing input", "reject a malformed non-empty restore", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	if _, err := d.Recon().Upsert(Observation{TaskID: &task.ID, Kind: "url", Canonical: "https://target.example/route"}); err != nil {
		t.Fatal(err)
	}
	archive, snapshot := snapshotReconArchiveForReview(t, d, task.ID)
	if snapshot.DataCounts["recon_observations"] != 1 {
		t.Fatalf("initial observations=%v", snapshot.DataCounts)
	}
	if err := d.CompleteTaskArchive(archive.ID, snapshot, "/tmp/recon-trailing-observation.tar.zst", "abc", 100, 50); err != nil {
		t.Fatal(err)
	}
	var rows []map[string]any
	if err := json.Unmarshal(snapshot.Tables["recon_observations"], &rows); err != nil {
		t.Fatal(err)
	}
	valid, _ := json.Marshal(rows)
	snapshot.Tables["recon_observations"] = json.RawMessage(string(valid) + " trailing")
	if _, err := d.QueueTaskArchiveRestore(archive.ID); err != nil {
		t.Fatal(err)
	}
	claimed, err := d.ClaimTaskArchiveJob(t.Context())
	if err != nil || claimed == nil {
		t.Fatalf("claim: %v %#v", err, claimed)
	}
	if _, err := d.RestoreTaskArchive(archive.ID, snapshot, 0); err == nil {
		t.Fatal("restore sanitized and accepted malformed trailing observations")
	} else if strings.Contains(err.Error(), "trailing") {
		t.Logf("restore failed closed at strict decode: %v", err)
	}
	var tasks, restoredObservations int
	if err := d.QueryRow(`SELECT count(*) FROM tasks WHERE id=$1 AND deleted_at IS NULL`, task.ID).Scan(&tasks); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM recon_observations WHERE task_id=$1`, task.ID).Scan(&restoredObservations); err != nil {
		t.Fatal(err)
	}
	if tasks != 0 || restoredObservations != 0 {
		t.Fatalf("malformed restore partially committed tasks=%d observations=%d", tasks, restoredObservations)
	}
}
