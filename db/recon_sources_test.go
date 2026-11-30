package db

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"
)

func openReconTestDB(t *testing.T) *DB {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("open isolated recon test database: %v", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	return d
}

func reconObservationByCanonical(t *testing.T, store *ReconStore, taskID *int64, canonical string) Observation {
	t.Helper()
	rows, err := store.ListObservations(taskID, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range rows {
		if row.Canonical == canonical {
			return row
		}
	}
	t.Fatalf("observation %q not found", canonical)
	return Observation{}
}

func TestReconRunLifecycleAndNullableTask(t *testing.T) {
	d := openReconTestDB(t)
	store := d.Recon()
	global, err := store.Start(ReconRun{
		Source: "wayback", Target: "global.example", Cursor: map[string]any{"page": "one"},
		Counts: map[string]any{"accepted": float64(0)},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM recon_source_runs WHERE id=$1`, global.ID) })
	if global.ID == 0 || global.TaskID != nil || global.Status != "running" || global.StartedAt == nil || global.FinishedAt != nil {
		t.Fatalf("invalid global run: %+v", global)
	}
	if global.CreatedAt.IsZero() || global.UpdatedAt.IsZero() || global.Cursor["page"] != "one" || global.Counts["accepted"] != float64(0) {
		t.Fatalf("run timestamps or JSON state were not retained: %+v", global)
	}

	current, err := store.Current(nil, "wayback", "global.example")
	if err != nil || current == nil || current.ID != global.ID {
		t.Fatalf("resume current global run: run=%+v err=%v", current, err)
	}
	if _, err := store.Start(ReconRun{Source: "wayback", Target: "global.example"}); err == nil {
		t.Fatal("a second active run for the same global source tuple was accepted")
	}

	task, err := d.CreateTask("recon run task", "resume task run", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	taskRun, err := store.Start(ReconRun{TaskID: &task.ID, Source: "wayback", Target: "global.example"})
	if err != nil {
		t.Fatal(err)
	}
	if taskRun.TaskID == nil || *taskRun.TaskID != task.ID {
		t.Fatalf("task id was not retained: %+v", taskRun)
	}
	if unchanged, err := store.Current(nil, "wayback", "global.example"); err != nil || unchanged == nil || unchanged.ID != global.ID {
		t.Fatalf("task run replaced the global run identity: run=%+v err=%v", unchanged, err)
	}

	if err := store.CommitBatch(taskRun.ID, nil, map[string]any{"page": "next"}, map[string]any{"accepted": float64(3)}); err != nil {
		t.Fatal(err)
	}
	current, err = store.Current(&task.ID, "wayback", "global.example")
	if err != nil || current == nil || current.ID != taskRun.ID || current.Cursor["page"] != "next" || current.Counts["accepted"] != float64(3) {
		t.Fatalf("committed cursor did not round trip: run=%+v err=%v", current, err)
	}

	finishedAt := time.Now().UTC()
	global.Status = "failed"
	global.LastError = "upstream rate limited"
	global.FinishedAt = &finishedAt
	if err := store.Finish(global); err != nil {
		t.Fatal(err)
	}
	current, err = store.Current(nil, "wayback", "global.example")
	if err != nil || current == nil || current.Status != "failed" || current.LastError != "upstream rate limited" || current.FinishedAt == nil {
		t.Fatalf("finished run state was not retained: run=%+v err=%v", current, err)
	}
	next, err := store.Start(ReconRun{Source: "wayback", Target: "global.example"})
	if err != nil {
		t.Fatalf("finished runs must not block a new invocation: %v", err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM recon_source_runs WHERE id=$1`, next.ID) })
}

func TestReconObservationUpsertDeduplicatesEvidenceAndSources(t *testing.T) {
	d := openReconTestDB(t)
	store := d.Recon()
	firstSeen := time.Date(2026, 11, 18, 10, 0, 0, 0, time.UTC)
	lastSeen := firstSeen.Add(time.Hour)
	canonical := "https://global.example/unknown-method"
	first := Observation{
		Kind: "endpoint", Canonical: canonical, Method: "", Attributes: map[string]any{"scheme": "https"},
		Sources: []map[string]any{{"source": "wayback", "digest": "abc"}}, FirstSeen: firstSeen, LastSeen: firstSeen,
	}
	created, err := store.Upsert(first)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM recon_observations WHERE id=$1`, created.ID) })
	if created.ID == 0 || created.TaskID != nil || created.Method != "" || created.SeenCount != 1 || !created.FirstSeen.Equal(firstSeen) {
		t.Fatalf("invalid global observation: %+v", created)
	}

	replayed, err := store.Upsert(first)
	if err != nil {
		t.Fatal(err)
	}
	if replayed.ID != created.ID || replayed.SeenCount != 1 || len(replayed.Sources) != 1 {
		t.Fatalf("same-source replay inflated or duplicated evidence: %+v", replayed)
	}

	reconfirmed := first
	reconfirmed.Attributes = map[string]any{"status": "200"}
	reconfirmed.Sources = []map[string]any{
		{"source": "wayback", "digest": "abc"},
		{"source": "commoncrawl", "digest": "def"},
	}
	reconfirmed.LastSeen = lastSeen
	updated, err := store.Upsert(reconfirmed)
	if err != nil {
		t.Fatal(err)
	}
	wantSources := []map[string]any{
		{"source": "wayback", "digest": "abc"},
		{"source": "commoncrawl", "digest": "def"},
	}
	if updated.ID != created.ID || updated.SeenCount != 2 || !reflect.DeepEqual(updated.Sources, wantSources) {
		t.Fatalf("additive source merge mismatch: %+v", updated)
	}
	if updated.Attributes["scheme"] != "https" || updated.Attributes["status"] != "200" || !updated.FirstSeen.Equal(firstSeen) || !updated.LastSeen.Equal(lastSeen) {
		t.Fatalf("additive attributes/timestamps mismatch: %+v", updated)
	}

	stale := reconfirmed
	stale.Sources = []map[string]any{{"source": "wayback", "digest": "abc"}}
	stale.LastSeen = firstSeen
	staleAfterReplay, err := store.Upsert(stale)
	if err != nil {
		t.Fatal(err)
	}
	if staleAfterReplay.SeenCount != 2 || len(staleAfterReplay.Sources) != 2 || !staleAfterReplay.LastSeen.Equal(lastSeen) {
		t.Fatalf("stale replay regressed retained evidence: %+v", staleAfterReplay)
	}
}

func TestReconCommitBatchIsAtomicAndReplaySafe(t *testing.T) {
	d := openReconTestDB(t)
	task, err := d.CreateTask("recon atomic batch", "atomically retain observations", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	store := d.Recon()
	run, err := store.Start(ReconRun{TaskID: &task.ID, Source: "wayback", Target: "batch.example", Cursor: map[string]any{"page": "start"}, Counts: map[string]any{"accepted": float64(0)}})
	if err != nil {
		t.Fatal(err)
	}

	base := Observation{
		TaskID: &task.ID, Kind: "endpoint", Canonical: "https://batch.example/first", Method: "",
		Attributes: map[string]any{"status": "200"}, Sources: []map[string]any{{"source": "wayback", "page": "one"}},
	}
	created, err := store.Upsert(base)
	if err != nil {
		t.Fatal(err)
	}
	batchExisting := base
	batchExisting.Sources = []map[string]any{{"source": "commoncrawl", "page": "one"}}
	batchExisting.Attributes = map[string]any{"mime": "text/html"}
	second := Observation{
		TaskID: &task.ID, Kind: "endpoint", Canonical: "https://batch.example/second", Method: "GET",
		Sources: []map[string]any{{"source": "wayback", "page": "two"}},
	}
	batch := []Observation{batchExisting, second}
	if err := store.CommitBatch(run.ID, batch, map[string]any{"page": "two"}, map[string]any{"accepted": float64(2)}); err != nil {
		t.Fatal(err)
	}
	if err := store.CommitBatch(run.ID, batch, map[string]any{"page": "two"}, map[string]any{"accepted": float64(2)}); err != nil {
		t.Fatalf("committed page replay failed: %v", err)
	}
	rows, err := store.ListObservations(&task.ID, "endpoint")
	if err != nil || len(rows) != 2 {
		t.Fatalf("batch observations=%+v err=%v", rows, err)
	}
	for _, row := range rows {
		if row.ID == created.ID && row.SeenCount != 2 {
			t.Fatalf("replayed existing observation count=%d, want 2", row.SeenCount)
		}
		if row.Canonical == second.Canonical && row.SeenCount != 1 {
			t.Fatalf("replayed new observation count=%d, want 1", row.SeenCount)
		}
	}

	secretCandidate := "https://batch.example/private?token=never-echo-this-candidate"
	rollbackExisting := reconObservationByCanonical(t, store, &task.ID, base.Canonical)
	rollbackExisting.Sources = []map[string]any{{"source": "runtime", "request": "later"}}
	invalid := Observation{TaskID: &task.ID, Kind: "endpoint", Canonical: secretCandidate, Sources: []map[string]any{nil}}
	third := Observation{
		TaskID: &task.ID, Kind: "endpoint", Canonical: "https://batch.example/third",
		Sources: []map[string]any{{"source": "wayback", "page": "three"}},
	}
	err = store.CommitBatch(run.ID, []Observation{rollbackExisting, third, invalid}, map[string]any{"page": "must-not-commit"}, map[string]any{"accepted": float64(99)})
	if err == nil {
		t.Fatal("batch with an incomplete observation was committed")
	}
	if strings.Contains(err.Error(), secretCandidate) {
		t.Fatalf("store error leaked candidate content: %v", err)
	}
	afterRollback := reconObservationByCanonical(t, store, &task.ID, base.Canonical)
	if afterRollback.SeenCount != 2 || len(afterRollback.Sources) != 2 {
		t.Fatalf("invalid batch partially updated retained evidence: %+v", afterRollback)
	}
	rows, err = store.ListObservations(&task.ID, "endpoint")
	if err != nil || len(rows) != 2 {
		t.Fatalf("invalid batch retained partial rows: rows=%+v err=%v", rows, err)
	}
	current, err := store.Current(&task.ID, run.Source, run.Target)
	if err != nil || current == nil || current.Cursor["page"] != "two" || current.Counts["accepted"] != float64(2) {
		t.Fatalf("invalid batch moved cursor/counts: run=%+v err=%v", current, err)
	}
}

func TestReconPromotedAssetLinkage(t *testing.T) {
	d := openReconTestDB(t)
	store := d.Recon()
	obs, err := store.Upsert(Observation{Kind: "endpoint", Canonical: "https://promote.example/known", Method: "GET"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM recon_observations WHERE id=$1`, obs.ID) })
	assetID, err := d.Assets().UpsertRootDomain(UpsertRootDomainReq{Domain: "promote.example"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Assets().DeleteByIDs([]int64{assetID}) })
	if err := store.LinkPromotedAsset(obs.ID, assetID); err != nil {
		t.Fatal(err)
	}
	linked := reconObservationByCanonical(t, store, nil, obs.Canonical)
	if linked.PromotedAssetID == nil || *linked.PromotedAssetID != assetID {
		t.Fatalf("promoted asset link=%v, want %d", linked.PromotedAssetID, assetID)
	}
	if err := store.LinkPromotedAsset(obs.ID, -1); err == nil {
		t.Fatal("link to an invalid asset id succeeded")
	}
}

func TestReconArchiveRestoreRemapsPromotedAssetAndScopesRows(t *testing.T) {
	d := openReconTestDB(t)
	task, err := d.CreateTask("recon archive task", "retain and remap recon evidence", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	assetID, err := d.Assets().UpsertRootDomain(UpsertRootDomainReq{Domain: fmt.Sprintf("archive-recon-%d.example", task.ID), TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Assets().DeleteByIDs([]int64{assetID}) })
	store := d.Recon()
	run, err := store.Start(ReconRun{TaskID: &task.ID, Source: "wayback", Target: "archive.example", Cursor: map[string]any{"page": "done"}, Counts: map[string]any{"accepted": float64(1)}})
	if err != nil {
		t.Fatal(err)
	}
	obs, err := store.Upsert(Observation{
		TaskID: &task.ID, Kind: "endpoint", Canonical: "https://archive.example/proven", Method: "POST",
		Attributes: map[string]any{"evidence": "retained"}, Sources: []map[string]any{{"source": "wayback", "digest": "archive"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.LinkPromotedAsset(obs.ID, assetID); err != nil {
		t.Fatal(err)
	}
	globalRun, err := store.Start(ReconRun{Source: "wayback", Target: "archive.example"})
	if err != nil {
		t.Fatal(err)
	}
	globalObs, err := store.Upsert(Observation{Kind: "endpoint", Canonical: "https://global-only.example/", Method: ""})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM recon_source_runs WHERE id=$1`, globalRun.ID)
		_, _ = d.Exec(`DELETE FROM recon_observations WHERE id=$1`, globalObs.ID)
	})
	if err := d.SetPaused(task.ID, true); err != nil {
		t.Fatal(err)
	}
	archive, err := d.QueueTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	claimed, err := d.ClaimTaskArchiveJob(t.Context())
	if err != nil || claimed == nil || claimed.ID != archive.ID {
		t.Fatalf("claim recon archive=%+v err=%v", claimed, err)
	}
	snapshot, err := d.SnapshotTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.DataCounts["recon_source_runs"] != 1 || snapshot.DataCounts["recon_observations"] != 1 || rawRowCount(snapshot.Tables["recon_source_runs"]) != 1 || rawRowCount(snapshot.Tables["recon_observations"]) != 1 {
		t.Fatalf("task-scoped recon snapshot counts=%v", snapshot.DataCounts)
	}
	var archivedRuns []map[string]any
	if err := json.Unmarshal(snapshot.Tables["recon_source_runs"], &archivedRuns); err != nil || len(archivedRuns) != 1 || archivedRuns[0]["id"] != float64(run.ID) {
		t.Fatalf("archive included wrong recon runs: rows=%v err=%v", archivedRuns, err)
	}
	if err := d.CompleteTaskArchive(archive.ID, snapshot, "/tmp/recon-task.tar.zst", "abc", 100, 50); err != nil {
		t.Fatal(err)
	}
	var hotRuns, hotObs, globals int
	if err := d.QueryRow(`SELECT (SELECT count(*) FROM recon_source_runs WHERE task_id=$1),(SELECT count(*) FROM recon_observations WHERE task_id=$1),(SELECT count(*) FROM recon_observations WHERE id=$2)`, task.ID, globalObs.ID).Scan(&hotRuns, &hotObs, &globals); err != nil {
		t.Fatal(err)
	}
	if hotRuns != 0 || hotObs != 0 || globals != 1 {
		t.Fatalf("archive compaction left task runs=%d observations=%d globals=%d", hotRuns, hotObs, globals)
	}

	var collisionID int64
	if err := d.QueryRow(`INSERT INTO assets(id,type,domain,task_ids) VALUES($1,'root_domain',$2,'{}') RETURNING id`, assetID, fmt.Sprintf("archive-id-collision-%d.example", task.ID)).Scan(&collisionID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Assets().DeleteByIDs([]int64{collisionID}) })
	if _, err := d.QueueTaskArchiveRestore(archive.ID); err != nil {
		t.Fatal(err)
	}
	claimed, err = d.ClaimTaskArchiveJob(t.Context())
	if err != nil || claimed == nil || claimed.State != Restoring {
		t.Fatalf("claim recon restore=%+v err=%v", claimed, err)
	}
	warnings, err := d.RestoreTaskArchive(archive.ID, snapshot, 0)
	if err != nil {
		t.Fatalf("restore recon archive: %v (warnings=%v)", err, warnings)
	}
	restored := reconObservationByCanonical(t, store, &task.ID, obs.Canonical)
	if restored.PromotedAssetID == nil || *restored.PromotedAssetID == assetID {
		t.Fatalf("promoted asset id was not remapped: observation=%+v old=%d", restored, assetID)
	}
	var restoredRunCount, restoredAssetCount int
	if err := d.QueryRow(`SELECT count(*) FROM recon_source_runs WHERE id=$1 AND task_id=$2 AND cursor->>'page'='done'`, run.ID, task.ID).Scan(&restoredRunCount); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM assets WHERE id=$1 AND domain=$2`, *restored.PromotedAssetID, fmt.Sprintf("archive-recon-%d.example", task.ID)).Scan(&restoredAssetCount); err != nil {
		t.Fatal(err)
	}
	if restoredRunCount != 1 || restoredAssetCount != 1 {
		t.Fatalf("restored recon rows/assets: runs=%d assets=%d", restoredRunCount, restoredAssetCount)
	}
	if globals := func() int {
		var count int
		if err := d.QueryRow(`SELECT count(*) FROM recon_observations WHERE id=$1`, globalObs.ID).Scan(&count); err != nil {
			t.Fatal(err)
		}
		return count
	}(); globals != 1 {
		t.Fatal("archive restore changed global observations")
	}
	if err := d.CompleteTaskArchiveRestore(archive.ID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Assets().DeleteByIDs([]int64{*restored.PromotedAssetID}) })
}

func TestReconHardDeleteCascadePreservesGlobalRows(t *testing.T) {
	d := openReconTestDB(t)
	task, err := d.CreateTask("recon delete task", "cascade recon rows only", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	store := d.Recon()
	if _, err := store.Start(ReconRun{TaskID: &task.ID, Source: "commoncrawl", Target: "delete.example"}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Upsert(Observation{TaskID: &task.ID, Kind: "endpoint", Canonical: "https://delete.example/task"}); err != nil {
		t.Fatal(err)
	}
	globalRun, err := store.Start(ReconRun{Source: "commoncrawl", Target: "delete.example"})
	if err != nil {
		t.Fatal(err)
	}
	globalObs, err := store.Upsert(Observation{Kind: "endpoint", Canonical: "https://delete.example/global"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM recon_source_runs WHERE id=$1`, globalRun.ID)
		_, _ = d.Exec(`DELETE FROM recon_observations WHERE id=$1`, globalObs.ID)
		_ = d.DeleteTask(task.ID)
	})
	if err := d.DeleteTask(task.ID); err != nil {
		t.Fatal(err)
	}
	var taskRows, globalRows int
	if err := d.QueryRow(`SELECT
 (SELECT count(*) FROM recon_source_runs WHERE task_id=$1)+(SELECT count(*) FROM recon_observations WHERE task_id=$1),
 (SELECT count(*) FROM recon_source_runs WHERE id=$2)+(SELECT count(*) FROM recon_observations WHERE id=$3)`, task.ID, globalRun.ID, globalObs.ID).Scan(&taskRows, &globalRows); err != nil {
		t.Fatal(err)
	}
	if taskRows != 0 || globalRows != 2 {
		t.Fatalf("hard delete left task rows=%d global rows=%d", taskRows, globalRows)
	}
}

func TestReconFinishPreservesCommittedCheckpoint(t *testing.T) {
	d := openReconTestDB(t)
	store := d.Recon()
	run, err := store.Start(ReconRun{
		Source: "wayback", Target: "stale-finish.example",
		Cursor: map[string]any{"page": "start"}, Counts: map[string]any{"accepted": float64(0)},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM recon_source_runs WHERE id=$1`, run.ID) })
	if err := store.CommitBatch(run.ID, nil, map[string]any{"page": "committed"}, map[string]any{"accepted": float64(7)}); err != nil {
		t.Fatal(err)
	}

	// Finish receives the original Start value, whose checkpoint is now stale.
	run.Status = "done"
	if err := store.Finish(run); err != nil {
		t.Fatal(err)
	}
	current, err := store.Current(nil, run.Source, run.Target)
	if err != nil || current == nil {
		t.Fatalf("read finished run: run=%+v err=%v", current, err)
	}
	if current.Status != "done" || current.Cursor["page"] != "committed" || current.Counts["accepted"] != float64(7) {
		t.Fatalf("stale Finish regressed the committed checkpoint: %+v", current)
	}
}

func TestReconCommitBatchRejectsFinishedRun(t *testing.T) {
	d := openReconTestDB(t)
	task, err := d.CreateTask("recon finished batch", "reject late checkpoint", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	store := d.Recon()
	run, err := store.Start(ReconRun{TaskID: &task.ID, Source: "wayback", Target: "finished.example"})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.CommitBatch(run.ID, nil, map[string]any{"page": "committed"}, map[string]any{"accepted": float64(4)}); err != nil {
		t.Fatal(err)
	}
	run.Status = "done"
	if err := store.Finish(run); err != nil {
		t.Fatal(err)
	}
	late := Observation{TaskID: &task.ID, Kind: "endpoint", Canonical: "https://finished.example/late"}
	if err := store.CommitBatch(run.ID, []Observation{late}, map[string]any{"page": "late"}, map[string]any{"accepted": float64(99)}); err == nil {
		t.Fatal("a finished run accepted another page and checkpoint")
	}
	rows, err := store.ListObservations(&task.ID, "")
	if err != nil || len(rows) != 0 {
		t.Fatalf("late page wrote observations: rows=%+v err=%v", rows, err)
	}
	current, err := store.Current(&task.ID, run.Source, run.Target)
	if err != nil || current == nil || current.Cursor["page"] != "committed" || current.Counts["accepted"] != float64(4) {
		t.Fatalf("late page changed checkpoint: run=%+v err=%v", current, err)
	}
}

func TestReconDeletePreservesExternallyLinkedPromotedAssets(t *testing.T) {
	d := openReconTestDB(t)
	owner, err := d.CreateTask("recon linked asset owner", "preserve externally linked assets", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	other, err := d.CreateTask("recon linked asset observer", "retain observation reference", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = d.DeleteTask(owner.ID)
		_ = d.DeleteTask(other.ID)
	})
	store := d.Recon()
	assetIDs := map[string]int64{}
	for _, label := range []string{"exclusive", "other", "global"} {
		assetID, err := d.Assets().UpsertRootDomain(UpsertRootDomainReq{
			Domain: fmt.Sprintf("delete-linked-%s-%d.example", label, owner.ID), TaskID: owner.ID,
		})
		if err != nil {
			t.Fatal(err)
		}
		assetIDs[label] = assetID
	}
	t.Cleanup(func() {
		_, _ = d.Assets().DeleteByIDs([]int64{assetIDs["exclusive"], assetIDs["other"], assetIDs["global"]})
	})
	own, err := store.Upsert(Observation{TaskID: &owner.ID, Kind: "endpoint", Canonical: fmt.Sprintf("https://delete-owned-%d.example/", owner.ID)})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.LinkPromotedAsset(own.ID, assetIDs["exclusive"]); err != nil {
		t.Fatal(err)
	}
	external, err := store.Upsert(Observation{TaskID: &other.ID, Kind: "endpoint", Canonical: fmt.Sprintf("https://delete-other-%d.example/", owner.ID)})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.LinkPromotedAsset(external.ID, assetIDs["other"]); err != nil {
		t.Fatal(err)
	}
	global, err := store.Upsert(Observation{Kind: "endpoint", Canonical: fmt.Sprintf("https://delete-global-%d.example/", owner.ID)})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.LinkPromotedAsset(global.ID, assetIDs["global"]); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM recon_observations WHERE id=$1`, global.ID) })

	deletableBefore, err := d.Assets().HostsForTaskDeletion(owner.ID, owner.ExplorationID)
	if err != nil {
		t.Fatal(err)
	}
	prepareCalled := false
	result, err := d.DeleteTaskCascadePrepared(owner.ID, true, false, false, func(plan TaskDeletePreparation) error {
		prepareCalled = true
		if !reflect.DeepEqual(plan.TrafficHosts, deletableBefore) {
			t.Fatalf("transaction host set differs from read-side check: tx=%v read=%v", plan.TrafficHosts, deletableBefore)
		}
		return nil
	})
	if err != nil || !prepareCalled {
		t.Fatalf("coordinated hard delete: result=%+v prepare=%v err=%v", result, prepareCalled, err)
	}
	if result.AssetsDeleted != 1 {
		t.Fatalf("hard delete removed %d assets, want only the exclusive asset", result.AssetsDeleted)
	}
	for _, label := range []string{"other", "global"} {
		var remaining, linked int
		if err := d.QueryRow(`SELECT count(*) FROM assets WHERE id=$1`, assetIDs[label]).Scan(&remaining); err != nil {
			t.Fatal(err)
		}
		if err := d.QueryRow(`SELECT count(*) FROM recon_observations WHERE promoted_asset_id=$1`, assetIDs[label]).Scan(&linked); err != nil {
			t.Fatal(err)
		}
		if remaining != 1 || linked != 1 {
			t.Fatalf("%s-linked asset/link did not survive: asset=%d links=%d", label, remaining, linked)
		}
	}
	for _, host := range deletableBefore {
		if host == fmt.Sprintf("delete-linked-other-%d.example", owner.ID) || host == fmt.Sprintf("delete-linked-global-%d.example", owner.ID) {
			t.Fatalf("externally linked host was selected for traffic deletion: %v", deletableBefore)
		}
	}
	var exclusiveRemaining int
	if err := d.QueryRow(`SELECT count(*) FROM assets WHERE id=$1`, assetIDs["exclusive"]).Scan(&exclusiveRemaining); err != nil {
		t.Fatal(err)
	}
	if exclusiveRemaining != 0 {
		t.Fatal("asset referenced only by the deleted task was not reclaimed")
	}
}

func snapshotReconArchiveForReview(t *testing.T, d *DB, taskID int64) (*TaskArchive, *TaskArchiveSnapshot) {
	t.Helper()
	if err := d.SetPaused(taskID, true); err != nil {
		t.Fatal(err)
	}
	archive, err := d.QueueTaskArchive(taskID)
	if err != nil {
		t.Fatal(err)
	}
	claimed, err := d.ClaimTaskArchiveJob(t.Context())
	if err != nil || claimed == nil || claimed.ID != archive.ID {
		t.Fatalf("claim archive for review fixture: archive=%+v err=%v", claimed, err)
	}
	snapshot, err := d.SnapshotTaskArchive(taskID)
	if err != nil {
		t.Fatal(err)
	}
	return archive, snapshot
}

func TestReconArchiveCompactionPreservesExternallyLinkedAssets(t *testing.T) {
	d := openReconTestDB(t)
	owner, err := d.CreateTask("recon archive asset owner", "retain foreign recon links", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	other, err := d.CreateTask("recon archive asset observer", "retain foreign recon link", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = d.DeleteTask(owner.ID)
		_ = d.DeleteTask(other.ID)
	})
	assetIDs := map[string]int64{}
	for _, label := range []string{"exclusive", "other", "global"} {
		assetID, err := d.Assets().UpsertRootDomain(UpsertRootDomainReq{
			Domain: fmt.Sprintf("archive-linked-%s-%d.example", label, owner.ID), TaskID: owner.ID,
		})
		if err != nil {
			t.Fatal(err)
		}
		assetIDs[label] = assetID
	}
	t.Cleanup(func() {
		_, _ = d.Assets().DeleteByIDs([]int64{assetIDs["exclusive"], assetIDs["other"], assetIDs["global"]})
	})
	store := d.Recon()
	external, err := store.Upsert(Observation{TaskID: &other.ID, Kind: "endpoint", Canonical: fmt.Sprintf("https://archive-other-%d.example/", owner.ID)})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.LinkPromotedAsset(external.ID, assetIDs["other"]); err != nil {
		t.Fatal(err)
	}
	global, err := store.Upsert(Observation{Kind: "endpoint", Canonical: fmt.Sprintf("https://archive-global-%d.example/", owner.ID)})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.LinkPromotedAsset(global.ID, assetIDs["global"]); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM recon_observations WHERE id=$1`, global.ID) })

	archive, snapshot := snapshotReconArchiveForReview(t, d, owner.ID)
	if !reflect.DeepEqual(snapshot.ExclusiveAssetIDs, []int64{assetIDs["exclusive"]}) {
		t.Fatalf("archive exclusive assets=%v, want only %d", snapshot.ExclusiveAssetIDs, assetIDs["exclusive"])
	}
	if err := d.CompleteTaskArchive(archive.ID, snapshot, "/tmp/recon-linked-assets.tar.zst", "abc", 100, 50); err != nil {
		t.Fatal(err)
	}
	for _, label := range []string{"other", "global"} {
		var remaining, linked, stillOwned int
		if err := d.QueryRow(`SELECT count(*) FROM assets WHERE id=$1`, assetIDs[label]).Scan(&remaining); err != nil {
			t.Fatal(err)
		}
		if err := d.QueryRow(`SELECT count(*) FROM recon_observations WHERE promoted_asset_id=$1`, assetIDs[label]).Scan(&linked); err != nil {
			t.Fatal(err)
		}
		if err := d.QueryRow(`SELECT count(*) FROM assets WHERE id=$1 AND $2=ANY(task_ids)`, assetIDs[label], owner.ID).Scan(&stillOwned); err != nil {
			t.Fatal(err)
		}
		if remaining != 1 || linked != 1 || stillOwned != 0 {
			t.Fatalf("archive %s-linked preservation: asset=%d links=%d owner references=%d", label, remaining, linked, stillOwned)
		}
	}
	var exclusiveRemaining int
	if err := d.QueryRow(`SELECT count(*) FROM assets WHERE id=$1`, assetIDs["exclusive"]).Scan(&exclusiveRemaining); err != nil {
		t.Fatal(err)
	}
	if exclusiveRemaining != 0 {
		t.Fatal("archive compaction did not reclaim the exclusive asset")
	}
}

func TestReconArchiveRowsDistinguishMissingEmptyAndMalformed(t *testing.T) {
	for _, raw := range []json.RawMessage{nil, json.RawMessage(""), json.RawMessage(`[]`), json.RawMessage("  \n")} {
		if err := insertArchiveRows(nil, "recon_source_runs", raw); err != nil {
			t.Fatalf("missing/empty legacy runs %q returned %v", raw, err)
		}
	}
	for _, raw := range []json.RawMessage{json.RawMessage(`{"id":`), json.RawMessage(`null`), json.RawMessage(`[] trailing`)} {
		if rawRowCount(raw) >= 0 {
			t.Fatalf("malformed present rows %q looked empty or valid", raw)
		}
		if err := insertArchiveRows(nil, "recon_source_runs", raw); err == nil {
			t.Fatalf("malformed present runs %q were accepted", raw)
		}
	}
}

func TestReconArchiveRestoreRollsBackMalformedRunRows(t *testing.T) {
	d := openReconTestDB(t)
	task, err := d.CreateTask("recon malformed archive", "fail closed without partial restore", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	run, err := d.Recon().Start(ReconRun{TaskID: &task.ID, Source: "wayback", Target: "malformed.example"})
	if err != nil {
		t.Fatal(err)
	}
	archive, snapshot := snapshotReconArchiveForReview(t, d, task.ID)
	if snapshot.DataCounts["recon_source_runs"] != 1 {
		t.Fatalf("archive should start with one valid run: %v", snapshot.DataCounts)
	}
	if err := d.CompleteTaskArchive(archive.ID, snapshot, "/tmp/recon-malformed.tar.zst", "abc", 100, 50); err != nil {
		t.Fatal(err)
	}
	snapshot.Tables["recon_source_runs"] = json.RawMessage(`[{"id":`)
	if _, err := d.QueueTaskArchiveRestore(archive.ID); err != nil {
		t.Fatal(err)
	}
	claimed, err := d.ClaimTaskArchiveJob(t.Context())
	if err != nil || claimed == nil || claimed.State != Restoring {
		t.Fatalf("claim malformed restore: archive=%+v err=%v", claimed, err)
	}
	if _, err := d.RestoreTaskArchive(archive.ID, snapshot, 0); err == nil {
		t.Fatal("present malformed recon_source_runs were silently restored or skipped")
	} else if !strings.Contains(err.Error(), "recon_source_runs") {
		t.Fatalf("malformed row error omitted its table name: %v", err)
	}
	var archived, nodes, runs int
	if err := d.QueryRow(`SELECT count(*) FROM tasks WHERE id=$1 AND archived_at IS NOT NULL AND deleted_at IS NOT NULL`, task.ID).Scan(&archived); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1`, task.ExplorationID).Scan(&nodes); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM recon_source_runs WHERE id=$1`, run.ID).Scan(&runs); err != nil {
		t.Fatal(err)
	}
	if archived != 1 || nodes != 0 || runs != 0 {
		t.Fatalf("malformed restore partially committed: archived=%d nodes=%d runs=%d", archived, nodes, runs)
	}
}

func TestReconArchiveRestoreAllowsBlankObservations(t *testing.T) {
	d := openReconTestDB(t)
	task, err := d.CreateTask("recon blank observations archive", "restore a legacy blank table", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	archive, snapshot := snapshotReconArchiveForReview(t, d, task.ID)
	if err := d.CompleteTaskArchive(archive.ID, snapshot, "/tmp/recon-blank-observations.tar.zst", "abc", 100, 50); err != nil {
		t.Fatal(err)
	}
	snapshot.Tables["recon_observations"] = json.RawMessage(" \n\t ")
	if _, err := d.QueueTaskArchiveRestore(archive.ID); err != nil {
		t.Fatal(err)
	}
	claimed, err := d.ClaimTaskArchiveJob(t.Context())
	if err != nil || claimed == nil || claimed.State != Restoring {
		t.Fatalf("claim blank-observation restore: archive=%+v err=%v", claimed, err)
	}
	if _, err := d.RestoreTaskArchive(archive.ID, snapshot, 0); err != nil {
		t.Fatalf("blank legacy observations failed the real restore transaction: %v", err)
	}
	rows, err := d.Recon().ListObservations(&task.ID, "")
	if err != nil || len(rows) != 0 {
		t.Fatalf("blank legacy observations produced rows: rows=%+v err=%v", rows, err)
	}
	live, err := d.GetTask(task.ID)
	if err != nil || live == nil {
		t.Fatalf("blank-observation restore did not make task live: task=%+v err=%v", live, err)
	}
	if err := d.CompleteTaskArchiveRestore(archive.ID); err != nil {
		t.Fatal(err)
	}
}
