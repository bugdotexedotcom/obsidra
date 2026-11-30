package server

import (
	"os"
	"path/filepath"
	"testing"
)

// Review findings p2-js-07 and wiring-04: the protected subtree holds a task's
// captured JavaScript bodies, browser profiles (cookies and storage state),
// downloads and screenshots. It lives under data/protected/tasks/<id>, not under
// data/tasks/<id>, so neither task delete nor task archive touched it: "delete the
// task and its files" left every credential-bearing artifact on disk, and an
// archive restored a task whose evidence pointers referenced files nobody saved.

// seedTaskArtifacts writes one file in each directory a task owns and returns the
// paths, so a test can assert which of them survive.
func seedTaskArtifacts(t *testing.T, dataDir, taskID string) []string {
	t.Helper()
	dirs := []string{
		filepath.Join(dataDir, "tasks", taskID),
		filepath.Join(dataDir, "protected", "tasks", taskID, "js"),
		filepath.Join(dataDir, "protected", "tasks", taskID, "browser"),
	}
	paths := make([]string, 0, len(dirs))
	for i, dir := range dirs {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
		path := filepath.Join(dir, "artifact.txt")
		if err := os.WriteFile(path, []byte("evidence"), 0o600); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
		paths = append(paths, path)
		_ = i
	}
	return paths
}

func TestDeleteTaskFilesRemovesTheProtectedSubtree(t *testing.T) {
	dataDir := t.TempDir()
	const taskID = "4242"
	paths := seedTaskArtifacts(t, dataDir, taskID)

	deleted, err := deleteTaskFiles(dataDir, taskID, 99)
	if err != nil {
		t.Fatalf("delete task files: %v", err)
	}
	if !deleted {
		t.Fatal("deleteTaskFiles reported nothing deleted")
	}
	for _, path := range paths {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Fatalf("an artifact survived the delete: %s (err=%v)", path, err)
		}
	}
	// The parent of the protected task dir may remain, but it must be empty of this
	// task's content.
	remaining := filepath.Join(dataDir, "protected", "tasks", taskID)
	if entries, err := os.ReadDir(remaining); err == nil && len(entries) > 0 {
		t.Fatalf("the protected task directory still holds %d entries", len(entries))
	}
}

// The archive staging plan must include the protected subtree, otherwise a restore
// brings back a task with dangling evidence.
func TestArchiveStageIncludesTheProtectedSubtree(t *testing.T) {
	dataDir := t.TempDir()
	const taskID = "4343"
	paths := seedTaskArtifacts(t, dataDir, taskID)

	stage, err := stageTaskArchiveFiles(dataDir, 1, taskID, 99)
	if err != nil {
		t.Fatalf("stage archive files: %v", err)
	}
	if stage == nil {
		t.Skip("archive staging is unavailable in this configuration")
	}
	// Every artifact must have been MOVED into the archive payload: the source is
	// gone and a copy exists under files/.
	for _, path := range paths {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Fatalf("archive staging left the source in place: %s", path)
		}
	}
	protectedCopy := filepath.Join(stage.payload, "files", "protected", "tasks", taskID, "js", "artifact.txt")
	if _, err := os.Stat(protectedCopy); err != nil {
		t.Fatalf("the protected subtree was not archived: %v", err)
	}
	if err := stage.rollback(); err != nil {
		t.Fatalf("rollback: %v", err)
	}
}
