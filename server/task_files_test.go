package server

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func taskFilesServer(t *testing.T) (*Server, string, func(string, string) *httptest.ResponseRecorder) {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { m.Close() })
	task, err := m.CreateTask("file browser", "read files", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	tid, _ := strconv.ParseInt(task.ID, 10, 64)
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM task_archives WHERE task_id=$1`, tid)
		_, _ = m.DeleteTask(task.ID, DeleteTaskOptions{DeleteFiles: true})
	})
	dir := filepath.Join(m.dir, "tasks", task.ID, "reports")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "finding.md"), []byte("# finding\nproof"), 0o644); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "secret.txt")
	if err := os.WriteFile(outside, []byte("do not serve"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(m.dir, "tasks", task.ID, "leak.txt")); err != nil {
		t.Fatal(err)
	}
	s := &Server{m: m, jwtKey: []byte("task-files-test-key")}
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	request := func(method, path string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, nil)
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		return w
	}
	return s, task.ID, request
}

// TestTaskFilesListAndDownload: a task's work tree is browsable and downloadable
// through the API, which is what a reviewer needs after a run.
func TestTaskFilesListAndDownload(t *testing.T) {
	_, taskID, request := taskFilesServer(t)
	base := "/api/tasks/" + taskID + "/files"
	w := request("GET", base+"?path=reports")
	if w.Code != 200 {
		t.Fatalf("list = %d, body %s", w.Code, w.Body.String())
	}
	var listing struct {
		Entries []struct {
			Name string `json:"name"`
			Dir  bool   `json:"dir"`
		} `json:"entries"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &listing); err != nil {
		t.Fatalf("decode: %v (%s)", err, w.Body.String())
	}
	found := false
	for _, e := range listing.Entries {
		if e.Name == "finding.md" && !e.Dir {
			found = true
		}
	}
	if !found {
		t.Fatalf("listing does not contain the file: %+v", listing)
	}

	w = request("GET", base+"/download?path=reports/finding.md")
	if w.Code != 200 {
		t.Fatalf("download = %d, body %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "proof") {
		t.Fatalf("download body = %q", w.Body.String())
	}
	if !strings.Contains(w.Header().Get("Content-Disposition"), "finding.md") {
		t.Fatalf("Content-Disposition = %q", w.Header().Get("Content-Disposition"))
	}
}

// TestTaskFilesRejectEscapes: the path is confined to the task tree and symlinks
// out of it are refused, like the workspace file API.
func TestTaskFilesRejectEscapes(t *testing.T) {
	_, taskID, request := taskFilesServer(t)
	base := "/api/tasks/" + taskID + "/files"
	for _, path := range []string{
		base + "/download?path=../../../../etc/passwd",
		base + "/download?path=leak.txt",
	} {
		if w := request("GET", path); w.Code == 200 {
			t.Fatalf("escape request %q returned 200: %s", path, w.Body.String())
		}
	}
}

func TestTaskFilesUnknownTaskAndPath(t *testing.T) {
	_, _, request := taskFilesServer(t)
	if w := request("GET", "/api/tasks/999999/files"); w.Code != 404 {
		t.Fatalf("unknown task = %d, want 404", w.Code)
	}
	_, taskID, request := taskFilesServer(t)
	if w := request("GET", "/api/tasks/"+taskID+"/files?path=missing"); w.Code != 404 {
		t.Fatalf("missing path = %d, want 404", w.Code)
	}
}
