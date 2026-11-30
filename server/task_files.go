package server

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Read-only task file browser: a task's work tree is what the reviewers look at
// after a run (reports, evidence exports, scripts), so the API can list and
// download it without exposing the rest of the instance. Paths resolve inside
// workDir/tasks/<task id> only, the same confinement rule as the workspace API.

type taskFileEntry struct {
	Name       string `json:"name"`
	Dir        bool   `json:"dir"`
	Size       int64  `json:"size"`
	ModifiedAt int64  `json:"modified_at"` // unix seconds
}

type taskFileListing struct {
	TaskID  string          `json:"task_id"`
	Path    string          `json:"path"`
	Entries []taskFileEntry `json:"entries"`
}

// resolveTaskPath maps a relative path to an absolute one inside root, refusing
// lexical escapes and symlinks whose real target leaves root.
func resolveTaskPath(root, rel string) (string, bool) {
	root = filepath.Clean(root)
	rel = strings.TrimPrefix(strings.TrimSpace(rel), "/")
	clean := filepath.Clean("/" + rel)
	abs := filepath.Clean(filepath.Join(root, clean))
	if abs != root && !strings.HasPrefix(abs, root+string(os.PathSeparator)) {
		return "", false
	}
	if !withinRealRoot(root, abs) {
		return "", false
	}
	return abs, true
}

// taskFileRoot returns the task's work tree, or ok=false when the task does not
// exist in PostgreSQL (a deleted task must not keep serving files).
func (s *Server) taskFileRoot(taskID string) (string, bool) {
	id, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil || id <= 0 {
		return "", false
	}
	if task, err := s.m.pg.GetTask(id); err != nil || task == nil {
		return "", false
	}
	return filepath.Join(s.m.dir, "tasks", taskID), true
}

// GET /api/tasks/{id}/files?path=relative/dir
func (s *Server) taskFiles(w http.ResponseWriter, r *http.Request) {
	root, ok := s.taskFileRoot(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	rel := r.URL.Query().Get("path")
	dir, ok := resolveTaskPath(root, rel)
	if !ok {
		writeErr(w, 400, "path escapes the task directory")
		return
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		writeErr(w, 404, "directory not found")
		return
	}
	out := taskFileListing{TaskID: r.PathValue("id"), Path: rel, Entries: []taskFileEntry{}}
	for _, e := range entries {
		info, err := e.Info()
		if err != nil {
			continue
		}
		out.Entries = append(out.Entries, taskFileEntry{
			Name: e.Name(), Dir: e.IsDir(), Size: info.Size(), ModifiedAt: info.ModTime().Unix(),
		})
		if len(out.Entries) >= 2000 {
			break
		}
	}
	writeJSON(w, 200, out)
}

// GET /api/tasks/{id}/files/download?path=relative/file
func (s *Server) taskFileDownload(w http.ResponseWriter, r *http.Request) {
	root, ok := s.taskFileRoot(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	rel := r.URL.Query().Get("path")
	path, ok := resolveTaskPath(root, rel)
	if !ok {
		writeErr(w, 400, "path escapes the task directory")
		return
	}
	f, err := os.Open(path)
	if err != nil {
		writeErr(w, 404, "file not found")
		return
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || info.IsDir() {
		writeErr(w, 404, "file not found")
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", "attachment; filename="+strconv.Quote(filepath.Base(path)))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	http.ServeContent(w, r, filepath.Base(path), info.ModTime(), f)
}

var _ = json.Marshal
