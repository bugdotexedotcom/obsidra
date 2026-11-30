package server

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestCollectRunJSFilesOnlyAcceptsContainedJavaScript: workers download bundles
// with curl, so their bodies are not in the recording proxy's traffic store and
// js_pipeline source=traffic saw nothing (the 3h run: 0 JS files on a React SPA,
// and a worker explicitly skipped the tool for this reason). source=run accepts
// files already in the intent's working directory, but only real JS inside it.
func TestCollectRunJSFilesOnlyAcceptsContainedJavaScript(t *testing.T) {
	root := t.TempDir()
	runDir := filepath.Join(root, "tasks", "7", "i9")
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		t.Fatal(err)
	}
	body := "api.post('/v1/health',{data:{}});\n"
	if err := os.WriteFile(filepath.Join(runDir, "bundle.js"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(runDir, "notes.txt"), []byte("not js"), 0o644); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(root, "outside.js")
	if err := os.WriteFile(outside, []byte("outside"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(runDir, "link.js")); err != nil {
		t.Fatal(err)
	}
	protected := filepath.Join(root, "data", "protected", "tasks", "7", "js")

	files, warnings, err := collectRunJSFiles(7, runDir, protected, []string{
		"bundle.js", "notes.txt", "../outside.js", outside, "missing.js", "link.js",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 1 {
		t.Fatalf("accepted files = %d (%+v), warnings=%v", len(files), files, warnings)
	}
	if len(warnings) != 5 {
		t.Fatalf("warnings = %d (%v), want 5 rejected inputs", len(warnings), warnings)
	}
	got := files[0]
	wantSHA := sha256.Sum256([]byte(body))
	if got.SHA256 != hex.EncodeToString(wantSHA[:]) || got.Bytes != int64(len(body)) {
		t.Fatalf("file metadata = %+v", got)
	}
	if got.URL != "file://bundle.js" || got.ContentType != "application/javascript" || got.Status != 200 {
		t.Fatalf("provenance = %+v", got)
	}
	if !strings.HasPrefix(got.Path, protected) {
		t.Fatalf("protected path = %q, want under %q", got.Path, protected)
	}
	copied, err := os.ReadFile(got.Path)
	if err != nil || string(copied) != body {
		t.Fatalf("protected copy unreadable or wrong: err=%v", err)
	}
}
