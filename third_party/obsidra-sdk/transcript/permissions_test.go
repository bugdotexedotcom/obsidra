package transcript

import (
	"os"
	"path/filepath"
	"testing"

	"obsidra-sdk/llm"
)

// requirePerm fails unless path exists with exactly the wanted permission bits.
func requirePerm(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat %s: %v", path, err)
	}
	if got := info.Mode().Perm(); got != want {
		t.Fatalf("%s mode = %04o, want %04o", path, got, want)
	}
}

// Transcripts hold revealed account credentials verbatim, so the store must
// create every artifact readable by the owner only: directories 0700, files
// 0600. World/other access would hand any agent's file tools the whole
// conversation history, including revealed passwords and provider tokens.
func TestAppendCreatesOwnerOnlyDirAndFile(t *testing.T) {
	base := t.TempDir()
	s := NewStore(base)
	path := filepath.Join(base, "nested", "sess.jsonl")
	if err := s.Append(path, Record{Type: "message", Message: &llm.Message{
		Role:    llm.RoleUser,
		Content: []llm.ContentBlock{llm.TextBlock("holds revealed secrets")},
	}}); err != nil {
		t.Fatalf("append: %v", err)
	}
	requirePerm(t, filepath.Dir(path), 0o700)
	requirePerm(t, path, 0o600)
}

// Pre-existing artifacts written with looser modes (the live deployment holds
// 140 transcript files at 0644) are lazily tightened by the next append; the
// append itself must still succeed.
func TestAppendTightensPreexistingModes(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "legacy")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "sess.jsonl")
	if err := os.WriteFile(path, []byte("\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	s := NewStore(base)
	if err := s.Append(path, Record{Type: "message", Message: &llm.Message{
		Role:    llm.RoleUser,
		Content: []llm.ContentBlock{llm.TextBlock("another secret")},
	}}); err != nil {
		t.Fatalf("append: %v", err)
	}
	requirePerm(t, dir, 0o700)
	requirePerm(t, path, 0o600)
	recs, err := s.Load(path)
	if err != nil || len(recs) != 1 {
		t.Fatalf("append must still work: recs=%d err=%v", len(recs), err)
	}
}
