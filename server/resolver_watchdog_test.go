package server

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestResolverWatchdogRestoresTamperedFile: a task rewriting /etc/resolv.conf must be
// undone by the guard, and an intact Docker resolver must be left untouched.
func TestResolverWatchdogRestoresTamperedFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "resolv.conf")
	expected := []byte("nameserver 127.0.0.11\noptions ndots:0\n")
	if err := os.WriteFile(path, expected, 0o644); err != nil {
		t.Fatal(err)
	}
	restored, err := restoreTamperedResolver(path, expected)
	if err != nil || restored {
		t.Fatalf("intact resolver: restored=%v err=%v", restored, err)
	}

	tampered := []byte("nameserver 127.0.0.1\nnameserver 0.250.250.200\n")
	if err := os.WriteFile(path, tampered, 0o644); err != nil {
		t.Fatal(err)
	}
	restored, err = restoreTamperedResolver(path, expected)
	if err != nil || !restored {
		t.Fatalf("tampered resolver: restored=%v err=%v", restored, err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(got), dockerResolverMarker) {
		t.Fatalf("resolver not restored: %q", got)
	}
}
