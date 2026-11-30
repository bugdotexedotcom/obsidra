package evidence

import (
	"bytes"
	"os"
	"testing"
)

func TestWriteBodyStoresReadableBody(t *testing.T) {
	dir := t.TempDir()
	s := &Store{Dir: dir}
	body := []byte("request bytes that must survive the evidence write")
	hash, err := s.writeBody(bytes.NewReader(body), int64(len(body)), "")
	if err != nil {
		t.Fatalf("writeBody: %v", err)
	}
	path, err := hashPath(dir, hash)
	if err != nil {
		t.Fatalf("hashPath: %v", err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read stored body: %v", err)
	}
	if !bytes.Equal(got, body) {
		t.Fatalf("stored body = %q, want %q", got, body)
	}
}

func TestShouldSyncDir(t *testing.T) {
	for _, goos := range []string{"linux", "darwin"} {
		if !shouldSyncDir(goos) {
			t.Fatalf("directory fsync must run on %s", goos)
		}
	}
	if shouldSyncDir("windows") {
		t.Fatal("directory fsync must be skipped on windows")
	}
}
