package server

import (
	"os"
	"path/filepath"
	"testing"
)

// TestJWTKeyPersistsInFreshDirectory: the key directory may not exist yet (a fresh
// volume), and its parent is what survives a redeploy. Writing must create it, and a
// second load must return the same key — that equality is what keeps sessions valid
// across a restart.
func TestJWTKeyPersistsInFreshDirectory(t *testing.T) {
	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	keyDir := filepath.Join(dataDir, ".keys") // does not exist yet
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}

	first, err := loadOrCreateJWTKey(keyDir, dataDir)
	if err != nil {
		t.Fatalf("generate into a missing directory: %v", err)
	}
	if len(first) < 32 {
		t.Fatalf("generated key too short: %d", len(first))
	}
	if _, err := os.Stat(filepath.Join(keyDir, jwtKeyFilename)); err != nil {
		t.Fatalf("key not written to the persistent location: %v", err)
	}

	second, err := loadOrCreateJWTKey(keyDir, dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if string(first) != string(second) {
		t.Fatal("a reload produced a different key: sessions would be invalidated on restart")
	}
}

// TestJWTKeyMigratesFromImageDir: the key used to live beside the binary (an image
// layer, replaced on deploy). It must be moved into the persistent directory instead
// of a new one being minted.
func TestJWTKeyMigratesFromImageDir(t *testing.T) {
	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	imageDir := filepath.Join(root, "app")
	keyDir := filepath.Join(dataDir, ".keys")
	for _, d := range []string{dataDir, imageDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	legacy := []byte("0123456789abcdef0123456789abcdef")
	if err := os.WriteFile(filepath.Join(imageDir, jwtKeyFilename), legacy, 0o600); err != nil {
		t.Fatal(err)
	}

	got, err := loadOrCreateJWTKey(keyDir, dataDir, imageDir)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(legacy) {
		t.Fatal("the existing key was not adopted: every session would be logged out")
	}
	if _, err := os.Stat(filepath.Join(imageDir, jwtKeyFilename)); !os.IsNotExist(err) {
		t.Fatal("the legacy copy must be removed so it cannot be picked up again")
	}
}
