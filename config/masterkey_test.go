package config

import (
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

func masterKeyBytes() []byte {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	return key
}

func writeKeyFile(t *testing.T, content []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "master.key")
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestMasterKeyUnsetIsDisabled: the feature is opt-in. No file means the process
// behaves as before, with a warning rather than a startup failure.
func TestMasterKeyUnsetIsDisabled(t *testing.T) {
	t.Setenv("OBSIDRA_MASTER_KEY_FILE", "")
	key, err := MasterKey()
	if err != nil {
		t.Fatalf("unset master key = %v, want no error", err)
	}
	if key != nil {
		t.Fatalf("unset master key = %x, want nil", key)
	}
}

func TestMasterKeyFromBase64File(t *testing.T) {
	want := masterKeyBytes()
	t.Setenv("OBSIDRA_MASTER_KEY_FILE", writeKeyFile(t, []byte(base64.StdEncoding.EncodeToString(want))))
	got, err := MasterKey()
	if err != nil {
		t.Fatalf("MasterKey: %v", err)
	}
	if string(got) != string(want) {
		t.Fatalf("key mismatch: got %x want %x", got, want)
	}
}

func TestMasterKeyFromHexFile(t *testing.T) {
	want := masterKeyBytes()
	t.Setenv("OBSIDRA_MASTER_KEY_FILE", writeKeyFile(t, []byte(hex.EncodeToString(want))))
	got, err := MasterKey()
	if err != nil {
		t.Fatalf("MasterKey: %v", err)
	}
	if string(got) != string(want) {
		t.Fatalf("key mismatch: got %x want %x", got, want)
	}
}

func TestMasterKeyWrongLengthIsAnError(t *testing.T) {
	t.Setenv("OBSIDRA_MASTER_KEY_FILE", writeKeyFile(t, []byte("too-short")))
	if _, err := MasterKey(); err == nil {
		t.Fatal("a short master key was accepted, want an error")
	}
}

func TestMasterKeyMissingFileIsAnError(t *testing.T) {
	t.Setenv("OBSIDRA_MASTER_KEY_FILE", filepath.Join(t.TempDir(), "absent.key"))
	if _, err := MasterKey(); err == nil {
		t.Fatal("a configured but missing master key file was ignored, want an error")
	}
}
