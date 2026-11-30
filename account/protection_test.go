package account

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

const protectedReadCanary = "read-path-password-canary-82558479"

func TestSecretFilesRejectLooseModesOnReadAndMutation(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows mode bits do not represent POSIX file ACL security")
	}
	vault, vaultPath := newTempVault(t)
	saveSample(t, vault)
	if err := os.Chmod(vaultPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := vault.List(); err == nil || !strings.Contains(err.Error(), "permissions") {
		t.Fatalf("loose vault List error = %v, want permissions refusal", err)
	} else {
		assertNoCanary(t, "loose vault read", err.Error())
	}
	newRecord := sampleAccount()
	newRecord.ID = "must-not-be-written"
	if err := vault.Save(newRecord); err == nil || !strings.Contains(err.Error(), "permissions") {
		t.Fatalf("loose vault mutation error = %v, want permissions refusal", err)
	}
	if _, err := vault.Reveal("must-not-be-written"); err == nil || strings.Contains(err.Error(), protectedReadCanary) {
		t.Fatalf("mutating read did not stay fail-closed: %v", err)
	}

	envPath := writeEnvFile(t, "OBSIDRA_TEST_EMAIL_PROVIDER=imap\nOBSIDRA_IMAP_PASSWORD="+protectedReadCanary+"\n")
	if err := os.Chmod(envPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(envPath); err == nil || !strings.Contains(err.Error(), "permissions") {
		t.Fatalf("loose email config error = %v, want permissions refusal", err)
	} else if strings.Contains(err.Error(), protectedReadCanary) {
		t.Fatalf("email config read exposed password canary: %v", err)
	}
}

func TestSecretFilesRejectNonRegularFilesAndSymlinks(t *testing.T) {
	directory := t.TempDir()
	vault := NewVault(directory)
	if _, err := vault.List(); err == nil || !strings.Contains(err.Error(), "regular file") {
		t.Fatalf("vault directory accepted: %v", err)
	}
	if _, err := LoadConfig(directory); err == nil || !strings.Contains(err.Error(), "regular file") {
		t.Fatalf("email config directory accepted: %v", err)
	}

	secureVault, securePath := newTempVault(t)
	saveSample(t, secureVault)
	vaultLink := filepath.Join(t.TempDir(), "vault-link.json")
	if err := os.Symlink(securePath, vaultLink); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if _, err := NewVault(vaultLink).List(); err == nil || !strings.Contains(err.Error(), "regular file") {
		t.Fatalf("vault symlink accepted: %v", err)
	}
	envPath := writeEnvFile(t, "OBSIDRA_IMAP_PASSWORD="+protectedReadCanary+"\n")
	envLink := filepath.Join(t.TempDir(), "email-link.env")
	if err := os.Symlink(envPath, envLink); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(envLink); err == nil || !strings.Contains(err.Error(), "regular file") {
		t.Fatalf("email config symlink accepted: %v", err)
	} else if strings.Contains(err.Error(), protectedReadCanary) {
		t.Fatalf("symlink refusal exposed password canary: %v", err)
	}
}
