package account

import (
	"os"
	"path/filepath"
	"testing"
)

// The spec lets real environment variables override file values, so a MISSING
// env file must be treated as an empty file: env-only provider configuration
// works without any file on disk.
func TestLoadConfigEnvOnlySucceedsWithoutFile(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("OBSIDRA_TEST_EMAIL_PROVIDER", "mailtm")
	t.Setenv("OBSIDRA_MAILTM_BASE", "https://api.example.test")
	t.Setenv("OBSIDRA_MAILTM_DOMAIN", "example.test")
	t.Setenv("OBSIDRA_IMAP_HOST", "imap.example.test")
	t.Setenv("OBSIDRA_IMAP_PORT", "993")
	t.Setenv("OBSIDRA_IMAP_USER", "user@example.test")
	t.Setenv("OBSIDRA_IMAP_PASSWORD", "env-secret")
	t.Setenv("OBSIDRA_IMAP_TLS", "true")

	cfg, err := LoadConfig(filepath.Join(dir, "test-email.env"))
	if err != nil {
		t.Fatalf("env-only configuration with a missing file should load, got: %v", err)
	}
	if cfg.Provider != "mailtm" || cfg.MailTMBase != "https://api.example.test" || cfg.MailTMDomain != "example.test" {
		t.Fatalf("mailtm values not taken from the environment: %s", cfg.String())
	}
	if cfg.IMAPHost != "imap.example.test" || cfg.IMAPPort != 993 || cfg.IMAPUser != "user@example.test" || cfg.IMAPPassword != "env-secret" || !cfg.IMAPTLS {
		t.Fatalf("imap values not taken from the environment: %s", cfg.String())
	}
}

// A file that EXISTS but cannot be read is still an error — silently falling
// back to env-only values while the operator believes their file is in effect
// is the failure mode this keeps closed.
func TestLoadConfigRejectsUnreadableFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test-email.env")
	if err := os.WriteFile(path, []byte("# empty\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(path); err == nil {
		t.Fatal("an existing file with unsafe permissions must fail, not silently load")
	}
}

// The UI has to say where each effective value came from, so the loader records the source
// of every field it resolves: environment first, then the env file, then the default.
func TestLoadConfigSourcedReportsWhereEachValueCameFrom(t *testing.T) {
	t.Setenv("OBSIDRA_TEST_EMAIL_PROVIDER", "imap")
	t.Setenv("OBSIDRA_IMAP_USER", "env-user@example.test")
	path := writeEnvFile(t, "OBSIDRA_TEST_EMAIL_PROVIDER=manual\nOBSIDRA_IMAP_HOST=imap.file.test\nOBSIDRA_IMAP_PORT=993\nOBSIDRA_IMAP_TLS=true\n")
	cfg, sources, err := LoadConfigSourced(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Provider != "imap" || cfg.IMAPHost != "imap.file.test" || cfg.IMAPUser != "env-user@example.test" {
		t.Fatalf("effective config = %+v", cfg)
	}
	want := map[string]string{
		"provider": "env", "imap_user": "env", "imap_host": "file", "imap_port": "file", "imap_tls": "file",
		"mailtm_base": "default", "mailtm_domain": "default", "imap_password": "default",
	}
	for field, source := range want {
		if sources[field] != source {
			t.Fatalf("source[%s] = %q, want %q (all: %+v)", field, sources[field], source, sources)
		}
	}
}
