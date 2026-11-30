package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPostgresDSNPrecedence(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	os.WriteFile(cfgPath, []byte(`{"database":{"host":"10.1.2.3","port":6000,"user":"u","password":"p","dbname":"d","sslmode":"require"}}`), 0o644)
	t.Setenv("OBSIDRA_CONFIG", cfgPath)

	// no env DSN → built from config file fields
	t.Setenv("OBSIDRA_PG_DSN", "")
	got, _, err := PostgresDSN()
	want := "postgres://u:p@10.1.2.3:6000/d?sslmode=require"
	if err != nil || got != want {
		t.Fatalf("from file: got %q err %v want %q", got, err, want)
	}

	// env wins over config file
	t.Setenv("OBSIDRA_PG_DSN", "postgres://envwins/x")
	if got, _, err := PostgresDSN(); err != nil || got != "postgres://envwins/x" {
		t.Fatalf("env should win, got %q err %v", got, err)
	}

	// no env, no file → error (no built-in default)
	t.Setenv("OBSIDRA_PG_DSN", "")
	t.Setenv("OBSIDRA_CONFIG", filepath.Join(dir, "nope.json"))
	if got, _, err := PostgresDSN(); err == nil {
		t.Fatalf("missing config should error, got %q", got)
	}

	// full dsn in config file is used verbatim
	os.WriteFile(cfgPath, []byte(`{"database":{"dsn":"postgres://full/dsn"}}`), 0o644)
	t.Setenv("OBSIDRA_CONFIG", cfgPath)
	if got, _, err := PostgresDSN(); err != nil || got != "postgres://full/dsn" {
		t.Fatalf("file dsn verbatim, got %q err %v", got, err)
	}
}

// TestLoadRejectsMalformedConfig: a config file that exists but does not parse
// must be an error, not a silent fallback to defaults. Running with defaults
// while the operator believes their file is in effect is the failure mode this
// closes.
func TestLoadRejectsMalformedConfig(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	if err := os.WriteFile(cfgPath, []byte(`{"database":`), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OBSIDRA_CONFIG", cfgPath)
	if _, err := Load(); err == nil {
		t.Fatal("malformed config.json was accepted, want a parse error")
	}
}

// TestLoadMissingConfigIsNotAnError keeps the documented behavior for the
// ordinary first-run case: no file means defaults.
func TestLoadMissingConfigIsNotAnError(t *testing.T) {
	t.Setenv("OBSIDRA_CONFIG", filepath.Join(t.TempDir(), "absent.json"))
	c, err := Load()
	if err != nil {
		t.Fatalf("missing config file = %v, want no error", err)
	}
	if c.Database.Host != "" || c.SkillDir != "" {
		t.Fatalf("missing config file produced a non-zero Config: %+v", c)
	}
}
