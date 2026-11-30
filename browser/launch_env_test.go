package browser

import (
	"context"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The local launcher is the only place an engine inherits anything from the
// server process, and the server process holds the database DSN, LLM API keys
// and session bearers. These tests pin the allowlist: an engine (and every
// descendant it spawns) must see process basics and nothing else.

// envProbeLines runs a shell probe that dumps its environment to a file (the
// launcher discards stdout on purpose) and returns the lines.
func envProbeLines(t *testing.T, workDir string) []string {
	t.Helper()
	out := filepath.Join(t.TempDir(), "env.txt")
	script := "env > " + out + " 2>/dev/null; true"
	launcher := NewLocalProcessLauncher()
	proc, err := launcher.Start(context.Background(), LaunchSpec{
		Command: "/bin/sh", Args: []string{"-c", script}, WorkDir: workDir,
	})
	if err != nil {
		t.Fatalf("start env probe: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- proc.Wait() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("env probe exit: %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("env probe did not finish")
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("read probe output: %v", err)
	}
	return strings.Split(strings.TrimSpace(string(raw)), "\n")
}

func TestLaunchEnvInheritsOnlyProcessBasics(t *testing.T) {
	// Seed the parent with the secrets the server process really carries.
	for key, value := range map[string]string{
		"OBSIDRA_PG_DSN":    "postgres://obsidra:db-password-canary@db:5432/obsidra",
		"ANTHROPIC_API_KEY": "sk-ant-canary-key",
		"OPENAI_API_KEY":    "sk-openai-canary-key",
		"HTTP_PROXY":        "http://proxy-canary:8080",
		"HTTPS_PROXY":       "http://proxy-canary:8080",
		"OBSCURA_CDP_TOKEN": strings.Repeat("e", 64),
	} {
		t.Setenv(key, value)
	}
	t.Setenv("PATH", "/usr/bin:/bin")

	lines := envProbeLines(t, "")
	joined := strings.Join(lines, "\n")
	for _, forbidden := range []string{
		"OBSIDRA_PG_DSN", "ANTHROPIC_API_KEY", "OPENAI_API_KEY",
		"HTTP_PROXY", "HTTPS_PROXY", "OBSCURA_CDP_TOKEN", "db-password-canary", "sk-ant-canary-key",
	} {
		if strings.Contains(joined, forbidden) {
			t.Fatalf("an engine must not inherit %q; child environment:\n%s", forbidden, joined)
		}
	}
	if !strings.Contains(joined, "PATH=/usr/bin:/bin") {
		t.Fatalf("process basics must still reach the engine (PATH); child environment:\n%s", joined)
	}
}

func TestLaunchEnvHomeFollowsTheLeaseProfile(t *testing.T) {
	profile := t.TempDir()
	lines := envProbeLines(t, profile)
	home := ""
	for _, line := range lines {
		if strings.HasPrefix(line, "HOME=") {
			home = strings.TrimPrefix(line, "HOME=")
		}
	}
	if home != profile {
		t.Fatalf("HOME must point at the lease profile %q, got %q", profile, home)
	}
}

func TestPlaywrightLaunchPlanBindsLoopbackAndCarriesThePolicy(t *testing.T) {
	profile := t.TempDir()
	proxy, err := url.Parse("http://obsidra:8788")
	if err != nil {
		t.Fatal(err)
	}
	planner, err := NewPlaywrightMCPLaunchPlanner(PlaywrightMCPConfig{Port: 9001})
	if err != nil {
		t.Fatalf("planner: %v", err)
	}
	spec := planner.LaunchPlan(SessionConfig{
		UA:          "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/158.0.0.0",
		ProfilePath: profile,
		Proxy:       proxy,
	})
	joined := strings.Join(spec.Args, " ")
	for _, want := range []string{
		"--host 127.0.0.1",
		"--port 9001",
		"--headless",
		"--no-sandbox",
		"--user-agent Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/158.0.0.0",
		"--user-data-dir " + profile,
		"--proxy-server http://obsidra:8788",
		// Measured: without it the pinned Playwright fails HTTPS pages with
		// net::ERR_CERT_AUTHORITY_INVALID because the capture proxy re-signs TLS.
		"--ignore-https-errors",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("launch args missing %q: %v", want, spec.Args)
		}
	}
	if strings.Contains(joined, "0.0.0.0") {
		t.Fatalf("a tokenless SSE server must never bind a public interface: %v", spec.Args)
	}
	if strings.Contains(joined, "--allow-unrestricted-file-access") {
		t.Fatalf("file access must stay confined: %v", spec.Args)
	}
	if spec.Command != PlaywrightMCPEngine {
		t.Fatalf("the plan must run the pinned binary, got %q", spec.Command)
	}
	if spec.WorkDir != profile {
		t.Fatalf("the engine's working dir must be its profile, got %q", spec.WorkDir)
	}
	if len(spec.Env) != 0 {
		t.Fatalf("the local engine needs no environment entries, got %v", spec.Env)
	}
}
