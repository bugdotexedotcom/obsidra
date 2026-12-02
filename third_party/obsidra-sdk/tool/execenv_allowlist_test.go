package tool

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// TestAgentShellEnvIsAllowlisted: the inherited environment is filtered to the
// allowlist, so a credential under a name the deny list does not recognise cannot
// reach an agent shell. This is the boundary ARTEX upstream calls executorEnv.
func TestAgentShellEnvIsAllowlisted(t *testing.T) {
	for _, leak := range []string{
		"GEMINI_KEY", "MASTER_KEY", "STRIPE_KEY", "VENDOR_LICENSE", "HF_HUB_CREDENTIAL",
		"OBSIDRA_PG_DSN", "ANTHROPIC_API_KEY", "OPENAI_API_KEY", "AWS_SESSION_TOKEN",
	} {
		t.Setenv(leak, "secret-value-"+leak)
	}
	for _, keep := range []string{"PATH", "HOME", "LANG", "HTTP_PROXY", "SSL_CERT_FILE", "ADB_SERVER_SOCKET"} {
		t.Setenv(keep, "/keep-"+keep)
	}

	env := withEnv(nil)
	joined := strings.Join(env, "\n")
	for _, leak := range []string{
		"GEMINI_KEY", "MASTER_KEY", "STRIPE_KEY", "VENDOR_LICENSE", "HF_HUB_CREDENTIAL",
		"OBSIDRA_PG_DSN", "ANTHROPIC_API_KEY", "OPENAI_API_KEY", "AWS_SESSION_TOKEN",
	} {
		if strings.Contains(joined, leak+"=") {
			t.Fatalf("%s reached the agent shell environment", leak)
		}
	}
	for _, keep := range []string{"PATH", "HOME", "LANG", "HTTP_PROXY", "SSL_CERT_FILE", "ADB_SERVER_SOCKET"} {
		if !strings.Contains(joined, keep+"=/keep-"+keep) {
			t.Fatalf("%s was dropped by the allowlist but agents need it", keep)
		}
	}
	// A host-supplied extra always wins, allowlisted or not (ToolContext.Env).
	env = withEnv([]string{"TASK_NONCE=abc"})
	if !strings.Contains(strings.Join(env, "\n"), "TASK_NONCE=abc") {
		t.Fatal("host-supplied Env must pass through")
	}
}

// TestAgentShellEnvIsWhatAChildActuallyReceives runs a real child through the same
// cmd.Env builder the Bash tool uses, so the assertion is about the process that
// actually executes, not about a slice we inspected.
func TestAgentShellEnvIsWhatAChildActuallyReceives(t *testing.T) {
	t.Setenv("MASTER_KEY", "must-not-leak")
	t.Setenv("GEMINI_KEY", "must-not-leak-either")
	t.Setenv("OBSIDRA_PG_DSN", "postgres://u:p@db/app")
	realPath := os.Getenv("PATH")
	cmd := exec.Command("sh", "-c", "env")
	cmd.Env = withEnv(nil)
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("child env dump failed: %v", err)
	}
	child := string(out)
	for _, leak := range []string{"MASTER_KEY=", "GEMINI_KEY=", "OBSIDRA_PG_DSN="} {
		if strings.Contains(child, leak) {
			t.Fatalf("%q reached the real child process environment", leak)
		}
	}
	if !strings.Contains(child, "PATH=") {
		t.Fatal("PATH missing from the real child environment")
	}
	if strings.Contains(child, "PATH="+realPath) && realPath == "" {
		t.Fatal("unexpected empty PATH")
	}
}
