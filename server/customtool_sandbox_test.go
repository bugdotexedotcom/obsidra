package server

import (
	"os"
	"os/exec"
	"strings"
	"testing"

	actool "obsidra-sdk/tool"
	"obsidra/agent"
)

// A custom-tool script is model-authored. It must never see the server's own
// credentials nor run as the server's uid: that is the executor boundary the
// ArtexPot class exploits, and this endpoint is the most direct executor we expose.
func TestCustomToolChildEnvHasNoServerSecrets(t *testing.T) {
	for _, env := range [][]string{nil, actool.ChildEnv(nil)} {
		joined := strings.Join(env, "\n")
		for _, secret := range []string{"ANTHROPIC_API_KEY", "OPENAI_API_KEY", "AWS_SECRET", "OBSIDRA_PG_DSN", "OBSIDRA_MASTER_KEY", "GPG_KEY"} {
			if strings.Contains(joined, secret) {
				t.Fatalf("custom-tool child env leaks %s: %q", secret, joined)
			}
		}
	}
}

// The identity the endpoint attaches must differ from every task/session uid and
// be non-zero, so the script cannot be root and cannot land in a live task's dir.
func TestCustomToolSandboxIdentityIsDistinctAndNonRoot(t *testing.T) {
	sb := agent.SandboxIdentityForCustomTool("/app/data", "/app/data/customtool-test/123")
	if sb.UID == 0 || sb.GID == 0 {
		t.Fatalf("custom-tool sandbox must not be root: uid=%d gid=%d", sb.UID, sb.GID)
	}
	if sb.UID < 1900000 || sb.UID >= 1990000 {
		t.Fatalf("custom-tool uid %d outside its reserved range", sb.UID)
	}
	if strings.Contains(sb.RootDir, "tasks/") || strings.Contains(sb.RootDir, "sessions/") {
		t.Fatalf("custom-tool sandbox rooted inside a live run: %s", sb.RootDir)
	}
	if len(sb.Env()) == 0 {
		t.Fatal("sandbox env markers missing")
	}
}

// ApplyToCommand must actually set Credential when markers are present, and leave
// a marker-free command untouched (host tooling outside an agent run).
func TestCustomToolSandboxAppliesCredential(t *testing.T) {
	// Dropping to another uid requires privilege, and apply() correctly refuses
	// otherwise. The kernel-level proof runs in the deployed container instead
	// (live_executor check); here we only assert the plumbing on a root host.
	if os.Geteuid() != 0 {
		t.Skip("needs root: the sandbox only applies when the server itself is root")
	}
	sb := agent.SandboxIdentityForCustomTool("/app/data", "/app/data/customtool-test/9")
	// Build the markers directly: Env() is gated on euid==0 (the sandbox only means
	// something when the server itself is root), so on a dev checkout it is empty.
	markers := actool.SandboxEnv(sb.UID, sb.GID, sb.HomeDir, sb.TempDir, sb.RootDir)
	if len(markers) == 0 {
		t.Fatal("SandboxEnv produced no markers")
	}
	c := exec.Command("true")
	actool.ApplyToCommand(c, markers)
	if c.SysProcAttr == nil || c.SysProcAttr.Credential == nil {
		t.Fatal("sandbox credential not applied to the custom-tool command")
	}
	if got := c.SysProcAttr.Credential.Uid; got != uint32(sb.UID) {
		t.Fatalf("credential uid %d, want %d", got, sb.UID)
	}
	if len(c.SysProcAttr.Credential.Groups) != 0 {
		t.Fatalf("supplementary groups must be cleared, got %v", c.SysProcAttr.Credential.Groups)
	}
	bare := exec.Command("true")
	actool.ApplyToCommand(bare, nil)
	if bare.SysProcAttr != nil && bare.SysProcAttr.Credential != nil {
		t.Fatal("marker-free command must not be dropped to a sandbox uid")
	}
}
