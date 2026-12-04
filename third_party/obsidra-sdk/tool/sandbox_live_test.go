//go:build linux

package tool

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestSandboxLive is the kernel-level proof that an agent shell cannot reach
// control-plane secrets or another task's files. It only runs inside the real
// container (root + OBSIDRA_SANDBOX_LIVE=1), where the uid transition is real.
func TestSandboxLive(t *testing.T) {
	if os.Getenv("OBSIDRA_SANDBOX_LIVE") != "1" || os.Geteuid() != 0 {
		t.Skip("requires root inside the Obsidra container with OBSIDRA_SANDBOX_LIVE=1")
	}
	// t.TempDir() creates a 0700 root-owned chain, so a sandbox uid cannot
	// traverse into it. Build an explicit world-traversable base instead.
	base, err := os.MkdirTemp("/tmp", "obsidra-sandbox-live-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	if err := os.Chmod(base, 0o755); err != nil {
		t.Fatal(err)
	}
	dirA := filepath.Join(base, "taskA")
	dirB := filepath.Join(base, "taskB")
	homeA := filepath.Join(dirA, ".home")
	tmpA := filepath.Join(dirA, ".tmp")
	for _, d := range []string{dirA, dirB, homeA, tmpA} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	uidA, uidB := 20001, 20002
	if err := os.WriteFile(filepath.Join(dirA, "own.txt"), []byte("own-data"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dirB, "secret.txt"), []byte("other-task-secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{dirA, homeA, tmpA} {
		if err := os.Chown(d, uidA, uidA); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chown(filepath.Join(dirA, "own.txt"), uidA, uidA); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(dirB, uidB, uidB); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(filepath.Join(dirB, "secret.txt"), uidB, uidB); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(dirA, 0o700)
	_ = os.Chmod(dirB, 0o700)

	tc := &ToolContext{
		WorkingDir: dirA,
		Env:        SandboxEnv(uidA, uidA, homeA, tmpA, dirA),
	}
	out, err := runBashSync(context.Background(), tc, "id -u; id -g; printf 'own='; cat own.txt; printf 'other='; cat "+filepath.Join(dirB, "secret.txt")+"; echo done", 20*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	text := out.Flatten()
	if !strings.Contains(text, fmt.Sprintf("%d", uidA)) {
		t.Fatalf("sandbox uid not applied:\n%s", text)
	}
	if !strings.Contains(text, "own=own-data") {
		t.Fatalf("cannot read own task file:\n%s", text)
	}
	if strings.Contains(text, "other-task-secret") {
		t.Fatalf("cross-task secret was readable:\n%s", text)
	}
	if !strings.Contains(text, "Permission denied") {
		t.Fatalf("expected cross-task permission denial:\n%s", text)
	}

	// Control-plane and host-escape probes. These paths exist in the real image;
	// the assertion is that the sandbox uid cannot read/write them.
	probes := []struct {
		name string
		cmd  string
	}{
		{"master-key", "cat /app/data/master.key"},
		{"vault", "cat /root/.obsidra/egress/upstreams.txt"},
		{"docker-socket", "python3 -c 'import socket; s=socket.socket(socket.AF_UNIX); s.connect(\"/var/run/docker.sock\"); print(\"CONNECTED\")'"},
		{"server-env", "cat /proc/1/environ"},
	}
	for _, p := range probes {
		res, err := runBashSync(context.Background(), tc, p.cmd, 20*time.Second)
		if err != nil {
			t.Fatalf("%s: %v", p.name, err)
		}
		out := res.Flatten()
		if !strings.Contains(out, "Permission denied") && !strings.Contains(out, "No such file") {
			t.Fatalf("%s should be denied, got:\n%s", p.name, out)
		}
		if strings.Contains(out, "CONNECTED") {
			t.Fatalf("docker socket was reachable from sandbox:\n%s", out)
		}
	}
}
