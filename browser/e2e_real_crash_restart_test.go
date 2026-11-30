package browser

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"obsidra/db"
)

// TestLiveDockerEngineCrashRestart proves the crash-restart chain against a REAL
// container engine and the REAL docker CLI, which the in-process fakes cannot: the
// engine is launched by the production docker launcher, its published port and the
// Host that port requires are discovered from docker, it is killed out from under
// the supervisor, and the supervisor must bring up a NEW container on a NEW
// ephemeral port and re-dial it.
//
// Opt-in and host-run: only the host has the docker CLI. The published port is
// reachable from the host, and Obscura's Host check is satisfied by the override
// the launcher reports.
//
//	OBSIDRA_BROWSER_LIVE_IMAGE=obscura@sha256:<64 hex> \
//	OBSIDRA_BROWSER_LIVE_PAGE=http://host.docker.internal:<port>/page.html \
//	go test ./browser -run TestLiveDockerEngineCrashRestart -v -timeout 10m
func TestLiveDockerEngineCrashRestart(t *testing.T) {
	image := strings.TrimSpace(os.Getenv("OBSIDRA_BROWSER_LIVE_IMAGE"))
	page := strings.TrimSpace(os.Getenv("OBSIDRA_BROWSER_LIVE_PAGE"))
	if image == "" || page == "" {
		t.Skip("set OBSIDRA_BROWSER_LIVE_IMAGE and OBSIDRA_BROWSER_LIVE_PAGE to run against a real container engine")
	}
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skipf("docker CLI is not on PATH: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()

	engine, err := NewObscuraCDPEngine("http://127.0.0.1:9222", ObscuraCDPConfig{Image: image})
	if err != nil {
		t.Fatalf("engine: %v", err)
	}
	store := &supFakeStore{}
	sup := NewSupervisor(store, map[string]Backend{ObscuraCDPEngine: engine}, SuperviseOptions{
		WatchdogInterval: 200 * time.Millisecond,
		MaxRestarts:      2,
		BackoffBase:      200 * time.Millisecond,
		// The fixture lives behind host.docker.internal, a private address: this is
		// the authorized-lab-target path.
		AllowPrivateNetwork: func(db.BrowserLease) bool { return true },
	})
	// The real docker CLI, publishing an ephemeral loopback port.
	sup.UseLauncher(NewDockerCLILauncher(DockerLaunchConfig{}))
	t.Cleanup(func() { _ = sup.Shutdown(context.Background()) })

	lease := supTestLease(t, 9001, ObscuraCDPEngine)
	lease.ProfilePath = t.TempDir()
	session, err := sup.Launch(ctx, lease)
	if err != nil {
		t.Fatalf("launch against the real docker engine: %v", err)
	}
	firstPID := session.PID()
	if err := session.Navigate(ctx, page); err != nil {
		t.Fatalf("navigate before the crash: %v", err)
	}

	// Kill the container behind the supervisor's back.
	killCtx, killCancel := context.WithTimeout(context.Background(), 60*time.Second)
	out, killErr := exec.CommandContext(killCtx, "docker", "kill", dockerContainerName(lease.ID)).CombinedOutput()
	killCancel()
	if killErr != nil {
		t.Fatalf("docker kill: %v (%s)", killErr, strings.TrimSpace(string(out)))
	}

	// The supervisor must notice, restart, and dial the NEW published port (and
	// present the Host that port requires).
	deadline := time.Now().Add(3 * time.Minute)
	for time.Now().Before(deadline) && session.PID() == firstPID {
		select {
		case <-session.Done():
			t.Fatal("the session went terminal instead of restarting")
		case <-time.After(200 * time.Millisecond):
		}
	}
	if session.PID() == firstPID {
		t.Fatal("the supervisor never restarted the killed engine")
	}

	var lastErr error
	for time.Now().Before(deadline) {
		if lastErr = session.Navigate(ctx, page); lastErr == nil {
			return
		}
		select {
		case <-session.Done():
			t.Fatalf("the restarted session went terminal: %v", lastErr)
		case <-time.After(250 * time.Millisecond):
		}
	}
	t.Fatalf("the restarted engine was never dialable again: %v", lastErr)
}
