package browser

import (
	"os/exec"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// The crash-custody sweep signals a whole process group with SIGKILL. A
// pid/pgid is not an identity - after a reboot, a container recreation or
// ordinary pid reuse the number belongs to something else - so the record now
// carries the process's start time and executable, and the sweep refuses to
// signal a group it cannot positively identify. These tests pin both halves:
// strangers and unsafe pgids are never touched, and a real orphan of ours is.

// startGroupChild starts a real child in its own process group, the way the
// local launcher starts an engine.
func startGroupChild(t *testing.T) *exec.Cmd {
	t.Helper()
	cmd := exec.Command("/bin/sh", "-c", "sleep 120")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start child: %v", err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	})
	return cmd
}

func TestSweepNeverSignalsAForeignGroup(t *testing.T) {
	cmd := startGroupChild(t)
	foreignPGID := cmd.Process.Pid // its own group leader

	// A stale sidecar naming this group with a different start time: the pid
	// numbers match, the process does not. Nothing may be signalled.
	stale := processIdentity{Start: "Thu Jan  1 00:00:00 1970", Exe: "sleep"}
	if got := sweepOrphanedGroup(foreignPGID, foreignPGID, stale); got != 0 {
		t.Fatalf("a foreign group must sweep nothing, got %d", got)
	}
	// sweepOrphanedGroup is synchronous: when it returns, it has decided and acted. A
	// delay here added nothing but flake (it could pass while a delayed kill landed).
	if !processAlive(foreignPGID) {
		t.Fatal("the sweep killed an unrelated process: a stale pgid must never be trusted")
	}

	// Same numbers, a start time one second off: still a stranger (pid reuse
	// after a restart looks exactly like this).
	realID, ok := processIdentityOf(foreignPGID)
	if !ok {
		t.Skip("cannot read the child's process identity on this platform")
	}
	nearMiss := processIdentity{Start: realID.Start + " (previous boot)", Exe: realID.Exe}
	if got := sweepOrphanedGroup(foreignPGID, foreignPGID, nearMiss); got != 0 {
		t.Fatalf("a group whose start time does not match must sweep nothing, got %d", got)
	}
	if !processAlive(foreignPGID) {
		t.Fatal("the sweep killed a process whose start time did not match the record")
	}

	// No recorded identity at all (an older sidecar): refuse, never guess.
	if got := sweepOrphanedGroup(foreignPGID, foreignPGID, processIdentity{}); got != 0 {
		t.Fatalf("a record without an identity must sweep nothing, got %d", got)
	}
	if !processAlive(foreignPGID) {
		t.Fatal("an identity-less record must never be trusted to signal")
	}
}

func TestSweepRefusesUnsafeProcessGroups(t *testing.T) {
	// pgid 1 is init/the container's reaper; signalling -1 means "every
	// process this uid may signal" and would take down the whole server.
	if got := sweepOrphanedGroup(1, 1, processIdentity{Start: "x", Exe: "x"}); got != 0 {
		t.Fatalf("pgid 1 must never be signalled, got %d", got)
	}
	// Our own process group: sweeping it would kill the server itself.
	own := syscall.Getpgrp()
	if got := sweepOrphanedGroup(own, own, processIdentity{Start: "x", Exe: "x"}); got != 0 {
		t.Fatalf("the server's own process group must never be signalled, got %d", got)
	}
	// Zero and negative ids are not groups we could have created.
	if got := sweepOrphanedGroup(0, 0, processIdentity{Start: "x", Exe: "x"}); got != 0 {
		t.Fatalf("pgid 0 must never be signalled, got %d", got)
	}
	if got := sweepOrphanedGroup(-5, -5, processIdentity{Start: "x", Exe: "x"}); got != 0 {
		t.Fatalf("a negative pgid must never be signalled, got %d", got)
	}
}

func TestSweepCollectsOurOwnOrphanedGroup(t *testing.T) {
	cmd := startGroupChild(t)
	pgid := cmd.Process.Pid
	identity, ok := processIdentityOf(pgid)
	if !ok {
		t.Skip("cannot read the child's process identity on this platform")
	}

	var reaped atomic.Bool
	waitErr := make(chan error, 1)
	go func() {
		err := cmd.Wait()
		reaped.Store(true)
		waitErr <- err
	}()

	if got := sweepOrphanedGroup(pgid, pgid, identity); got == 0 {
		// The count can legitimately be zero when the killed child is our own
		// zombie (it stays in the table until we reap it); what must be true
		// is that the signal was sent.
		t.Logf("sweep reported %d confirmed members; checking the signal instead", got)
	}
	select {
	case err := <-waitErr:
		if err == nil {
			t.Fatal("the orphaned engine group must die by signal, not exit cleanly")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the identified orphan group was not swept")
	}
	if !reaped.Load() {
		t.Fatal("the swept child was not reaped")
	}
	if strings.TrimSpace(identity.Exe) == "" {
		t.Fatal("the identity recorded no executable name")
	}
}

// The sidecar must carry the identity, otherwise the gate above can never pass.
func TestSidecarRecordsProcessIdentity(t *testing.T) {
	cmd := startGroupChild(t)
	identity, ok := processIdentityOf(cmd.Process.Pid)
	if !ok {
		t.Skip("cannot read the child's process identity on this platform")
	}
	if identity.Start == "" || identity.Exe == "" {
		t.Fatalf("identity = %+v, want a start time and executable", identity)
	}
	// A second read of the same live process returns the same identity: it is
	// stable enough to gate a kill on.
	again, ok := processIdentityOf(cmd.Process.Pid)
	if !ok || again.Start != identity.Start {
		t.Fatalf("the start time must be stable: %+v then %+v", identity, again)
	}
}
