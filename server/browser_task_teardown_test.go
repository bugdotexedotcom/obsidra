package server

import (
	"context"
	"fmt"
	"testing"
	"time"
)

// Review finding wiring-05: deleting or archiving a task removed the lease row
// but left the engine process (and its in-RAM handle) running, with the row
// gone so nothing could ever close or reap it. The engine's profile holds that
// task's cookies and authenticated sessions, so it must stop with the task.

// openLiveEngine opens a session on the fixture engine and returns its lease id
// and the real engine process pid.
func openLiveEngine(t *testing.T, fixture *browserE2EFixture) (int64, int) {
	t.Helper()
	open, text, isErr := fixture.call(t, `{"action":"open","engine":"e2e-engine"}`)
	if isErr {
		t.Fatalf("open = %s", text)
	}
	status, text, isErr := fixture.call(t, fmt.Sprintf(`{"action":"status","lease_id":%d}`, open.LeaseID))
	if isErr || status.Session == nil || !status.Session.Live {
		t.Fatalf("status after open = %s", text)
	}
	if status.Session.PID <= 0 {
		t.Fatalf("a live session must report its engine pid: %s", text)
	}
	return open.LeaseID, status.Session.PID
}

// waitProcessGone waits for a pid to leave the process table.
func waitProcessGone(t *testing.T, pid int) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for e2eProcessAlive(pid) && time.Now().Before(deadline) {
		time.Sleep(100 * time.Millisecond)
	}
	if e2eProcessAlive(pid) {
		t.Fatalf("engine process %d is still running", pid)
	}
}

func TestDeleteTaskStopsTheBrowserEngine(t *testing.T) {
	fixture := newBrowserE2EFixture(t)
	leaseID, pid := openLiveEngine(t, fixture)

	stack := fixture.manager.browserSessionStackOf()
	if stack == nil {
		t.Fatal("no browser session stack")
	}

	// Delete through the manager: the path both the API and the agent use.
	if _, err := fixture.manager.DeleteTask(fixture.taskRef, DeleteTaskOptions{}); err != nil {
		t.Fatalf("delete task: %v", err)
	}

	stack.handlesMu.Lock()
	_, held := stack.handles[leaseID]
	stack.handlesMu.Unlock()
	if held {
		t.Fatal("the deleted task's browser handle is still cached")
	}
	waitProcessGone(t, pid)
}

// closeTaskEngines is what both the delete and the archive path call; this
// pins the teardown itself, since archiving needs a staged job to drive.
func TestCloseTaskEnginesStopsTheBrowserEngine(t *testing.T) {
	fixture := newBrowserE2EFixture(t)
	leaseID, pid := openLiveEngine(t, fixture)

	fixture.manager.closeTaskEngines(context.Background(), fixture.taskID)

	stack := fixture.manager.browserSessionStackOf()
	stack.handlesMu.Lock()
	_, held := stack.handles[leaseID]
	stack.handlesMu.Unlock()
	if held {
		t.Fatal("closeTaskEngines left the handle cached")
	}
	waitProcessGone(t, pid)
}
