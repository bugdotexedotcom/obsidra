package enrich

import (
	"errors"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// probeGate is an HTTP transport that parks the first probe until open is
// called, so these tests never touch the network.
type probeGate struct {
	started chan struct{}
	release chan struct{}
	once    sync.Once
	calls   atomic.Int32
}

func newProbeGate() *probeGate {
	return &probeGate{started: make(chan struct{}), release: make(chan struct{})}
}

func (g *probeGate) RoundTrip(*http.Request) (*http.Response, error) {
	if g.calls.Add(1) == 1 {
		close(g.started)
	}
	<-g.release
	return nil, errors.New("probe stopped by the test gate")
}

func (g *probeGate) open() { g.once.Do(func() { close(g.release) }) }

// gatedEngine builds an engine whose probe transport is the gate. Cleanup runs
// gate.open before Engine.Close (LIFO), so a failing test cannot leave a probe
// parked while Close waits for it.
func gatedEngine(t *testing.T, gate *probeGate) *Engine {
	t.Helper()
	e := New(nil, nil, 1)
	t.Cleanup(e.Close)
	t.Cleanup(gate.open)
	e.client = &http.Client{Transport: gate}
	return e
}

func waitClosed(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
	}
}

func TestCloseWaitsForInFlightProbe(t *testing.T) {
	gate := newProbeGate()
	e := gatedEngine(t, gate)

	e.ProbeSite(1, "http://probe.test/")
	waitClosed(t, gate.started, "the probe to start")

	returned := make(chan struct{})
	go func() {
		e.Close()
		close(returned)
	}()

	select {
	case <-returned:
		t.Fatal("Close returned while a probe was still in flight")
	case <-time.After(100 * time.Millisecond):
	}

	gate.open()
	waitClosed(t, returned, "Close to return")
}

func TestNoProbeRunsAfterClose(t *testing.T) {
	gate := newProbeGate()
	e := gatedEngine(t, gate)

	e.Close()

	queued := len(e.jobs)
	e.ProbeSite(7, "http://after-close.test/")
	if got := len(e.jobs); got != queued {
		t.Fatalf("ProbeSite after Close queued a job: jobs %d -> %d", queued, got)
	}

	// Give a wrongly surviving worker a chance to pick the dropped probe up.
	time.Sleep(100 * time.Millisecond)
	if got := gate.calls.Load(); got != 0 {
		t.Fatalf("probe ran after Close returned: %d calls", got)
	}
}
