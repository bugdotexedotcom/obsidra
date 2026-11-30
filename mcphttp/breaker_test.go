package mcphttp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// roundTripFunc adapts one function to http.RoundTripper, so a test can drive
// the RPC path without a live server.
type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// newTestClient builds a Client with the fields New() would set, plus an
// explicit breaker. Tests use it to exercise call() without a handshake.
func newTestClient(server string, transport http.RoundTripper, b *breaker) *Client {
	return &Client{
		server:   server,
		url:      "https://" + server + ".test/mcp",
		headers:  map[string]string{},
		http:     &http.Client{Transport: transport, Timeout: time.Second},
		protocol: protocolVersion,
		breaker:  b,
	}
}

func jsonRPCResponse(req *http.Request, payload any) (*http.Response, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	return &http.Response{
		StatusCode: http.StatusOK,
		Status:     "200 OK",
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(bytes.NewReader(raw)),
		Request:    req,
	}, nil
}

func jsonRPCResultResponse(req *http.Request, result any) (*http.Response, error) {
	return jsonRPCResponse(req, map[string]any{"jsonrpc": "2.0", "id": 1, "result": result})
}

func jsonRPCErrorResponse(req *http.Request, code int, message string) (*http.Response, error) {
	return jsonRPCResponse(req, map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"error":   map[string]any{"code": code, "message": message},
	})
}

// fakeClock lets the breaker tests walk through a cooling-off window without
// sleeping for the real cooldown.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newFakeClock() *fakeClock { return &fakeClock{t: time.Unix(1_700_000_000, 0)} }

func (c *fakeClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// newTrippedBreaker returns a breaker whose circuit has just opened after
// threshold transport failures.
func newTrippedBreaker(t *testing.T, threshold int, cooldown time.Duration, maxConcurrent int) (*breaker, *fakeClock) {
	t.Helper()
	clock := newFakeClock()
	b := newBreaker(threshold, cooldown, maxConcurrent)
	b.now = clock.now
	for i := 0; i < threshold; i++ {
		release, err := b.enter(t.Context())
		if err != nil {
			t.Fatalf("transport failure %d: enter() refused while the circuit was closed: %v", i+1, err)
		}
		release(errors.New("dial tcp: connection refused"))
	}
	if _, err := b.enter(t.Context()); !errors.Is(err, ErrCircuitOpen) {
		t.Fatalf("circuit after %d transport failures = %v, want ErrCircuitOpen", threshold, err)
	}
	return b, clock
}

// TestBreakerOpensAfterTransportFailuresAndFailsFast proves that consecutive
// transport failures open the circuit and that the next call is refused before
// it reaches the network.
func TestBreakerOpensAfterTransportFailuresAndFailsFast(t *testing.T) {
	var calls atomic.Int32
	c := newTestClient("breaker-open-test", roundTripFunc(func(*http.Request) (*http.Response, error) {
		calls.Add(1)
		return nil, errors.New("dial mcp.test:443: connection refused")
	}), newBreaker(2, time.Minute, 4))
	ctx := t.Context()

	for attempt := 1; attempt <= 2; attempt++ {
		if _, err := c.call(ctx, "tools/list", nil); err == nil {
			t.Fatalf("transport failure %d: call returned a nil error", attempt)
		}
	}
	before := calls.Load()
	_, err := c.call(ctx, "tools/list", nil)
	if !errors.Is(err, ErrCircuitOpen) {
		t.Fatalf("call after the threshold = %v, want ErrCircuitOpen", err)
	}
	if !strings.Contains(err.Error(), "switch method or retry later") {
		t.Fatalf("circuit-open error = %q, want an actionable hint", err)
	}
	if after := calls.Load(); after != before {
		t.Fatalf("the refused call performed %d network request(s), want 0", after-before)
	}
}

// TestBreakerHalfOpenProbeIsExclusiveAndSuccessCloses proves that the cooldown
// admits exactly one probe and that a successful probe closes the circuit.
func TestBreakerHalfOpenProbeIsExclusiveAndSuccessCloses(t *testing.T) {
	b, clock := newTrippedBreaker(t, 2, time.Minute, 8)
	ctx := t.Context()

	clock.advance(time.Minute)
	probe, err := b.enter(ctx)
	if err != nil {
		t.Fatalf("first call after the cooldown = %v, want the half-open probe admitted", err)
	}
	if _, err := b.enter(ctx); !errors.Is(err, ErrCircuitOpen) {
		t.Fatalf("second call while the probe is in flight = %v, want ErrCircuitOpen", err)
	}

	probe(nil)

	release, err := b.enter(ctx)
	if err != nil {
		t.Fatalf("call after a successful probe = %v, want the circuit closed", err)
	}
	release(nil)
}

// TestBreakerFailedProbeReopensCircuit proves that a failed half-open probe
// re-opens the circuit for a fresh cooldown.
func TestBreakerFailedProbeReopensCircuit(t *testing.T) {
	b, clock := newTrippedBreaker(t, 2, time.Minute, 8)
	ctx := t.Context()

	clock.advance(time.Minute)
	probe, err := b.enter(ctx)
	if err != nil {
		t.Fatalf("half-open probe = %v, want admitted", err)
	}
	probe(errors.New("tls handshake timeout"))

	if _, err := b.enter(ctx); !errors.Is(err, ErrCircuitOpen) {
		t.Fatalf("call after a failed probe = %v, want the circuit re-opened", err)
	}
	clock.advance(30 * time.Second)
	if _, err := b.enter(ctx); !errors.Is(err, ErrCircuitOpen) {
		t.Fatal("the circuit closed before the new cooldown elapsed")
	}
	clock.advance(30 * time.Second)
	release, err := b.enter(ctx)
	if err != nil {
		t.Fatalf("probe after the new cooldown = %v, want admitted", err)
	}
	release(nil)
}

// TestBreakerJSONRPCErrorsDoNotOpenCircuit proves that a server answering with
// a JSON-RPC error is alive and must not be marked down.
func TestBreakerJSONRPCErrorsDoNotOpenCircuit(t *testing.T) {
	b := newBreaker(2, time.Minute, 4)
	c := newTestClient("breaker-rpc-error-test", roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return jsonRPCErrorResponse(r, -32001, "tool backend failed")
	}), b)
	ctx := t.Context()

	for attempt := 1; attempt <= 4; attempt++ {
		_, err := c.call(ctx, "tools/call", nil)
		var rpc *rpcError
		if !errors.As(err, &rpc) {
			t.Fatalf("protocol error %d = %v, want *rpcError", attempt, err)
		}
	}
	release, err := b.enter(ctx)
	if err != nil {
		t.Fatalf("JSON-RPC errors opened the circuit: %v", err)
	}
	release(nil)
}

// TestBreakerCallerCancellationDoesNotOpenCircuit proves that a worker
// cancelling its own calls cannot open the circuit for every other worker.
func TestBreakerCallerCancellationDoesNotOpenCircuit(t *testing.T) {
	b := newBreaker(2, time.Minute, 4)
	started := make(chan struct{}, 1)
	c := newTestClient("breaker-cancel-test", roundTripFunc(func(r *http.Request) (*http.Response, error) {
		started <- struct{}{}
		<-r.Context().Done()
		return nil, r.Context().Err()
	}), b)
	ctx := t.Context()

	for attempt := 1; attempt <= 4; attempt++ {
		callCtx, cancel := context.WithCancel(ctx)
		done := make(chan error, 1)
		go func() {
			_, err := c.call(callCtx, "tools/list", nil)
			done <- err
		}()
		<-started
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatalf("cancelled call %d = %v, want context.Canceled", attempt, err)
		}
	}
	release, err := b.enter(ctx)
	if err != nil {
		t.Fatalf("cancelled calls opened the circuit: %v", err)
	}
	release(nil)
}

// TestBreakerConcurrencyCapBlocksSecondCall proves that the per-server
// semaphore serializes calls past the configured cap.
func TestBreakerConcurrencyCapBlocksSecondCall(t *testing.T) {
	var mu sync.Mutex
	inFlight, maxInFlight, starts := 0, 0, 0
	started := make(chan struct{}, 2)
	release := make(chan struct{})
	c := newTestClient("breaker-cap-test", roundTripFunc(func(r *http.Request) (*http.Response, error) {
		mu.Lock()
		inFlight++
		starts++
		if inFlight > maxInFlight {
			maxInFlight = inFlight
		}
		mu.Unlock()
		started <- struct{}{}
		<-release
		mu.Lock()
		inFlight--
		mu.Unlock()
		return jsonRPCResultResponse(r, map[string]any{})
	}), newBreaker(5, time.Minute, 1))
	ctx := t.Context()

	first := make(chan error, 1)
	go func() {
		_, err := c.call(ctx, "tools/list", nil)
		first <- err
	}()
	<-started

	second := make(chan error, 1)
	go func() {
		_, err := c.call(ctx, "tools/call", nil)
		second <- err
	}()
	select {
	case err := <-second:
		t.Fatalf("second call returned before the first finished, concurrency cap not enforced: %v", err)
	case <-time.After(20 * time.Millisecond):
	}
	mu.Lock()
	reached := starts
	mu.Unlock()
	if reached != 1 {
		t.Fatalf("%d calls reached the server while one was in flight, want 1", reached)
	}

	close(release)
	if err := <-first; err != nil {
		t.Fatalf("first call = %v, want success", err)
	}
	if err := <-second; err != nil {
		t.Fatalf("second call = %v, want success after the first released the slot", err)
	}
	mu.Lock()
	peak := maxInFlight
	mu.Unlock()
	if peak != 1 {
		t.Fatalf("peak concurrent calls = %d, want 1", peak)
	}
}

// TestNilOrZeroBreakerIsDisabled proves the opt-out: a nil breaker and the zero
// value both preserve the client's pre-breaker behaviour.
func TestNilOrZeroBreakerIsDisabled(t *testing.T) {
	for _, tc := range []struct {
		name    string
		breaker *breaker
	}{
		{name: "nil", breaker: nil},
		{name: "zero", breaker: &breaker{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			c := newTestClient("breaker-disabled-"+tc.name, roundTripFunc(func(r *http.Request) (*http.Response, error) {
				calls.Add(1)
				return jsonRPCResultResponse(r, map[string]any{})
			}), tc.breaker)
			for attempt := 1; attempt <= 3; attempt++ {
				if _, err := c.call(t.Context(), "tools/list", nil); err != nil {
					t.Fatalf("call %d = %v, want success with a disabled breaker", attempt, err)
				}
			}
			if got := calls.Load(); got != 3 {
				t.Fatalf("%d calls reached the transport, want 3", got)
			}
		})
	}
}

// TestBreakerRegistrySharesAndSeparatesServerIdentities proves the process-wide
// registry is keyed by server name, endpoint and header set.
func TestBreakerRegistrySharesAndSeparatesServerIdentities(t *testing.T) {
	const server, endpoint = "breaker-registry-test", "https://mcp.registry.test/mcp"
	headers := func(auth string) map[string]string {
		return map[string]string{"Authorization": auth, "X-Tenant": "a"}
	}
	base := breakerFor(server, endpoint, headers("Bearer one"))
	if again := breakerFor(server, endpoint, map[string]string{"X-Tenant": "a", "Authorization": "Bearer one"}); again != base {
		t.Fatal("same identity with the header map built in a different order got a different breaker")
	}
	for _, tc := range []struct {
		name string
		got  *breaker
	}{
		{"different header value", breakerFor(server, endpoint, headers("Bearer two"))},
		{"different endpoint", breakerFor(server, endpoint+"/v2", headers("Bearer one"))},
		{"different server name", breakerFor(server+"-2", endpoint, headers("Bearer one"))},
		{"no headers", breakerFor(server, endpoint, nil)},
	} {
		if tc.got == base {
			t.Fatalf("%s shared the breaker, want a distinct server identity", tc.name)
		}
	}
}

// TestNewFailsFastWhenServerCircuitOpen proves New() consults the shared breaker
// for its server identity and does not burn the handshake retry backoff on a
// server whose circuit is already open.
func TestNewFailsFastWhenServerCircuitOpen(t *testing.T) {
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		http.Error(w, "unreachable", http.StatusServiceUnavailable)
	}))
	t.Cleanup(srv.Close)

	server := "breaker-new-test"
	identity := breakerFor(server, srv.URL, nil)
	for i := 0; i < breakerFailureThreshold; i++ {
		release, err := identity.enter(t.Context())
		if err != nil {
			t.Fatalf("pre-trip enter %d: %v", i+1, err)
		}
		release(errors.New("dial tcp: connection refused"))
	}

	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	start := time.Now()
	_, err := New(ctx, server, srv.URL, nil, false)
	if !errors.Is(err, ErrCircuitOpen) {
		t.Fatalf("New() with an open circuit = %v, want ErrCircuitOpen", err)
	}
	if got := requests.Load(); got != 0 {
		t.Fatalf("New() reached the network %d time(s) with the circuit open, want 0", got)
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("New() took %v to fail, it must not sleep through the handshake retry backoff", elapsed)
	}
}
