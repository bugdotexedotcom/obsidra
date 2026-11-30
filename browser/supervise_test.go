package browser

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"obsidra/db"
)

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

// supStatusCall is one recorded lease status transition.
type supStatusCall struct {
	ID     int64
	Status string
	Detail string
}

// supFakeStore is the in-memory lease store the supervision tests use instead
// of PostgreSQL. Its recorded calls are exactly the DB writes the supervisor
// performs, which is also the canary sweep's view of that surface.
type supFakeStore struct {
	mu    sync.Mutex
	calls []supStatusCall
}

func (f *supFakeStore) SetStatus(id int64, status, detail string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, supStatusCall{ID: id, Status: status, Detail: detail})
	return nil
}

func (f *supFakeStore) snapshot() []supStatusCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]supStatusCall(nil), f.calls...)
}

func (f *supFakeStore) withStatus(status string) []supStatusCall {
	var out []supStatusCall
	for _, call := range f.snapshot() {
		if call.Status == status {
			out = append(out, call)
		}
	}
	return out
}

func (f *supFakeStore) last() (supStatusCall, bool) {
	calls := f.snapshot()
	if len(calls) == 0 {
		return supStatusCall{}, false
	}
	return calls[len(calls)-1], true
}

// supFakeSession is the backend session the fake engine answers with.
type supFakeSession struct {
	mu        sync.Mutex
	closed    bool
	navigated []string
}

func (s *supFakeSession) Capabilities() Capabilities { return Capabilities{StorageState: true} }

func (s *supFakeSession) Navigate(ctx context.Context, url string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.navigated = append(s.navigated, url)
	return nil
}

func (s *supFakeSession) Evaluate(ctx context.Context, expr string) (json.RawMessage, error) {
	return json.RawMessage("null"), nil
}

func (s *supFakeSession) Screenshot(ctx context.Context, opts ScreenshotOptions) (Artifact, error) {
	return Artifact{MIME: "image/png"}, nil
}

func (s *supFakeSession) StorageState(ctx context.Context) ([]byte, error) {
	return []byte(`{"cookies":[],"origins":[]}`), nil
}

func (s *supFakeSession) SetStorageState(ctx context.Context, state []byte) error { return nil }

func (s *supFakeSession) Close(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	return nil
}

func (s *supFakeSession) isClosed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed
}

func (s *supFakeSession) navigationCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.navigated)
}

// supFakeBackend is a launchable test engine. It records every session config
// it is handed, which is where the canary test reads the minted bearers from.
// startDelay holds a Start call open, which parks the session in the window
// between publication and completed supervision bookkeeping.
type supFakeBackend struct {
	name       string
	plan       func(cfg SessionConfig) LaunchSpec
	startErr   error
	startDelay time.Duration

	mu       sync.Mutex
	configs  []SessionConfig
	sessions []*supFakeSession
	starts   int
}

func (b *supFakeBackend) Name() string { return b.name }

func (b *supFakeBackend) Start(ctx context.Context, cfg SessionConfig) (Session, error) {
	if b.startDelay > 0 {
		time.Sleep(b.startDelay)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.starts++
	if b.startErr != nil {
		return nil, b.startErr
	}
	b.configs = append(b.configs, cfg)
	session := &supFakeSession{}
	b.sessions = append(b.sessions, session)
	return session, nil
}

func (b *supFakeBackend) LaunchPlan(cfg SessionConfig) LaunchSpec { return b.plan(cfg) }

func (b *supFakeBackend) lastConfig() SessionConfig {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.configs) == 0 {
		return SessionConfig{}
	}
	return b.configs[len(b.configs)-1]
}

func (b *supFakeBackend) lastSession() *supFakeSession {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.sessions) == 0 {
		return nil
	}
	return b.sessions[len(b.sessions)-1]
}

// supPlainBackend implements Backend without LaunchPlanner: an externally
// managed engine the supervisor must refuse to launch honestly.
type supPlainBackend struct{ name string }

func (b *supPlainBackend) Name() string { return b.name }

func (b *supPlainBackend) Start(ctx context.Context, cfg SessionConfig) (Session, error) {
	return &supFakeSession{}, nil
}

// supCountingLauncher wraps a real launcher and records every start, so the
// restart tests can bound exactly how often the engine was relaunched.
type supCountingLauncher struct {
	inner Launcher

	mu    sync.Mutex
	at    []time.Time
	procs []LiveProcess
}

func (c *supCountingLauncher) Name() string { return c.inner.Name() }

func (c *supCountingLauncher) Start(ctx context.Context, spec LaunchSpec) (LiveProcess, error) {
	proc, err := c.inner.Start(ctx, spec)
	c.mu.Lock()
	c.at = append(c.at, time.Now())
	c.procs = append(c.procs, proc)
	c.mu.Unlock()
	return proc, err
}

func (c *supCountingLauncher) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.at)
}

func (c *supCountingLauncher) startedAt(i int) time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.at[i]
}

func (c *supCountingLauncher) procAt(i int) LiveProcess {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.procs[i]
}

// supFailAfterLauncher lets the first N starts through and refuses every
// later one, pinning that a failed relaunch consumes restart budget instead
// of looping forever.
type supFailAfterLauncher struct {
	inner Launcher
	allow int

	mu   sync.Mutex
	used int
}

func (c *supFailAfterLauncher) Name() string { return c.inner.Name() }

func (c *supFailAfterLauncher) Start(ctx context.Context, spec LaunchSpec) (LiveProcess, error) {
	c.mu.Lock()
	c.used++
	used := c.used
	c.mu.Unlock()
	if used > c.allow {
		return nil, errors.New("browser test: relaunch refused")
	}
	return c.inner.Start(ctx, spec)
}

// supFakeDocker answers docker CLI argv in memory: run registers a running
// container, rm -f removes it, inspect reports the recorded state. No docker
// binary is ever invoked.
type supFakeDocker struct {
	mu     sync.Mutex
	calls  [][]string
	status map[string]string
	pids   map[string]int
	exits  map[string]int
}

func newSupFakeDocker() *supFakeDocker {
	return &supFakeDocker{
		status: map[string]string{},
		pids:   map[string]int{},
		exits:  map[string]int{},
	}
}

func supArgAfter(args []string, flag string) string {
	for i := 0; i+1 < len(args); i++ {
		if args[i] == flag {
			return args[i+1]
		}
	}
	return ""
}

func (f *supFakeDocker) run(ctx context.Context, args ...string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, append([]string(nil), args...))
	switch args[0] {
	case "run":
		name := supArgAfter(args, "--name")
		if name == "" {
			return "", errors.New("browser test: docker run without --name")
		}
		f.status[name] = "running"
		f.pids[name] = 4242
		return "container-" + name, nil
	case "rm":
		name := args[len(args)-1]
		f.status[name] = "gone"
		return name, nil
	case "port":
		// docker port <name> <port>/tcp answers one "host:port" line per binding.
		return "127.0.0.1:49153", nil
	case "inspect":
		name := args[len(args)-1]
		format := args[2]
		state, ok := f.status[name]
		if !ok || state == "gone" {
			return "", fmt.Errorf("Error: No such object: %s", name)
		}
		switch format {
		case "{{.State.Pid}}":
			return strconv.Itoa(f.pids[name]), nil
		case "{{.State.Status}}":
			return state, nil
		case "{{.State.ExitCode}}":
			return strconv.Itoa(f.exits[name]), nil
		}
	}
	return "", fmt.Errorf("browser test: unexpected docker argv %v", args)
}

func (f *supFakeDocker) setExited(name string, code int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.status[name] = "exited"
	f.exits[name] = code
}

func (f *supFakeDocker) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func (f *supFakeDocker) callAt(i int) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls[i]...)
}

func (f *supFakeDocker) callsWithVerb(verb string) [][]string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out [][]string
	for _, call := range f.calls {
		if call[0] == verb {
			out = append(out, append([]string(nil), call...))
		}
	}
	return out
}

// ---------------------------------------------------------------------------
// Real-subprocess helpers
// ---------------------------------------------------------------------------

func supTestLease(t *testing.T, id int64, engine string) db.BrowserLease {
	t.Helper()
	return db.BrowserLease{
		ID:           id,
		TaskID:       3,
		Engine:       engine,
		ProfilePath:  "profiles/task-3/main",
		Owner:        "supervisor-test",
		Status:       db.BrowserLeaseStatusActive,
		ArtifactRoot: t.TempDir(),
		Endpoint:     map[string]any{},
	}
}

// supShellSpec builds a local launch spec running one script under /bin/sh.
func supShellSpec(script string) LaunchSpec {
	return LaunchSpec{Command: "/bin/sh", Args: []string{"-c", script}}
}

// supSleeperPlan is the plan every sleeper-based fake engine uses: a real
// /bin/sh subprocess carrying the session bearers in its environment, the
// same way a real engine receives its tokens.
func supSleeperPlan(script string) func(cfg SessionConfig) LaunchSpec {
	return func(cfg SessionConfig) LaunchSpec {
		spec := supShellSpec(script)
		spec.Env = []string{"FAKE_ENGINE_CDP_TOKEN=" + cfg.BearerCDP, "FAKE_ENGINE_MCP_TOKEN=" + cfg.BearerMCP}
		return spec
	}
}

func supWaitFor(t *testing.T, what string, deadline time.Duration, cond func() bool) {
	t.Helper()
	limit := time.Now().Add(deadline)
	for time.Now().Before(limit) {
		if cond() {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out after %s waiting for %s", deadline, what)
}

func supWaitDone(t *testing.T, done <-chan struct{}, deadline time.Duration) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(deadline):
		t.Fatalf("done channel was not closed within %s", deadline)
	}
}

// supPSStat returns the ps state of one pid: "" once the pid is gone from the
// table, and a "Z" prefix while it is an unreaped zombie. It shells out to
// the real ps binary.
func supPSStat(pid int) string {
	out, err := exec.Command("ps", "-o", "stat=", "-p", strconv.Itoa(pid)).Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func supPSAlive(pid int) bool {
	state := supPSStat(pid)
	return state != "" && !strings.HasPrefix(state, "Z")
}

// supReadChildPIDs waits until the engine's pid file carries the expected
// number of descendant pids; the shell appends them one line at a time, so
// the file existing is not yet the file being complete.
func supReadChildPIDs(t *testing.T, path string, want int) []int {
	t.Helper()
	supWaitFor(t, fmt.Sprintf("child pid file %s with %d pids", path, want), 10*time.Second, func() bool {
		raw, err := os.ReadFile(path)
		return err == nil && len(strings.Fields(string(raw))) >= want
	})
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read child pid file: %v", err)
	}
	var pids []int
	for _, line := range strings.Fields(string(raw)) {
		pid, err := strconv.Atoi(line)
		if err != nil {
			t.Fatalf("child pid file carries %q: %v", line, err)
		}
		pids = append(pids, pid)
	}
	return pids
}

// supAlwaysShutdown guarantees no real sleep process outlives a failed test.
func supAlwaysShutdown(t *testing.T, s *Supervisor) {
	t.Helper()
	t.Cleanup(func() { _ = s.Shutdown(context.Background()) })
}

// ---------------------------------------------------------------------------
// Launch, sidecar custody, clean close
// ---------------------------------------------------------------------------

func TestSupervisorLaunchWritesCrashCustodySidecar(t *testing.T) {
	store := &supFakeStore{}
	backend := &supFakeBackend{name: "fake-engine", plan: supSleeperPlan("sleep 300")}
	sup := NewSupervisor(store, map[string]Backend{"fake-engine": backend}, SuperviseOptions{
		WatchdogInterval: time.Second,
		MaxRestarts:      1,
		BackoffBase:      10 * time.Millisecond,
	})
	supAlwaysShutdown(t, sup)
	lease := supTestLease(t, 11, "fake-engine")

	sess, err := sup.Launch(context.Background(), lease)
	if err != nil {
		t.Fatalf("launch: %v", err)
	}
	pid := sess.PID()
	if pid <= 0 {
		t.Fatalf("engine pid must be positive, got %d", pid)
	}
	supWaitFor(t, "engine process to run", 10*time.Second, func() bool { return supPSAlive(pid) })

	sidecarPath := filepath.Join(lease.ArtifactRoot, SupervisorSidecarFile)
	info, err := os.Stat(sidecarPath)
	if err != nil {
		t.Fatalf("sidecar must exist at launch: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("sidecar mode must be 0600, got %o", perm)
	}
	rootInfo, err := os.Stat(lease.ArtifactRoot)
	if err != nil {
		t.Fatalf("artifact root: %v", err)
	}
	if perm := rootInfo.Mode().Perm(); perm != 0o700 {
		t.Fatalf("artifact root mode must be 0700, got %o", perm)
	}

	sc, err := ReadSupervisorSidecar(lease.ArtifactRoot)
	if err != nil {
		t.Fatalf("read sidecar: %v", err)
	}
	cfg := backend.lastConfig()
	if sc.LeaseID != lease.ID || sc.Engine != "fake-engine" || sc.Launcher != "local" {
		t.Fatalf("sidecar identity mismatch: %+v", sc)
	}
	if sc.PID != pid || sc.PGID != pid {
		t.Fatalf("sidecar must record the engine pid and its process group, got pid=%d pgid=%d want %d", sc.PID, sc.PGID, pid)
	}
	if sc.Restarts != 0 {
		t.Fatalf("fresh sidecar must record zero restarts, got %d", sc.Restarts)
	}
	if sc.UpdatedAt.IsZero() {
		t.Fatal("sidecar must record an update time")
	}
	if sc.BearerCDP != cfg.BearerCDP || sc.BearerMCP != cfg.BearerMCP {
		t.Fatal("sidecar must carry both session bearers for crash custody")
	}
	if sc.Spec.Command != "/bin/sh" || len(sc.Spec.Env) != 2 {
		t.Fatalf("sidecar must carry the launch spec, got %+v", sc.Spec)
	}

	raw, err := os.ReadFile(sidecarPath)
	if err != nil {
		t.Fatalf("read raw sidecar: %v", err)
	}
	if !strings.Contains(string(raw), cfg.BearerCDP) || !strings.Contains(string(raw), cfg.BearerMCP) {
		t.Fatal("the sidecar bytes must actually hold the bearers it reports")
	}

	select {
	case <-sess.Done():
		t.Fatal("done must stay open while the engine is alive")
	default:
	}

	if err := sess.Close(context.Background()); err != nil {
		t.Fatalf("close: %v", err)
	}
	supWaitFor(t, "engine process to be reaped", 10*time.Second, func() bool { return supPSStat(pid) == "" })
	supWaitDone(t, sess.Done(), time.Second)
	if _, err := os.Stat(sidecarPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("clean close must remove the sidecar so no stale custody survives, stat err=%v", err)
	}
	if calls := store.snapshot(); len(calls) != 0 {
		t.Fatalf("clean close must not record lease status, got %v", calls)
	}
}

func TestSupervisorSessionDelegatesToBackendSession(t *testing.T) {
	store := &supFakeStore{}
	backend := &supFakeBackend{name: "fake-engine", plan: supSleeperPlan("sleep 300")}
	sup := NewSupervisor(store, map[string]Backend{"fake-engine": backend}, SuperviseOptions{})
	supAlwaysShutdown(t, sup)
	sess, err := sup.Launch(context.Background(), supTestLease(t, 12, "fake-engine"))
	if err != nil {
		t.Fatalf("launch: %v", err)
	}
	ctx := context.Background()
	if err := sess.Navigate(ctx, "https://scope.test/delegate"); err != nil {
		t.Fatalf("navigate: %v", err)
	}
	if got := backend.lastSession().navigationCount(); got != 1 {
		t.Fatalf("navigate must reach the backend session, recorded %d", got)
	}
	if _, err := sess.Evaluate(ctx, "1+1"); err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	if caps := sess.Capabilities(); !caps.StorageState {
		t.Fatalf("capabilities must come from the backend session, got %+v", caps)
	}
	if _, err := sess.StorageState(ctx); err != nil {
		t.Fatalf("storage state: %v", err)
	}
	if err := sess.SetStorageState(ctx, []byte(`{"cookies":[],"origins":[]}`)); err != nil {
		t.Fatalf("set storage state: %v", err)
	}
	if _, err := sess.Screenshot(ctx, ScreenshotOptions{}); err != nil {
		t.Fatalf("screenshot: %v", err)
	}
	if err := sess.Close(ctx); err != nil {
		t.Fatalf("close: %v", err)
	}
	if !backend.lastSession().isClosed() {
		t.Fatal("close must reach the backend session")
	}
}

func TestSupervisorLaunchRejectsInvalidInput(t *testing.T) {
	store := &supFakeStore{}
	launchable := &supFakeBackend{name: "fake-engine", plan: supSleeperPlan("sleep 300")}
	plain := &supPlainBackend{name: "plain-engine"}
	counting := &supCountingLauncher{inner: NewLocalProcessLauncher()}
	sup := NewSupervisor(store, map[string]Backend{"fake-engine": launchable, "plain-engine": plain}, SuperviseOptions{})
	sup.UseLauncher(counting)
	supAlwaysShutdown(t, sup)
	ctx := context.Background()

	if _, err := sup.Launch(ctx, supTestLease(t, 1, "missing-engine")); !errors.Is(err, ErrSupervisorUnknownEngine) {
		t.Fatalf("unknown engine must fail typed, got %v", err)
	}
	if _, err := sup.Launch(ctx, supTestLease(t, 2, "plain-engine")); !errors.Is(err, ErrSupervisorNotLaunchable) {
		t.Fatalf("backend without a launch plan must fail typed, got %v", err)
	}
	bare := supTestLease(t, 3, "fake-engine")
	bare.ArtifactRoot = ""
	if _, err := sup.Launch(ctx, bare); !errors.Is(err, ErrBackendConfig) {
		t.Fatalf("lease without artifact root must fail typed, got %v", err)
	}

	// Crash custody is mandatory: a lease whose sidecar cannot be written
	// must never leave a running engine behind.
	blocked := supTestLease(t, 4, "fake-engine")
	blocker := filepath.Join(t.TempDir(), "blocker")
	if err := os.WriteFile(blocker, []byte("file"), 0o600); err != nil {
		t.Fatal(err)
	}
	blocked.ArtifactRoot = filepath.Join(blocker, "nested")
	if _, err := sup.Launch(ctx, blocked); !errors.Is(err, ErrSidecarWrite) {
		t.Fatalf("unwritable custody root must fail typed, got %v", err)
	}
	if got := counting.count(); got != 1 {
		t.Fatalf("the blocked launch must have started exactly one process, got %d", got)
	}
	supWaitFor(t, "blocked launch process to be reaped", 10*time.Second, func() bool {
		return counting.procAt(0).Exited()
	})

	lease := supTestLease(t, 5, "fake-engine")
	if _, err := sup.Launch(ctx, lease); err != nil {
		t.Fatalf("launch: %v", err)
	}
	if _, err := sup.Launch(ctx, lease); !errors.Is(err, ErrSupervisorLeaseHeld) {
		t.Fatalf("a second supervised session for one lease must fail typed, got %v", err)
	}
	if err := sup.Shutdown(ctx); err != nil {
		t.Fatalf("shutdown: %v", err)
	}
	if _, err := sup.Launch(ctx, supTestLease(t, 6, "fake-engine")); !errors.Is(err, ErrSupervisorShutdown) {
		t.Fatalf("launch after shutdown must fail typed, got %v", err)
	}
	if calls := store.snapshot(); len(calls) != 0 {
		t.Fatalf("refused launches must not record lease status, got %v", calls)
	}
}

func TestSupervisorLaunchCleansUpWhenBackendStartFails(t *testing.T) {
	store := &supFakeStore{}
	refused := errors.New("browser test: engine refused the session")
	backend := &supFakeBackend{name: "fake-engine", plan: supSleeperPlan("sleep 300"), startErr: refused}
	counting := &supCountingLauncher{inner: NewLocalProcessLauncher()}
	sup := NewSupervisor(store, map[string]Backend{"fake-engine": backend}, SuperviseOptions{})
	sup.UseLauncher(counting)
	supAlwaysShutdown(t, sup)
	lease := supTestLease(t, 44, "fake-engine")

	if _, err := sup.Launch(context.Background(), lease); !errors.Is(err, refused) {
		t.Fatalf("backend refusal must surface, got %v", err)
	}
	if got := counting.count(); got != 1 {
		t.Fatalf("exactly one process must have been started, got %d", got)
	}
	supWaitFor(t, "engine process to be killed and reaped", 10*time.Second, func() bool {
		return counting.procAt(0).Exited()
	})
	if _, err := os.Stat(filepath.Join(lease.ArtifactRoot, SupervisorSidecarFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("failed launch must remove the sidecar, stat err=%v", err)
	}
	if calls := store.snapshot(); len(calls) != 0 {
		t.Fatalf("failed launch must not record lease status, got %v", calls)
	}
	if reports, err := sup.Health(context.Background()); err != nil || len(reports) != 0 {
		t.Fatalf("failed launch must leave no tracked session, got %v err=%v", reports, err)
	}
}

// TestSupervisorShutdownConcurrentWithLaunchDoesNotPanicOrLeak races
// Shutdown against Launch on fresh supervisors, through both the success
// path and the failing-backend path: the launch may win and be torn down,
// or lose to shutdown, but the process must never panic on a
// half-initialized session and no engine process may survive the race.
func TestSupervisorShutdownConcurrentWithLaunchDoesNotPanicOrLeak(t *testing.T) {
	ctx := context.Background()
	refused := errors.New("browser test: engine refused the session")
	var launchers []*supCountingLauncher

	raceOne := func(backend Backend, leaseID int64, accept func(error) bool) {
		counting := &supCountingLauncher{inner: NewLocalProcessLauncher()}
		launchers = append(launchers, counting)
		sup := NewSupervisor(&supFakeStore{}, map[string]Backend{"fake-engine": backend}, SuperviseOptions{
			WatchdogInterval: 25 * time.Millisecond,
			MaxRestarts:      1,
			BackoffBase:      5 * time.Millisecond,
		})
		sup.UseLauncher(counting)
		supAlwaysShutdown(t, sup)
		lease := supTestLease(t, leaseID, "fake-engine")

		var wg sync.WaitGroup
		start := make(chan struct{})
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			if _, err := sup.Launch(ctx, lease); !accept(err) {
				t.Errorf("lease %d: unexpected launch outcome: %v", leaseID, err)
			}
		}()
		go func() {
			defer wg.Done()
			<-start
			// The small head start lets the launch publish its session and
			// enter the backend start delay, so the shutdown lands inside
			// the mid-launch window instead of always beating the insert.
			time.Sleep(2 * time.Millisecond)
			_ = sup.Shutdown(ctx)
		}()
		close(start)
		wg.Wait()
	}

	for round := 0; round < 20; round++ {
		healthy := &supFakeBackend{name: "fake-engine", plan: supSleeperPlan("sleep 300"), startDelay: 10 * time.Millisecond}
		raceOne(healthy, int64(600+round), func(err error) bool {
			return err == nil || errors.Is(err, ErrSupervisorShutdown)
		})
		failing := &supFakeBackend{name: "fake-engine", plan: supSleeperPlan("sleep 300"), startErr: refused, startDelay: 10 * time.Millisecond}
		raceOne(failing, int64(700+round), func(err error) bool {
			return errors.Is(err, refused) || errors.Is(err, ErrSupervisorShutdown)
		})
	}

	for _, counting := range launchers {
		for i := 0; i < counting.count(); i++ {
			proc := counting.procAt(i)
			if proc == nil {
				continue
			}
			supWaitFor(t, "raced engine to be reaped", 10*time.Second, proc.Exited)
		}
	}
}

// TestSupervisorConcurrentLaunchOneLeaseTracksExactlyOneSession fires many
// concurrent launches at one lease. The plan sleeps briefly so every racer
// sits between the fast held check and the map insert at once: the insert
// re-check must keep exactly one session, refuse every loser with the typed
// error, and never start a second engine process.
func TestSupervisorConcurrentLaunchOneLeaseTracksExactlyOneSession(t *testing.T) {
	store := &supFakeStore{}
	backend := &supFakeBackend{name: "fake-engine", plan: func(cfg SessionConfig) LaunchSpec {
		time.Sleep(25 * time.Millisecond)
		return supSleeperPlan("sleep 300")(cfg)
	}}
	counting := &supCountingLauncher{inner: NewLocalProcessLauncher()}
	sup := NewSupervisor(store, map[string]Backend{"fake-engine": backend}, SuperviseOptions{})
	sup.UseLauncher(counting)
	supAlwaysShutdown(t, sup)
	lease := supTestLease(t, 62, "fake-engine")

	type launchResult struct {
		session LiveSession
		err     error
	}
	const racers = 12
	results := make(chan launchResult, racers)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < racers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			session, err := sup.Launch(context.Background(), lease)
			results <- launchResult{session: session, err: err}
		}()
	}
	close(start)
	wg.Wait()
	close(results)

	var winners []LiveSession
	losers := 0
	for result := range results {
		switch {
		case result.err == nil:
			winners = append(winners, result.session)
		case errors.Is(result.err, ErrSupervisorLeaseHeld):
			losers++
		default:
			t.Fatalf("concurrent launch produced an unexpected error: %v", result.err)
		}
	}
	if len(winners) != 1 {
		t.Fatalf("exactly one launch may win the lease, got %d", len(winners))
	}
	if losers != racers-1 {
		t.Fatalf("every other launch must lose with the typed held error, got %d of %d", losers, racers-1)
	}
	if got := counting.count(); got != 1 {
		t.Fatalf("exactly one engine process may be started for one lease, got %d", got)
	}

	winner := winners[0]
	supWaitFor(t, "winning engine to run", 10*time.Second, func() bool { return supPSAlive(winner.PID()) })
	reports, err := sup.Health(context.Background())
	if err != nil || len(reports) != 1 || !reports[0].Alive || reports[0].LeaseID != lease.ID {
		t.Fatalf("one healthy session must be tracked, got %v err=%v", reports, err)
	}
	if reports[0].PID != winner.PID() {
		t.Fatalf("the tracked session must be the winning engine, report pid=%d winner pid=%d", reports[0].PID, winner.PID())
	}
	pid := winner.PID()
	if err := sup.Shutdown(context.Background()); err != nil {
		t.Fatalf("shutdown: %v", err)
	}
	supWaitFor(t, "winning engine to be reaped", 10*time.Second, func() bool { return supPSStat(pid) == "" })
}

func TestReadSupervisorSidecarErrors(t *testing.T) {
	root := t.TempDir()
	if _, err := ReadSupervisorSidecar(root); !errors.Is(err, ErrSidecarMissing) {
		t.Fatalf("missing sidecar must fail typed, got %v", err)
	}
	path := filepath.Join(root, SupervisorSidecarFile)
	if err := os.WriteFile(path, []byte(`{not json`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadSupervisorSidecar(root); !errors.Is(err, ErrSidecarInvalid) {
		t.Fatalf("corrupt sidecar must fail typed, got %v", err)
	}
}

// ---------------------------------------------------------------------------
// Watchdog: kill mid-session, bounded restarts with backoff, honest failure
// ---------------------------------------------------------------------------

func TestSupervisorKillMidSessionRestartsWithBackoffUntilExhausted(t *testing.T) {
	store := &supFakeStore{}
	backend := &supFakeBackend{name: "fake-engine", plan: supSleeperPlan("sleep 300")}
	counting := &supCountingLauncher{inner: NewLocalProcessLauncher()}
	sup := NewSupervisor(store, map[string]Backend{"fake-engine": backend}, SuperviseOptions{
		WatchdogInterval: 60 * time.Millisecond,
		MaxRestarts:      2,
		BackoffBase:      50 * time.Millisecond,
	})
	sup.UseLauncher(counting)
	supAlwaysShutdown(t, sup)
	lease := supTestLease(t, 21, "fake-engine")
	ctx := context.Background()

	sess, err := sup.Launch(ctx, lease)
	if err != nil {
		t.Fatalf("launch: %v", err)
	}
	first := sess.PID()
	supWaitFor(t, "engine to run", 10*time.Second, func() bool { return supPSAlive(first) })
	if got := counting.count(); got != 1 {
		t.Fatalf("initial launch must start one process, got %d", got)
	}

	// First death: restart within budget, after at least one base backoff.
	syscall.Kill(first, syscall.SIGKILL)
	supWaitFor(t, "first restart", 10*time.Second, func() bool {
		pid := sess.PID()
		return pid != 0 && pid != first && supPSAlive(pid)
	})
	second := sess.PID()
	if gap := counting.startedAt(1).Sub(counting.startedAt(0)); gap < 50*time.Millisecond || gap > 8*time.Second {
		t.Fatalf("first restart must respect the base backoff, gap=%s", gap)
	}
	if degraded := store.withStatus(db.BrowserLeaseStatusDegraded); len(degraded) == 0 {
		t.Fatal("a crash within budget must be recorded as degraded")
	}
	// The session publishes the new PID before it rewrites the custody record, so
	// reading the sidecar the instant PID() changes is a race that load exposes:
	// wait for the record to describe the process that is actually running.
	supWaitFor(t, "custody record to describe the restarted engine", 10*time.Second, func() bool {
		read, err := ReadSupervisorSidecar(lease.ArtifactRoot)
		return err == nil && read.Restarts == 1 && read.PID == second
	})

	// Second death: the backoff doubles.
	syscall.Kill(second, syscall.SIGKILL)
	supWaitFor(t, "second restart", 10*time.Second, func() bool {
		pid := sess.PID()
		return pid != 0 && pid != second && supPSAlive(pid)
	})
	third := sess.PID()
	if gap := counting.startedAt(2).Sub(counting.startedAt(1)); gap < 100*time.Millisecond || gap > 8*time.Second {
		t.Fatalf("second restart must double the backoff, gap=%s", gap)
	}
	if degraded := store.withStatus(db.BrowserLeaseStatusDegraded); len(degraded) < 2 {
		t.Fatalf("both in-budget crashes must be recorded as degraded, got %d", len(degraded))
	}

	// Third death: the budget of two restarts is exhausted.
	syscall.Kill(third, syscall.SIGKILL)
	supWaitDone(t, sess.Done(), 10*time.Second)
	if got := counting.count(); got != 3 {
		t.Fatalf("restart budget must bound total starts at MaxRestarts+1, got %d", got)
	}
	last, ok := store.last()
	if !ok || last.Status != db.BrowserLeaseStatusFailed || last.ID != lease.ID {
		t.Fatalf("exhausted restarts must fail the lease honestly, got %+v ok=%v", last, ok)
	}
	if !strings.Contains(last.Detail, "restart budget") {
		t.Fatalf("failure detail must name the exhausted restart budget, got %q", last.Detail)
	}
	cfg := backend.lastConfig()
	if strings.Contains(last.Detail, cfg.BearerCDP) || strings.Contains(last.Detail, cfg.BearerMCP) {
		t.Fatal("failure detail must never carry a bearer")
	}
	if _, err := os.Stat(filepath.Join(lease.ArtifactRoot, SupervisorSidecarFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("honest failure must remove the sidecar, stat err=%v", err)
	}
	supWaitFor(t, "exhausted engine to be reaped", 10*time.Second, func() bool { return supPSStat(third) == "" })

	reports, err := sup.Health(ctx)
	if err != nil {
		t.Fatalf("health: %v", err)
	}
	if len(reports) != 1 {
		t.Fatalf("one report expected before reap, got %v", reports)
	}
	report := reports[0]
	if report.LeaseID != lease.ID || report.Alive || report.Restarts != 2 || report.State != SuperviseStateFailed {
		t.Fatalf("failed session must report honestly, got %+v", report)
	}
	if err := sup.Reap(ctx); err != nil {
		t.Fatalf("reap: %v", err)
	}
	if reports, _ = sup.Health(ctx); len(reports) != 0 {
		t.Fatalf("reap must unregister the dead session, got %v", reports)
	}
}

func TestRestartBackoffGrowsExponententiallyAndIsCapped(t *testing.T) {
	base := 50 * time.Millisecond
	want := map[int]time.Duration{
		1:  50 * time.Millisecond,
		2:  100 * time.Millisecond,
		3:  200 * time.Millisecond,
		4:  400 * time.Millisecond,
		5:  800 * time.Millisecond,
		6:  1600 * time.Millisecond,
		7:  3200 * time.Millisecond,
		8:  6400 * time.Millisecond,
		9:  12800 * time.Millisecond,
		10: 25600 * time.Millisecond,
		11: maxRestartBackoff,
		60: maxRestartBackoff,
	}
	for restart, expected := range want {
		if got := restartBackoff(base, restart); got != expected {
			t.Fatalf("restartBackoff(base=%s, %d)=%s, want %s", base, restart, got, expected)
		}
	}
	for restart := 1; restart < 20; restart++ {
		if restartBackoff(base, restart) > restartBackoff(base, restart+1) {
			t.Fatalf("backoff must never shrink between restart %d and %d", restart, restart+1)
		}
	}
	for restart := 1; restart <= 5; restart++ {
		if got := restartBackoff(0, restart); got != 0 {
			t.Fatalf("a zero backoff base must disable waiting, restart %d got %s", restart, got)
		}
	}
}

func TestSupervisorFailedRelaunchConsumesBudgetAndFails(t *testing.T) {
	store := &supFakeStore{}
	backend := &supFakeBackend{name: "fake-engine", plan: supSleeperPlan("sleep 300")}
	failing := &supFailAfterLauncher{inner: NewLocalProcessLauncher(), allow: 1}
	sup := NewSupervisor(store, map[string]Backend{"fake-engine": backend}, SuperviseOptions{
		WatchdogInterval: 50 * time.Millisecond,
		MaxRestarts:      2,
		BackoffBase:      10 * time.Millisecond,
	})
	sup.UseLauncher(failing)
	supAlwaysShutdown(t, sup)
	lease := supTestLease(t, 22, "fake-engine")

	sess, err := sup.Launch(context.Background(), lease)
	if err != nil {
		t.Fatalf("launch: %v", err)
	}
	first := sess.PID()
	supWaitFor(t, "engine to run", 10*time.Second, func() bool { return supPSAlive(first) })

	// The engine dies and every relaunch attempt is refused: the failed
	// attempts must consume the budget of two instead of retrying forever.
	syscall.Kill(first, syscall.SIGKILL)
	supWaitDone(t, sess.Done(), 10*time.Second)
	last, ok := store.last()
	if !ok || last.Status != db.BrowserLeaseStatusFailed {
		t.Fatalf("exhausted relaunches must fail the lease, got %+v ok=%v", last, ok)
	}
	if !strings.Contains(last.Detail, "restart budget") {
		t.Fatalf("failure detail must name the exhausted restart budget, got %q", last.Detail)
	}
}

// ---------------------------------------------------------------------------
// Reaping: zombies, orphaned groups, descendants
// ---------------------------------------------------------------------------

func TestLocalProcessLauncherReapsKilledChild(t *testing.T) {
	launcher := NewLocalProcessLauncher()
	proc, err := launcher.Start(context.Background(), supShellSpec("sleep 300"))
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	pid := proc.PID()
	supWaitFor(t, "engine to run", 10*time.Second, func() bool { return supPSAlive(pid) })
	if proc.PGID() != pid {
		t.Fatalf("Setpgid must make the engine its own process group leader, pid=%d pgid=%d", pid, proc.PGID())
	}

	// Raw kill without waiting: the launcher's reaping, not the test's, must
	// collect the child.
	syscall.Kill(pid, syscall.SIGKILL)
	supWaitDone(t, proc.Done(), 10*time.Second)
	if !proc.Exited() {
		t.Fatal("process must report exited after Done closes")
	}
	if err := proc.Wait(); err == nil {
		t.Fatal("a SIGKILLed engine must surface a non-nil wait error")
	}
	if err := proc.Wait(); err == nil {
		t.Fatal("a repeated wait must stay idempotent and still report the signal death")
	}
	supWaitFor(t, "pid to leave the process table", 10*time.Second, func() bool { return supPSStat(pid) == "" })
}

func TestSupervisorShutdownGroupKillTakesDescendantsAndSweepsZombies(t *testing.T) {
	store := &supFakeStore{}
	lease := supTestLease(t, 31, "fake-engine")
	children := filepath.Join(lease.ArtifactRoot, "children.pid")
	// The engine execs into sleep, so the background children are parented by
	// a process that never reaps: killing one leaves a real zombie that only
	// the group sweep can remove.
	script := strings.Join([]string{
		`sleep 300 & echo $! > "` + children + `"`,
		`sleep 300 & echo $! >> "` + children + `"`,
		`exec sleep 300`,
	}, "\n")
	backend := &supFakeBackend{name: "fake-engine", plan: supSleeperPlan(script)}
	sup := NewSupervisor(store, map[string]Backend{"fake-engine": backend}, SuperviseOptions{
		WatchdogInterval: time.Hour,
		MaxRestarts:      0,
	})
	supAlwaysShutdown(t, sup)

	sess, err := sup.Launch(context.Background(), lease)
	if err != nil {
		t.Fatalf("launch: %v", err)
	}
	engine := sess.PID()
	pids := supReadChildPIDs(t, children, 2)
	if len(pids) != 2 {
		t.Fatalf("engine must record two descendant pids, got %v", pids)
	}
	supWaitFor(t, "both descendants to run", 10*time.Second, func() bool {
		return supPSAlive(pids[0]) && supPSAlive(pids[1])
	})

	// One descendant becomes a zombie owned by the engine: exec'd sleep never
	// waits for children, so the zombie is deterministic and observable.
	syscall.Kill(pids[0], syscall.SIGKILL)
	supWaitFor(t, "descendant to become a zombie", 10*time.Second, func() bool {
		return strings.HasPrefix(supPSStat(pids[0]), "Z")
	})
	if !supPSAlive(pids[1]) || !supPSAlive(engine) {
		t.Fatal("the live descendant and the engine must still be running")
	}

	if err := sup.Shutdown(context.Background()); err != nil {
		t.Fatalf("shutdown: %v", err)
	}
	supWaitFor(t, "engine to be reaped", 10*time.Second, func() bool { return supPSStat(engine) == "" })
	supWaitFor(t, "live descendant to die with the group", 10*time.Second, func() bool {
		return supPSStat(pids[1]) == ""
	})
	supWaitFor(t, "zombie descendant to be swept", 10*time.Second, func() bool {
		return supPSStat(pids[0]) == ""
	})
	supWaitDone(t, sess.Done(), time.Second)
	if calls := store.snapshot(); len(calls) != 0 {
		t.Fatalf("caller-initiated shutdown must not record lease status, got %v", calls)
	}
}

func TestSupervisorReapSweepsOrphanedGroupAndFailsHonestly(t *testing.T) {
	store := &supFakeStore{}
	lease := supTestLease(t, 32, "fake-engine")
	children := filepath.Join(lease.ArtifactRoot, "children.pid")
	script := strings.Join([]string{
		`sleep 300 & echo $! > "` + children + `"`,
		`sleep 300 & echo $! >> "` + children + `"`,
		`sleep 300`,
	}, "\n")
	backend := &supFakeBackend{name: "fake-engine", plan: supSleeperPlan(script)}
	// Watchdog disabled: Reap alone is responsible for the dead lease.
	sup := NewSupervisor(store, map[string]Backend{"fake-engine": backend}, SuperviseOptions{
		WatchdogInterval: 0,
		MaxRestarts:      0,
	})
	supAlwaysShutdown(t, sup)

	sess, err := sup.Launch(context.Background(), lease)
	if err != nil {
		t.Fatalf("launch: %v", err)
	}
	engine := sess.PID()
	pids := supReadChildPIDs(t, children, 2)
	supWaitFor(t, "descendants to run", 10*time.Second, func() bool {
		return supPSAlive(pids[0]) && supPSAlive(pids[1])
	})

	// Kill only the group leader: the descendants keep running as orphans of
	// the dead lease's process group.
	syscall.Kill(engine, syscall.SIGKILL)
	supWaitFor(t, "engine to be reaped", 10*time.Second, func() bool { return supPSStat(engine) == "" })
	supWaitFor(t, "orphaned descendants to still run", 10*time.Second, func() bool {
		return supPSAlive(pids[0]) && supPSAlive(pids[1])
	})

	if err := sup.Reap(context.Background()); err != nil {
		t.Fatalf("reap: %v", err)
	}
	supWaitFor(t, "orphaned group to be swept", 10*time.Second, func() bool {
		return supPSStat(pids[0]) == "" && supPSStat(pids[1]) == ""
	})
	supWaitDone(t, sess.Done(), 10*time.Second)
	calls := store.snapshot()
	if len(calls) != 1 || calls[0].Status != db.BrowserLeaseStatusFailed || calls[0].ID != lease.ID {
		t.Fatalf("reap must fail the dead lease once, got %v", calls)
	}
	if !strings.Contains(calls[0].Detail, "restart budget") {
		t.Fatalf("reap failure detail must name the exhausted restart budget, got %q", calls[0].Detail)
	}
	if reports, _ := sup.Health(context.Background()); len(reports) != 0 {
		t.Fatalf("reap must unregister the dead session, got %v", reports)
	}
}

func TestSupervisorHealthReportsPerLease(t *testing.T) {
	store := &supFakeStore{}
	backend := &supFakeBackend{name: "fake-engine", plan: supSleeperPlan("sleep 300")}
	sup := NewSupervisor(store, map[string]Backend{"fake-engine": backend}, SuperviseOptions{
		WatchdogInterval: 50 * time.Millisecond,
		MaxRestarts:      1,
		BackoffBase:      10 * time.Millisecond,
	})
	supAlwaysShutdown(t, sup)
	ctx := context.Background()

	first, err := sup.Launch(ctx, supTestLease(t, 41, "fake-engine"))
	if err != nil {
		t.Fatalf("launch first: %v", err)
	}
	second, err := sup.Launch(ctx, supTestLease(t, 42, "fake-engine"))
	if err != nil {
		t.Fatalf("launch second: %v", err)
	}
	reports, err := sup.Health(ctx)
	if err != nil {
		t.Fatalf("health: %v", err)
	}
	if len(reports) != 2 {
		t.Fatalf("two live leases must report, got %v", reports)
	}
	if !reports[0].Alive || !reports[1].Alive || reports[0].PID == reports[1].PID {
		t.Fatalf("both sessions must report alive with distinct pids, got %v", reports)
	}

	syscall.Kill(first.PID(), syscall.SIGKILL)
	supWaitFor(t, "first lease to restart", 10*time.Second, func() bool {
		for _, report := range mustHealth(t, sup, ctx) {
			if report.LeaseID == 41 && report.Restarts == 1 && report.Alive {
				return true
			}
		}
		return false
	})
	for _, report := range mustHealth(t, sup, ctx) {
		switch report.LeaseID {
		case 41:
			if report.Restarts != 1 {
				t.Fatalf("crashed lease must report one restart, got %+v", report)
			}
		case 42:
			if report.Restarts != 0 || !report.Alive {
				t.Fatalf("untouched lease must report healthy, got %+v", report)
			}
		}
	}

	if err := sup.Shutdown(ctx); err != nil {
		t.Fatalf("shutdown: %v", err)
	}
	supWaitFor(t, "both engines to be reaped", 10*time.Second, func() bool {
		return supPSStat(second.PID()) == ""
	})
}

func mustHealth(t *testing.T, sup *Supervisor, ctx context.Context) []HealthReport {
	t.Helper()
	reports, err := sup.Health(ctx)
	if err != nil {
		t.Fatalf("health: %v", err)
	}
	return reports
}

// ---------------------------------------------------------------------------
// Proxy environment isolation
// ---------------------------------------------------------------------------

func TestSupervisorLaunchStripsInheritedProxyEnv(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://leak.test:1")
	t.Setenv("http_proxy", "http://leak.test:2")
	t.Setenv("HTTPS_PROXY", "http://leak.test:3")
	t.Setenv("ALL_PROXY", "socks5://leak.test:4")
	t.Setenv("NO_PROXY", "leak.test")

	store := &supFakeStore{}
	lease := supTestLease(t, 43, "fake-engine")
	dump := filepath.Join(lease.ArtifactRoot, "env.dump")
	backend := &supFakeBackend{name: "fake-engine", plan: func(cfg SessionConfig) LaunchSpec {
		spec := supShellSpec(`env > "` + dump + `"` + "\n" + `sleep 300`)
		spec.Env = []string{"OBSCURA_PROXY=http://egress.test:8080", "FAKE_ENGINE_CDP_TOKEN=" + cfg.BearerCDP}
		return spec
	}}
	sup := NewSupervisor(store, map[string]Backend{"fake-engine": backend}, SuperviseOptions{})
	supAlwaysShutdown(t, sup)

	if _, err := sup.Launch(context.Background(), lease); err != nil {
		t.Fatalf("launch: %v", err)
	}
	supWaitFor(t, "engine env dump", 10*time.Second, func() bool {
		// The shell forks before env writes, so the dump file can exist with
		// only a partial write. Poll for the sentinel tail entry instead of
		// mere existence: spec env entries are appended last, so
		// FAKE_ENGINE_CDP_TOKEN= proves the dump is complete.
		raw, err := os.ReadFile(dump)
		return err == nil && strings.Contains(string(raw), "FAKE_ENGINE_CDP_TOKEN=")
	})
	raw, err := os.ReadFile(dump)
	if err != nil {
		t.Fatalf("read env dump: %v", err)
	}
	for _, line := range strings.Split(string(raw), "\n") {
		key := strings.ToLower(strings.SplitN(line, "=", 2)[0])
		switch key {
		case "http_proxy", "https_proxy", "all_proxy", "no_proxy":
			t.Fatalf("engine must never inherit %s, got %q", key, line)
		}
	}
	if !strings.Contains(string(raw), "OBSCURA_PROXY=http://egress.test:8080") {
		t.Fatal("the explicit egress proxy variable must reach the engine")
	}
	if !strings.Contains(string(raw), "FAKE_ENGINE_CDP_TOKEN=") {
		t.Fatal("the session bearer environment must reach the engine")
	}
}

// ---------------------------------------------------------------------------
// Docker launcher through the injected command runner
// ---------------------------------------------------------------------------

func TestDockerLauncherDigestPinnedRunAndCleanup(t *testing.T) {
	fake := newSupFakeDocker()
	launcher := NewDockerLauncher(fake.run)
	ctx := context.Background()
	digest := "obscura@sha256:" + strings.Repeat("ab", 32)

	spec := LaunchSpec{
		LeaseID: 7,
		Engine:  "obscura-cdp",
		Image:   digest,
		Args:    []string{"--headless", "--profile", "profiles/task-3/main"},
		Env:     []string{"OBSCURA_CDP_TOKEN=engine-secret"},
	}
	proc, err := launcher.Start(ctx, spec)
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	if proc.PID() != 4242 {
		t.Fatalf("docker pid must come from inspect, got %d", proc.PID())
	}
	if proc.PGID() != 0 {
		t.Fatalf("docker sessions have no host process group, got pgid %d", proc.PGID())
	}
	runs := fake.callsWithVerb("run")
	if len(runs) != 1 {
		t.Fatalf("expected exactly one docker run, got %d", len(runs))
	}
	runArgv := runs[0]
	// run -d --name obsidra-engine-7 --pull=never --env-file <0600 path> <image> <engine args>
	if len(runArgv) < 6 || runArgv[0] != "run" || runArgv[1] != "-d" || runArgv[2] != "--name" || runArgv[3] != "obsidra-engine-7" || runArgv[4] != "--pull=never" || runArgv[5] != "--env-file" {
		t.Fatalf("docker run argv prefix mismatch: %v", runArgv)
	}
	if len(runArgv) < 9 || runArgv[7] != digest || !slicesEqual(runArgv[8:], []string{"--headless", "--profile", "profiles/task-3/main"}) {
		t.Fatalf("docker run argv tail mismatch: %v", runArgv)
	}
	for _, arg := range runArgv {
		if strings.Contains(arg, "engine-secret") {
			t.Fatalf("the session bearer must never appear in the docker argv: %v", runArgv)
		}
	}
	if proc.Exited() {
		t.Fatal("a running container must not report exited")
	}

	if err := proc.Kill(); err != nil {
		t.Fatalf("kill: %v", err)
	}
	// Two removals are expected: the pre-run clear of a stale container of this
	// lease's name, and the cleanup.
	removals := fake.callsWithVerb("rm")
	if len(removals) == 0 {
		t.Fatal("no docker rm was issued")
	}
	for _, removal := range removals {
		if !slicesEqual(removal, []string{"rm", "-f", "obsidra-engine-7"}) {
			t.Fatalf("every removal must target the lease-named container, got %v", removal)
		}
	}
	if len(removals) < 2 {
		t.Fatalf("expected a pre-run clear and a cleanup removal, got %v", removals)
	}
	inspections := fake.callsWithVerb("inspect")
	if len(inspections) == 0 || !slicesEqual(inspections[0], []string{"inspect", "--format", "{{.State.Pid}}", "obsidra-engine-7"}) {
		t.Fatalf("the engine pid must come from docker inspect, got %v", inspections)
	}
	supWaitDone(t, proc.Done(), 2*time.Second)
	if err := proc.Wait(); err == nil {
		t.Fatal("a forcibly removed container must not report a clean exit")
	}

	before := fake.callCount()
	for _, bad := range []string{"obscura:latest", "obscura", "obscura@sha256:abcd", "obscura@md5:" + strings.Repeat("ab", 32)} {
		badSpec := spec
		badSpec.Image = bad
		if _, err := launcher.Start(ctx, badSpec); !errors.Is(err, ErrDockerImageNotPinned) {
			t.Fatalf("image %q must be refused as unpinned, got %v", bad, err)
		}
	}
	noLease := spec
	noLease.LeaseID = 0
	if _, err := launcher.Start(ctx, noLease); !errors.Is(err, ErrLaunchSpecInvalid) {
		t.Fatalf("a spec without a lease id must fail typed, got %v", err)
	}
	if got := fake.callCount(); got != before {
		t.Fatalf("refused specs must not reach docker, %d extra calls", got-before)
	}
}

func slicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestSupervisorDockerRestartPathThroughFakeRunner(t *testing.T) {
	store := &supFakeStore{}
	fake := newSupFakeDocker()
	docker, ok := NewDockerLauncher(fake.run).(*dockerLauncher)
	if !ok {
		t.Fatalf("NewDockerLauncher must return the concrete docker launcher")
	}
	docker.pollInterval = 20 * time.Millisecond
	digest := "obscura@sha256:" + strings.Repeat("cd", 32)
	backend := &supFakeBackend{name: "obscura-docker", plan: func(cfg SessionConfig) LaunchSpec {
		return LaunchSpec{Image: digest, Env: []string{"OBSCURA_CDP_TOKEN=" + cfg.BearerCDP}, Args: []string{"--headless"}}
	}}
	sup := NewSupervisor(store, map[string]Backend{"obscura-docker": backend}, SuperviseOptions{
		WatchdogInterval: 40 * time.Millisecond,
		MaxRestarts:      1,
		BackoffBase:      10 * time.Millisecond,
	})
	sup.UseLauncher(docker)
	supAlwaysShutdown(t, sup)
	lease := supTestLease(t, 33, "obscura-docker")
	ctx := context.Background()

	sess, err := sup.Launch(ctx, lease)
	if err != nil {
		t.Fatalf("launch: %v", err)
	}
	if sess.PID() != 4242 {
		t.Fatalf("container pid must come from inspect, got %d", sess.PID())
	}
	supWaitFor(t, "healthy container report", 10*time.Second, func() bool {
		for _, report := range mustHealth(t, sup, ctx) {
			if report.LeaseID == lease.ID && report.Alive {
				return true
			}
		}
		return false
	})

	// The container dies: the supervisor must remove the old container before
	// reusing the lease-named container for the restart.
	fake.setExited("obsidra-engine-33", 9)
	supWaitFor(t, "container restart", 10*time.Second, func() bool {
		return len(fake.callsWithVerb("run")) == 2
	})
	runs := fake.callsWithVerb("run")
	if !slicesEqual(runs[1][1:4], []string{"-d", "--name", "obsidra-engine-33"}) {
		t.Fatalf("restart must reuse the lease-named container, got %v", runs[1])
	}
	if len(fake.callsWithVerb("rm")) == 0 {
		t.Fatal("restart must remove the dead container before rerunning it")
	}
	if degraded := store.withStatus(db.BrowserLeaseStatusDegraded); len(degraded) == 0 {
		t.Fatal("container death within budget must be recorded as degraded")
	}

	// Second death exhausts the budget of one restart.
	fake.setExited("obsidra-engine-33", 9)
	supWaitDone(t, sess.Done(), 10*time.Second)
	last, ok := store.last()
	if !ok || last.Status != db.BrowserLeaseStatusFailed || last.ID != lease.ID {
		t.Fatalf("exhausted container restarts must fail the lease, got %+v ok=%v", last, ok)
	}
	for _, run := range fake.callsWithVerb("run") {
		found := false
		for _, arg := range run {
			if arg == digest {
				found = true
			}
		}
		if !found {
			t.Fatalf("every docker run must use the digest-pinned image, got %v", run)
		}
	}
	if err := sup.Shutdown(ctx); err != nil {
		t.Fatalf("shutdown: %v", err)
	}
}

// ---------------------------------------------------------------------------
// Secret canary
// ---------------------------------------------------------------------------

func TestSupervisorCanaryBearersLiveOnlyInRAMAndTheSidecar(t *testing.T) {
	store := &supFakeStore{}
	backend := &supFakeBackend{name: "fake-engine", plan: supSleeperPlan("sleep 300")}
	sup := NewSupervisor(store, map[string]Backend{"fake-engine": backend}, SuperviseOptions{
		WatchdogInterval: 50 * time.Millisecond,
		MaxRestarts:      1,
		BackoffBase:      10 * time.Millisecond,
	})
	supAlwaysShutdown(t, sup)
	lease := supTestLease(t, 45, "fake-engine")
	ctx := context.Background()

	sess, err := sup.Launch(ctx, lease)
	if err != nil {
		t.Fatalf("launch: %v", err)
	}
	cfg := backend.lastConfig()
	cdp, mcp := cfg.BearerCDP, cfg.BearerMCP
	if len(cdp) < 32 || len(mcp) < 32 {
		t.Fatalf("minted bearers must be long random secrets, got %d/%d bytes", len(cdp), len(mcp))
	}
	if cdp == mcp {
		t.Fatal("the CDP and MCP bearers must be independent secrets")
	}

	// While the session lives, the 0600 sidecar is the one file allowed to
	// hold the bearers.
	holders := supFilesContaining(t, lease.ArtifactRoot, cdp, mcp)
	if len(holders) != 1 || holders[0] != SupervisorSidecarFile {
		t.Fatalf("only supervisor.json may carry the bearers, got %v", holders)
	}
	sc, err := ReadSupervisorSidecar(lease.ArtifactRoot)
	if err != nil {
		t.Fatalf("read sidecar: %v", err)
	}
	liveReports, err := sup.Health(ctx)
	if err != nil {
		t.Fatalf("health: %v", err)
	}

	// Drive the whole lifecycle: crash, restart, exhaustion, reap.
	syscall.Kill(sess.PID(), syscall.SIGKILL)
	supWaitFor(t, "restart after crash", 10*time.Second, func() bool {
		pid := sess.PID()
		return pid != 0 && supPSAlive(pid)
	})
	syscall.Kill(sess.PID(), syscall.SIGKILL)
	supWaitDone(t, sess.Done(), 10*time.Second)
	if err := sup.Reap(ctx); err != nil {
		t.Fatalf("reap: %v", err)
	}
	finalReports, err := sup.Health(ctx)
	if err != nil {
		t.Fatalf("health: %v", err)
	}

	surfaces := []string{}
	for _, call := range store.snapshot() {
		surfaces = append(surfaces, call.Status, call.Detail)
	}
	for _, report := range append(append([]HealthReport(nil), liveReports...), finalReports...) {
		surfaces = append(surfaces, report.Engine, report.State, report.Detail)
	}
	surfaces = append(surfaces,
		fmt.Sprintf("%v", sc), fmt.Sprintf("%s", sc), fmt.Sprintf("%+v", sc),
		fmt.Sprintf("%v", sc.Spec), fmt.Sprintf("%s", sc.Spec), fmt.Sprintf("%+v", sc.Spec),
		fmt.Sprintf("%v", liveReports), fmt.Sprintf("%+v", finalReports),
	)
	for i, surface := range surfaces {
		if strings.Contains(surface, cdp) || strings.Contains(surface, mcp) {
			t.Fatalf("surface %d leaked a bearer: %q", i, surface)
		}
	}

	// After honest teardown no file under the artifact root carries them.
	if holders := supFilesContaining(t, lease.ArtifactRoot, cdp, mcp); len(holders) != 0 {
		t.Fatalf("bearers must not survive teardown on disk, found in %v", holders)
	}
}

// supFilesContaining returns the names of files under root whose bytes contain
// any of the given secrets.
func supFilesContaining(t *testing.T, root string, secrets ...string) []string {
	t.Helper()
	var hits []string
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, secret := range secrets {
			if strings.Contains(string(raw), secret) {
				hits = append(hits, entry.Name())
				return nil
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk artifact root: %v", err)
	}
	return hits
}

// The sidecar is written by creating a 0600 temp file and renaming it into place; no
// chmod follows. The chmod was redundant (rename preserves the mode) AND it was the
// window in which a concurrent shutdown could delete the file, turning a benign race into
// a custody failure - chmod .../supervisor.json: no such file or directory.
func TestWriteSupervisorSidecarCreatesAnOwnerOnlyFile(t *testing.T) {
	root := t.TempDir()
	sidecar := SupervisorSidecar{LeaseID: 7}
	if err := writeSupervisorSidecar(root, sidecar); err != nil {
		t.Fatalf("write sidecar: %v", err)
	}
	info, err := os.Stat(filepath.Join(root, SupervisorSidecarFile))
	if err != nil {
		t.Fatalf("stat sidecar: %v", err)
	}
	if mode := info.Mode().Perm(); mode != 0o600 {
		t.Fatalf("sidecar mode = %o, want 600", mode)
	}
	// Overwriting keeps the mode: the whole point of dropping the chmod.
	if err := writeSupervisorSidecar(root, SupervisorSidecar{LeaseID: 8}); err != nil {
		t.Fatalf("rewrite sidecar: %v", err)
	}
	info, err = os.Stat(filepath.Join(root, SupervisorSidecarFile))
	if err != nil {
		t.Fatal(err)
	}
	if mode := info.Mode().Perm(); mode != 0o600 {
		t.Fatalf("rewritten sidecar mode = %o, want 600", mode)
	}
	// No temp file is left behind.
	if _, err := os.Stat(filepath.Join(root, SupervisorSidecarFile+".tmp")); !os.IsNotExist(err) {
		t.Fatalf("temp file left behind: %v", err)
	}
}
