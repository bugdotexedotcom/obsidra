// Launchers own the engine process lifecycle: how a browser engine is
// started as a real process, how its whole process group is terminated, and
// how dead children are reaped so no zombie survives a lease. The local
// launcher is fully exercised against real subprocesses; the docker launcher
// runs digest-pinned containers and is driven in tests through an injected
// command runner, so no docker binary is ever required to test it.
package browser

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

var (
	ErrLaunchSpecInvalid    = errors.New("browser launcher: launch spec is invalid")
	ErrLaunchFailed         = errors.New("browser launcher: start failed")
	ErrLaunchKill           = errors.New("browser launcher: process termination failed")
	ErrDockerImageNotPinned = errors.New("browser launcher: docker image must be pinned by sha256 digest")
)

// LaunchSpec is the complete description of one engine start. The same spec
// is stored in the crash-custody sidecar, so a restart after a supervisor
// crash replays the exact launch. Env may carry session bearers: specs are
// rendered through String, which redacts environment values, and are never
// logged.
type LaunchSpec struct {
	// LeaseID identifies the lease the engine serves; the docker launcher
	// uses it as the container name.
	LeaseID int64 `json:"lease_id"`
	// Engine is the lease engine identifier.
	Engine string `json:"engine"`
	// Command is the local binary to run. Required for the local launcher.
	Command string `json:"command,omitempty"`
	// Args are the engine arguments, after the command or image.
	Args []string `json:"args,omitempty"`
	// Env is KEY=VALUE entries added to the child environment. Proxy
	// variables from the supervisor environment are never inherited; an
	// engine receives its egress proxy only through this field.
	Env []string `json:"env,omitempty"`
	// Image is the docker image reference; the docker launcher requires it
	// to be pinned by sha256 digest.
	Image string `json:"image,omitempty"`
	// WorkDir is an optional working directory for the local launcher.
	WorkDir string `json:"work_dir,omitempty"`
	// Port is the engine's listening port inside the container (0 = the
	// launcher publishes nothing). The docker launcher maps it to an
	// ephemeral loopback host port when no shared network is configured.
	Port int `json:"port,omitempty"`
}

// containerProfileDir is where a lease's profile directory is mounted inside
// an engine container (the Obscura launch plan uses it as its storage dir).
const containerProfileDir = "/profile"

// specContainerPort is the engine port a container publishes, if any.
func specContainerPort(spec LaunchSpec) int { return spec.Port }

// String renders a spec without environment values, so accidental %v or %s
// formatting of a spec can never leak a session secret.
func (s LaunchSpec) String() string {
	image := ""
	if s.Image != "" {
		image = " image=" + s.Image
	}
	command := ""
	if s.Command != "" {
		command = " command=" + strconv.Quote(s.Command)
	}
	workDir := ""
	if s.WorkDir != "" {
		workDir = " work_dir=" + strconv.Quote(s.WorkDir)
	}
	port := ""
	if s.Port > 0 {
		port = " port=" + strconv.Itoa(s.Port)
	}
	return fmt.Sprintf("LaunchSpec(lease=%d engine=%s%s%s args=%d env=%d%s%s)",
		s.LeaseID, s.Engine, image, command, len(s.Args), len(s.Env), workDir, port)
}

// LiveProcess is one started engine process. Implementations are safe for
// concurrent use; Wait and Kill are idempotent.
type LiveProcess interface {
	// PID is the engine process id (the container-reported pid for docker).
	PID() int
	// PGID is the host process group id, 0 when the launcher has none.
	PGID() int
	// Exited reports whether the process has exited, without blocking.
	Exited() bool
	// Done is closed once the process has exited; for the local launcher
	// that includes having reaped it.
	Done() <-chan struct{}
	// Kill terminates the whole process group (or removes the container)
	// and waits for the exit, so descendants and zombies are collected.
	Kill() error
	// Wait blocks until the process exits and returns its outcome; nil only
	// for a zero exit. Repeated calls return the same result.
	Wait() error
	// AdvertisedHost is the Host header an engine expects when it was published
	// on a port (name:port), or "" when the dialed address already matches what
	// it advertises.
	AdvertisedHost() string
	// Endpoint is the control endpoint this process is reachable at when the
	// launcher had to discover one, or "" when the caller already knows it
	// (the local launcher, or a docker engine on a shared network whose address
	// follows from the lease). A container engine published on an ephemeral
	// loopback port can only be dialled once the mapping is read back, so the
	// launcher reports it here.
	Endpoint() string
}

// Launcher starts engines described by a LaunchSpec.
type Launcher interface {
	// Name identifies the launcher in the crash-custody sidecar ("local" or
	// "docker"); only the local launcher records a process group id.
	Name() string
	// Start launches one engine process.
	Start(ctx context.Context, spec LaunchSpec) (LiveProcess, error)
}

// An engine is enemy-adjacent code: it parses attacker-controlled pages, so
// whatever it can read is reachable from a renderer compromise. The supervisor
// environment holds the database DSN, LLM API keys and the session bearers, so
// the child gets an ALLOWLIST of process basics instead of "everything except
// proxies". Egress is configured explicitly per lease (--proxy or the spec
// env), never ambiently, so proxy variables are not on the list either.
var launchEnvAllowlist = map[string]bool{
	"PATH":   true,
	"HOME":   true,
	"TMPDIR": true,
	"TZ":     true,
	"LANG":   true,
}

// launchEnvAllowed reports whether one ambient variable may reach an engine.
// LC_* (locale categories) ride along with LANG.
func launchEnvAllowed(key string) bool {
	return launchEnvAllowlist[key] || strings.HasPrefix(key, "LC_")
}

// launchEnv builds the child environment: the allowlisted basics of the
// supervisor environment plus the spec entries. home, when set, replaces the
// inherited HOME so an engine's dotfiles land in its own profile directory
// instead of the server's home.
func launchEnv(extra []string, home string) []string {
	parent := os.Environ()
	env := make([]string, 0, len(parent)+len(extra)+1)
	for _, entry := range parent {
		key := entry
		if i := strings.IndexByte(entry, '='); i >= 0 {
			key = entry[:i]
		}
		if !launchEnvAllowed(key) {
			continue
		}
		if home != "" && key == "HOME" {
			continue
		}
		env = append(env, entry)
	}
	if home != "" {
		env = append(env, "HOME="+home)
	}
	return append(env, extra...)
}

// --- local launcher -------------------------------------------------------

// localProcessLauncher starts engines as direct children in their own
// process group (Setpgid), so one group signal reaches the engine and every
// descendant it spawned, including Chromium helper children.
type localProcessLauncher struct{}

// NewLocalProcessLauncher returns the launcher for engines run as local
// child processes.
func NewLocalProcessLauncher() Launcher { return &localProcessLauncher{} }

func (l *localProcessLauncher) Name() string { return "local" }

func (l *localProcessLauncher) Start(ctx context.Context, spec LaunchSpec) (LiveProcess, error) {
	if spec.Command == "" {
		return nil, fmt.Errorf("%w: local launch requires a command", ErrLaunchSpecInvalid)
	}
	cmd := exec.Command(spec.Command, spec.Args...)
	cmd.Env = launchEnv(spec.Env, spec.WorkDir)
	if spec.WorkDir != "" {
		cmd.Dir = spec.WorkDir
	}
	// Stdout and stderr stay nil: os/exec connects the child to /dev/null
	// and closes that on Wait, so engine output can never become a secret
	// surface on this process's console or in a log file.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrLaunchFailed, err)
	}
	p := &localProcess{cmd: cmd, pgid: cmd.Process.Pid, done: make(chan struct{})}
	go p.awaitExit()
	return p, nil
}

// localProcess is one direct child in its own process group. A background
// awaitExit calls cmd.Wait, which both detects and reaps the exit, so a
// dead engine never lingers as a zombie child of this process.
type localProcess struct {
	cmd  *exec.Cmd
	pgid int

	mu       sync.Mutex
	waitErr  error
	waited   bool
	done     chan struct{}
	doneOnce sync.Once
	killOnce sync.Once
}

func (p *localProcess) PID() int { return p.cmd.Process.Pid }

// Endpoint is empty: a locally launched engine is dialled at the address the
// launch plan already chose.
func (p *localProcess) Endpoint() string { return "" }

// AdvertisedHost is empty: a locally launched engine is dialled at the address
// it bound, so Host already matches.
func (p *localProcess) AdvertisedHost() string { return "" }
func (p *localProcess) PGID() int              { return p.pgid }

func (p *localProcess) Done() <-chan struct{} { return p.done }

func (p *localProcess) Exited() bool {
	select {
	case <-p.done:
		return true
	default:
		return false
	}
}

// awaitExit reaps the child exactly once and publishes the outcome.
func (p *localProcess) awaitExit() {
	err := p.cmd.Wait()
	p.mu.Lock()
	p.waitErr, p.waited = err, true
	p.mu.Unlock()
	p.doneOnce.Do(func() { close(p.done) })
}

func (p *localProcess) Wait() error {
	<-p.done
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.waitErr
}

// Kill signals the whole process group. Descendants die with the group; a
// zombie descendant is reparented once its parent dies and is reaped by the
// system's reaper, which is the only way a zombie this process does not own
// can be removed. Signalling a group that already vanished is a no-op.
func (p *localProcess) Kill() error {
	var killErr error
	p.killOnce.Do(func() {
		if err := syscall.Kill(-p.pgid, syscall.SIGKILL); err != nil && !errors.Is(err, syscall.ESRCH) {
			killErr = fmt.Errorf("%w: signal group %d: %v", ErrLaunchKill, p.pgid, err)
		}
		<-p.done
	})
	return killErr
}

// --- docker launcher ------------------------------------------------------

// DockerCommandRunner executes one docker CLI invocation (name and args
// following "docker") and returns its stdout. Tests inject a fake; production
// wires the real docker CLI.
type DockerCommandRunner func(ctx context.Context, args ...string) (string, error)

// dockerImageDigest checks the sha256 pin of an image reference: a digest
// with exactly 64 hex characters after "sha256:".
var dockerImageDigest = regexp.MustCompile(`^[^@]+@sha256:[0-9a-f]{64}$`)

// DigestPinned reports whether an image reference is pinned by sha256 digest.
// Deployment configuration validates with this at startup, so an unpinned image
// is reported against the field that set it rather than at first launch.
func DigestPinned(image string) bool { return dockerImageDigest.MatchString(image) }

// DockerLaunchConfig is the deployment shape of container engines. The zero
// value is the conservative default: no network join (the lease endpoint is
// published on 127.0.0.1 ephemerally), no profile mount, modest limits.
type DockerLaunchConfig struct {
	// Network joins the engine to this docker network instead of publishing a
	// loopback port. The compose deployment sets the server's own network so
	// the server can dial the engine by container name and the engine can
	// reach the capture proxy by service name.
	Network string
	// ProfilesRoot is the directory holding per-lease profile dirs. When
	// ProfilesVolume is empty it is a host directory bind-mounted at /profile.
	// When ProfilesVolume is set it is the server-side path of that named volume
	// (used to create the per-lease subdirectory before launch).
	ProfilesRoot string
	// ProfilesVolume names a Docker volume whose per-lease subdirectory is
	// mounted at /profile via volume-subpath. This is required for real uid
	// isolation: a macOS bind mount does not enforce container uids, while a
	// Docker named volume does.
	ProfilesVolume string
	// ProfileVolumeSubdir is the parent directory inside ProfilesVolume that
	// holds per-lease dirs (default "browser-profiles").
	ProfileVolumeSubdir string
	// Resource limits; empty/zero entries are omitted.
	Memory    string
	CPUs      string
	PidsLimit int
	// CACertPath is the path of the capture proxy CA. With no CAVolume it is a
	// host path bind-mounted read-only. With CAVolume it is the server-side path
	// of the file inside that named volume.
	CACertPath string
	// CAVolume + CASubPath mount the CA from a named volume via volume-subpath
	// instead of a host bind, so the data volume can stay private.
	CAVolume  string
	CASubPath string
	// CommandTimeout bounds one docker CLI call (inspect, rm, run). A hung
	// docker must never wedge shutdown or the poll loop.
	CommandTimeout time.Duration
}

// dockerLauncher runs engines as digest-pinned containers whose names carry a
// non-numeric prefix, so cleanup is one docker rm -f per lease regardless of
// what the container spawned, and a numeric lease id can never be resolved by
// docker as another container's ID prefix.
type dockerLauncher struct {
	run          DockerCommandRunner
	pollInterval time.Duration
	cfg          DockerLaunchConfig
	// readyTimeout bounds the wait for a shared-network engine to start listening.
	// docker run returns as soon as the container is created, while the engine still
	// needs a moment to bind its CDP port; without this wait the first backend
	// connection can race the bind and report "endpoint is unavailable" for an engine
	// that is starting correctly.
	readyTimeout time.Duration
	// probe checks one candidate address; nil uses a TCP dial. A test seam.
	probe func(ctx context.Context, addr string) error
}

// NewDockerLauncher returns the container launcher driving docker through run
// with the default config. The image must be pinned by sha256 digest; tags are
// refused.
func NewDockerLauncher(run DockerCommandRunner) Launcher {
	return NewDockerLauncherWithConfig(run, DockerLaunchConfig{})
}

// NewDockerLauncherWithConfig returns the container launcher with an explicit
// deployment shape (network join, profile mounts, resource limits).
func NewDockerLauncherWithConfig(run DockerCommandRunner, cfg DockerLaunchConfig) Launcher {
	if cfg.CommandTimeout <= 0 {
		cfg.CommandTimeout = 30 * time.Second
	}
	return &dockerLauncher{run: run, pollInterval: time.Second, cfg: cfg, readyTimeout: 15 * time.Second}
}

// containerCACertPath is where the capture CA is mounted inside an engine.
const containerCACertPath = "/etc/obsidra/capture-ca.pem"

// dockerContainerName is the container name for one lease. The non-numeric
// prefix is load-bearing: docker resolves a bare numeric argument by full ID,
// then name, then ID prefix, so a lease-named "7" whose container is gone can
// address an unrelated container whose ID starts with 7.
func dockerContainerName(leaseID int64) string {
	return "obsidra-engine-" + strconv.FormatInt(leaseID, 10)
}

// commandCtx bounds one docker CLI call.
func (l *dockerLauncher) commandCtx() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), l.cfg.CommandTimeout)
}

// runBounded runs one docker CLI call under the launcher's command timeout.
func (l *dockerLauncher) runBounded(args ...string) (string, error) {
	ctx, cancel := l.commandCtx()
	defer cancel()
	return l.run(ctx, args...)
}

// envFile writes the spec environment to a 0600 temporary file so bearer values
// never appear in the docker argv (visible in ps and /proc/<pid>/cmdline). The
// caller removes it on every path.
func envFile(env []string) (string, error) {
	if len(env) == 0 {
		return "", nil
	}
	f, err := os.CreateTemp("", "obsidra-engine-env-*")
	if err != nil {
		return "", err
	}
	path := f.Name()
	cleanup := func() {
		_ = f.Close()
		_ = os.Remove(path)
	}
	if err := f.Chmod(0o600); err != nil {
		cleanup()
		return "", err
	}
	for _, entry := range env {
		if _, err := f.WriteString(entry + "\n"); err != nil {
			cleanup()
			return "", err
		}
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(path)
		return "", err
	}
	return path, nil
}

func (l *dockerLauncher) Name() string { return "docker" }

func (l *dockerLauncher) Start(ctx context.Context, spec LaunchSpec) (LiveProcess, error) {
	if spec.LeaseID <= 0 {
		return nil, fmt.Errorf("%w: the container name is the lease id, so a positive lease id is required", ErrLaunchSpecInvalid)
	}
	if !dockerImageDigest.MatchString(spec.Image) {
		return nil, fmt.Errorf("%w: %q", ErrDockerImageNotPinned, spec.Image)
	}
	name := dockerContainerName(spec.LeaseID)
	args := []string{"run", "-d", "--name", name, "--pull=never"}
	if l.cfg.Network != "" {
		args = append(args, "--network", l.cfg.Network)
	} else {
		// No shared network: expose the engine only on loopback, ephemeral
		// host port. Endpoint discovery for a published port is the server's
		// job (it owns the lease row); the planner knows the container port.
		if port := specContainerPort(spec); port > 0 {
			args = append(args, "-p", fmt.Sprintf("127.0.0.1::%d", port))
		}
	}
	if l.cfg.ProfilesRoot != "" {
		leaseID := strconv.FormatInt(spec.LeaseID, 10)
		hostProfile := filepath.Join(l.cfg.ProfilesRoot, leaseID)
		if err := os.MkdirAll(hostProfile, 0o700); err != nil {
			return nil, fmt.Errorf("%w: create profile dir: %v", ErrLaunchFailed, err)
		}
		if l.cfg.ProfilesVolume != "" {
			// The Obscura image runs as uid/gid 65532.
			_ = os.Chown(hostProfile, 65532, 65532)
			_ = os.Chmod(hostProfile, 0o700)
			subdir := l.cfg.ProfileVolumeSubdir
			if subdir == "" {
				subdir = "browser-profiles"
			}
			subpath := filepath.ToSlash(filepath.Join(subdir, leaseID))
			args = append(args, "--mount", fmt.Sprintf(
				"type=volume,source=%s,target=%s,volume-subpath=%s",
				l.cfg.ProfilesVolume, containerProfileDir, subpath))
		} else {
			args = append(args, "-v", hostProfile+":"+containerProfileDir)
		}
	}
	if l.cfg.Memory != "" {
		args = append(args, "--memory", l.cfg.Memory)
	}
	if l.cfg.CPUs != "" {
		args = append(args, "--cpus", l.cfg.CPUs)
	}
	if l.cfg.PidsLimit > 0 {
		args = append(args, "--pids-limit", strconv.Itoa(l.cfg.PidsLimit))
	}
	if l.cfg.CAVolume != "" {
		sub := l.cfg.CASubPath
		if sub == "" {
			sub = "traffic/_ca/mitmproxy-ca-cert.pem"
		}
		args = append(args, "--mount", fmt.Sprintf(
			"type=volume,source=%s,target=%s,volume-subpath=%s,readonly",
			l.cfg.CAVolume, containerCACertPath, filepath.ToSlash(sub)))
	} else if l.cfg.CACertPath != "" {
		args = append(args, "-v", l.cfg.CACertPath+":"+containerCACertPath+":ro")
	}
	// A restart reuses the lease's container name, and the previous container is
	// still there (stopped) because the launcher never passes --rm: the poll needs
	// the container to exist to read its exit code. Clear it first, or docker run
	// fails with "name already in use" and every restart looks like a launch error.
	_, _ = l.runBounded("rm", "-f", name)
	env := spec.Env
	if l.cfg.CACertPath != "" || l.cfg.CAVolume != "" {
		env = append(env, "SSL_CERT_FILE="+containerCACertPath)
	}
	envPath, err := envFile(env)
	if err != nil {
		return nil, fmt.Errorf("%w: stage engine environment: %v", ErrLaunchFailed, err)
	}
	if envPath != "" {
		defer os.Remove(envPath)
		args = append(args, "--env-file", envPath)
	}
	args = append(args, spec.Image)
	args = append(args, spec.Args...)
	runCtx, cancel := l.commandCtx()
	_, runErr := l.run(runCtx, args...)
	cancel()
	if runErr != nil {
		return nil, fmt.Errorf("%w: docker run: %v", ErrLaunchFailed, runErr)
	}
	// Untrackable-but-running cleanup and the pid lookup use the bounded CLI
	// context: a hung docker must not outlive the launcher call.
	pidOut, err := l.runBounded("inspect", "--format", "{{.State.Pid}}", name)
	if err != nil {
		// The container is running but untrackable: remove it rather than
		// leave an orphan behind the supervisor's back.
		_, _ = l.runBounded("rm", "-f", name)
		return nil, fmt.Errorf("%w: docker inspect pid: %v", ErrLaunchFailed, err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(pidOut))
	if err != nil {
		_, _ = l.runBounded("rm", "-f", name)
		return nil, fmt.Errorf("%w: docker inspect pid: %v", ErrLaunchFailed, err)
	}
	// A container published on an ephemeral loopback port is only reachable
	// once the mapping is read back; a shared-network engine needs no discovery
	// because its address follows from the lease.
	endpoint, advertisedHost := "", ""
	if l.cfg.Network == "" {
		if port := specContainerPort(spec); port > 0 {
			endpoint = l.publishedEndpoint(name, port)
			if endpoint != "" {
				// The engine advertises its container name and the port it listens on.
				advertisedHost = name + ":" + strconv.Itoa(port)
			}
		}
	}
	p := &dockerProcess{
		run:            l.run,
		name:           name,
		pid:            pid,
		pollInterval:   l.pollInterval,
		commandTimeout: l.cfg.CommandTimeout,
		endpoint:       endpoint,
		advertisedHost: advertisedHost,
		done:           make(chan struct{}),
	}
	// A shared-network engine is addressed by container name; wait until it is
	// actually listening so the caller's first connection does not race the bind.
	if l.cfg.Network != "" {
		if port := specContainerPort(spec); port > 0 {
			addr := name + ":" + strconv.Itoa(port)
			if err := l.waitReady(addr); err != nil {
				_, _ = l.runBounded("rm", "-f", name)
				return nil, fmt.Errorf("%w: the engine did not start listening on %s within %s", ErrLaunchFailed, addr, l.readyTimeout)
			}
		}
	}
	go p.poll()
	return p, nil
}

// waitReady polls the engine's listening address until it accepts a connection or
// the readiness budget expires.
func (l *dockerLauncher) waitReady(addr string) error {
	timeout := l.readyTimeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	deadline := time.Now().Add(timeout)
	probe := l.probe
	if probe == nil {
		probe = tcpReady
	}
	for {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		err := probe(ctx, addr)
		cancel()
		if err == nil {
			return nil
		}
		if time.Now().After(deadline) {
			return err
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// tcpReady reports whether addr accepts a TCP connection.
func tcpReady(_ context.Context, addr string) error {
	conn, err := net.DialTimeout("tcp", addr, 500*time.Millisecond)
	if err != nil {
		return err
	}
	return conn.Close()
}

// publishedEndpoint reads back the host port docker mapped for the container's
// engine port and returns the loopback endpoint for it. Discovery is best-effort:
// an engine that answers nothing still starts, and the caller reports the launch
// as usable only once the backend connects.
func (l *dockerLauncher) publishedEndpoint(name string, containerPort int) string {
	out, err := l.runBounded("port", name, strconv.Itoa(containerPort)+"/tcp")
	if err != nil {
		return ""
	}
	// `docker port` answers "127.0.0.1:49153" (one line per binding).
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		line = strings.TrimSpace(line)
		index := strings.LastIndexByte(line, ':')
		if index <= 0 {
			continue
		}
		host, port := line[:index], line[index+1:]
		if port == "" {
			continue
		}
		if host == "0.0.0.0" || host == "::" {
			host = "127.0.0.1"
		}
		return "http://" + net.JoinHostPort(host, port)
	}
	return ""
}

// dockerProcess tracks one lease-named container. Liveness comes from
// docker inspect; termination is docker rm -f.
type dockerProcess struct {
	run            DockerCommandRunner
	name           string
	pid            int
	pollInterval   time.Duration
	commandTimeout time.Duration

	// endpoint is the discovered control endpoint ("" when the caller already
	// knows it), and advertisedHost the Host value that endpoint requires.
	endpoint       string
	advertisedHost string

	mu       sync.Mutex
	exitErr  error
	finished bool
	done     chan struct{}
	doneOnce sync.Once

	// killMu guards the terminal kill state. A failed docker rm -f does NOT
	// mark the container dead: it may still run, so the supervisor must keep
	// treating the session as alive and a later Kill may retry.
	killMu sync.Mutex
	killed bool
}

// inspect runs one bounded docker inspect against the container.
func (p *dockerProcess) inspect(format string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), p.commandTimeout)
	defer cancel()
	return p.run(ctx, "inspect", "--format", format, p.name)
}

func (p *dockerProcess) PID() int { return p.pid }

// Endpoint reports the discovered control endpoint, if the launcher had to
// discover one.
func (p *dockerProcess) Endpoint() string { return p.endpoint }

// AdvertisedHost reports the name:port the engine expects in Host when it was
// published on a loopback port, so the client can present it.
func (p *dockerProcess) AdvertisedHost() string { return p.advertisedHost }
func (p *dockerProcess) PGID() int              { return 0 }

func (p *dockerProcess) Done() <-chan struct{} { return p.done }

func (p *dockerProcess) Exited() bool {
	select {
	case <-p.done:
		return true
	default:
		return false
	}
}

// finish records the terminal outcome once, from whichever of the poll loop
// or Kill observes it first.
func (p *dockerProcess) finish(err error) {
	p.mu.Lock()
	if p.finished {
		p.mu.Unlock()
		return
	}
	p.exitErr, p.finished = err, true
	p.mu.Unlock()
	p.doneOnce.Do(func() { close(p.done) })
}

// poll watches the container state until it is no longer running.
func (p *dockerProcess) poll() {
	for {
		select {
		case <-p.done:
			return
		case <-time.After(p.pollInterval):
		}
		out, err := p.inspect("{{.State.Status}}")
		if err != nil {
			p.finish(fmt.Errorf("browser docker: container %s: %v", p.name, err))
			return
		}
		switch strings.TrimSpace(out) {
		case "running":
			continue
		case "exited":
			codeOut, codeErr := p.inspect("{{.State.ExitCode}}")
			if codeErr != nil {
				p.finish(fmt.Errorf("browser docker: container %s exited: exit code unavailable: %v", p.name, codeErr))
				return
			}
			code, convErr := strconv.Atoi(strings.TrimSpace(codeOut))
			if convErr != nil {
				p.finish(fmt.Errorf("browser docker: container %s exited with unparsable status %q", p.name, strings.TrimSpace(codeOut)))
				return
			}
			if code != 0 {
				p.finish(fmt.Errorf("browser docker: container %s exited with code %d", p.name, code))
			} else {
				p.finish(nil)
			}
			return
		default:
			p.finish(fmt.Errorf("browser docker: container %s is %s", p.name, strings.TrimSpace(out)))
			return
		}
	}
}

// Kill removes the container. rm -f stops it first, so the engine and
// everything it spawned inside are collected by the daemon. The docker call is
// bounded by the launcher's command timeout so a hung CLI cannot wedge
// shutdown, and a failed removal leaves the container tracked as alive (a later
// Kill retries) instead of reporting a clean exit the supervisor cannot trust.
func (p *dockerProcess) Kill() error {
	p.killMu.Lock()
	defer p.killMu.Unlock()
	if p.killed {
		<-p.done
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), p.commandTimeout)
	_, err := p.run(ctx, "rm", "-f", p.name)
	cancel()
	if err != nil {
		return fmt.Errorf("%w: docker rm -f %s: %v", ErrLaunchKill, p.name, err)
	}
	p.killed = true
	p.finish(errors.New("browser docker: container " + p.name + " was removed by the supervisor"))
	<-p.done
	return nil
}

func (p *dockerProcess) Wait() error {
	<-p.done
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.exitErr
}
