package browser

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"obsidra/db"
	"obsidra/mcphttp"
)

// PlaywrightMCPBackend drives the Dockerfile-pinned @playwright/mcp server.
// The pinned 0.0.83 serves both the legacy SSE and the Streamable HTTP
// transports on its --port; this backend speaks Streamable HTTP through the
// same mcphttp client as every other MCP engine.
//
// Capabilities are derived from what the server actually serves: the
// verified default tool list of 0.0.83 has no storage-state tools (they
// appear only when the server is launched with --caps storage), so a default
// session honestly reports StorageState false and v1 checkpoints stay
// Obscura-only instead of silently breaking.
//
// Binary and storage outputs follow the real Playwright result convention:
// the server writes files under its workspace/output root and answers with a
// markdown file link. The backend is therefore constructed with the
// workspace directory the launcher gave the server on this host, reads the
// linked file from there, and stores a copy as a SHA-addressed artifact
// under the lease's protected evidence root.
type PlaywrightMCPBackend struct {
	endpoint     *url.URL
	workspaceDir string
}

// NewPlaywrightMCP creates the backend for one Playwright MCP endpoint (the
// server's --port bound on localhost, addressed at any non-/sse path) and
// the workspace directory that server writes its output files into.
func NewPlaywrightMCP(endpoint, workspaceDir string) (*PlaywrightMCPBackend, error) {
	parsed, err := url.Parse(endpoint)
	if err != nil {
		return nil, fmt.Errorf("browser playwright: parse endpoint: %w", err)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return nil, fmt.Errorf("browser playwright: endpoint scheme must be http or https, got %q", parsed.Scheme)
	}
	if parsed.Host == "" {
		return nil, fmt.Errorf("browser playwright: endpoint needs a host")
	}
	info, err := os.Stat(workspaceDir)
	if err != nil {
		return nil, fmt.Errorf("browser playwright: workspace directory: %w", err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("browser playwright: workspace %q is not a directory", workspaceDir)
	}
	return &PlaywrightMCPBackend{endpoint: parsed, workspaceDir: workspaceDir}, nil
}

// Name implements Backend; it matches the engine stored on the lease.
func (b *PlaywrightMCPBackend) Name() string { return "playwright-mcp" }

// Start performs the MCP handshake (the Playwright shape accepts the
// notifications/initialized notification) and derives capabilities from the
// served tool list. The bearer is optional: the real server runs without
// authentication, so one is only sent when the deployment configured it.
func (b *PlaywrightMCPBackend) Start(ctx context.Context, cfg SessionConfig) (Session, error) {
	if err := validateSessionConfig(cfg, sessionConfigRequirements{}); err != nil {
		return nil, err
	}
	client, err := mcphttp.New(ctx, b.Name(), endpointForLease(b.endpoint, cfg).String(), mcpSessionHeaders(cfg.BearerMCP), false)
	if err != nil {
		return nil, translateMCPError(err)
	}
	names, err := mcpToolNames(ctx, client, b.Name())
	if err != nil {
		client.Close()
		return nil, translateMCPError(err)
	}
	return &playwrightSession{
		client:       client,
		capabilities: Capabilities{StorageState: mcpStorageStateCapable(names)},
		lease:        cfg.Lease,
		ua:           cfg.UA,
		workspace:    b.workspaceDir,
	}, nil
}

// playwrightSession is one Playwright-driven browser session.
type playwrightSession struct {
	client       *mcphttp.Client
	capabilities Capabilities
	lease        db.BrowserLease
	ua           string
	workspace    string
	closeOnce    sync.Once
	closeErr     error
}

// Capabilities reports what the served tool list actually supports.
func (s *playwrightSession) Capabilities() Capabilities { return s.capabilities }

// ConfiguredUA reports the user agent this session was configured with —
// the --user-agent launch policy the supervisor passed to the server. The
// MCP surface has no runtime override tool, so the identity audit compares
// this launch policy against the page's reality and flags drift.
func (s *playwrightSession) ConfiguredUA() string { return s.ua }

// String renders the session without any session secret.
func (s *playwrightSession) String() string {
	return fmt.Sprintf("playwrightSession(lease=%d engine=%s ua=%q workspace=%q)", s.lease.ID, s.lease.Engine, s.ua, s.workspace)
}

func (s *playwrightSession) Navigate(ctx context.Context, target string) error {
	_, err := s.client.Call(ctx, ToolNavigate, map[string]any{"url": target})
	return err
}

func (s *playwrightSession) Evaluate(ctx context.Context, expr string) (json.RawMessage, error) {
	text, err := s.client.Call(ctx, ToolEvaluate, map[string]any{"function": expr})
	if err != nil {
		return nil, err
	}
	return mcpEvaluateJSON(text), nil
}

// Screenshot asks the server to write the PNG under its workspace root and
// to answer with the file link; the bytes are then read back, verified as a
// PNG, and stored under the lease's evidence root. The verified 0.0.83
// schema marks `scale` as a required parameter of browser_take_screenshot.
func (s *playwrightSession) Screenshot(ctx context.Context, opts ScreenshotOptions) (Artifact, error) {
	name := fmt.Sprintf("screenshot-%d.png", time.Now().UnixNano())
	args := map[string]any{"filename": name, "scale": "css", "fullPage": opts.FullPage}
	text, err := s.client.Call(ctx, ToolScreenshot, args)
	if err != nil {
		return Artifact{}, err
	}
	data, err := s.readLinkedFile(text)
	if err != nil {
		return Artifact{}, fmt.Errorf("%w: %v", ErrScreenshotFailed, err)
	}
	width, height, err := pngDimensions(data)
	if err != nil {
		return Artifact{}, fmt.Errorf("%w: %v", ErrScreenshotFailed, err)
	}
	sum := sha256Sum(data)
	stored := fmt.Sprintf("screenshot-%d-%s.png", time.Now().UnixNano(), hex.EncodeToString(sum[:4]))
	path, sha, err := writeArtifactBytes(s.lease.ArtifactRoot, stored, data)
	if err != nil {
		return Artifact{}, err
	}
	return screenshotArtifact(s.lease, "playwright-mcp", path, sha, width, height), nil
}

// StorageState exports the server's storage state through the verified
// browser_storage_state tool (served under --caps storage), which writes a
// Playwright storage-state file under the workspace root and answers with
// its link.
func (s *playwrightSession) StorageState(ctx context.Context) ([]byte, error) {
	if !s.capabilities.StorageState {
		return nil, ErrStorageStateUnsupported
	}
	name := fmt.Sprintf("storage-state-%d.json", time.Now().UnixNano())
	text, err := s.client.Call(ctx, ToolStorageState, map[string]any{"filename": name})
	if err != nil {
		return nil, err
	}
	path, err := s.linkedPath(text)
	if err != nil {
		return nil, fmt.Errorf("browser playwright: storage state result: %w", err)
	}
	return os.ReadFile(path)
}

// SetStorageState writes the payload into the shared workspace and restores
// it through the verified browser_set_storage_state tool, which reads the
// file server-side.
func (s *playwrightSession) SetStorageState(ctx context.Context, state []byte) error {
	if !s.capabilities.StorageState {
		return ErrStorageStateUnsupported
	}
	if _, err := parseStorageState(state); err != nil {
		return err
	}
	name := fmt.Sprintf("storage-state-restore-%d.json", time.Now().UnixNano())
	path := filepath.Join(s.workspace, name)
	if err := os.WriteFile(path, state, 0o600); err != nil {
		return fmt.Errorf("browser playwright: write storage state for restore: %w", err)
	}
	_, err := s.client.Call(ctx, ToolSetStorageState, map[string]any{"filename": name})
	return err
}

func (s *playwrightSession) Close(context.Context) error {
	s.closeOnce.Do(func() {
		s.closeErr = s.client.Close()
	})
	return s.closeErr
}

// fileLinkRE matches the markdown file link the real Playwright server
// returns for file results ("- [Screenshot of viewport](./page-1.png)").
var fileLinkRE = regexp.MustCompile(`\[[^\]]*\]\(([^)]+)\)`)

// maxLinkedFileBytes bounds a file read through a tool result. The engine writes the
// artifacts, but the reference comes back as TEXT from the server (and a page can
// influence its own title), so an unbounded read is a memory hazard.
const maxLinkedFileBytes = 64 << 20

// linkedPath extracts the file reference from a Playwright tool result and resolves
// it inside the server's workspace.
//
// The reference is attacker-influenced text: the first markdown link in the result is
// taken, so a hostile result (or a page title echoed into one) could name
// "../../etc/passwd" or an absolute path. Anything that does not resolve to a real file
// inside the workspace is refused, symlinks included.
func (s *playwrightSession) linkedPath(text string) (string, error) {
	match := fileLinkRE.FindStringSubmatch(text)
	if match == nil {
		return "", fmt.Errorf("tool result carried no file link: %s", strings.TrimSpace(text))
	}
	reference := strings.TrimSpace(match[1])
	if reference == "" || strings.ContainsRune(reference, 0) {
		return "", errors.New("tool result carried an unusable file link")
	}
	// Absolute paths and traversal are not "rebased onto" the workspace: they are
	// refused. A legitimate artifact reference is always relative to it.
	joined := filepath.Join(s.workspace, reference)
	workspaceReal, err := filepath.EvalSymlinks(s.workspace)
	if err != nil {
		return "", fmt.Errorf("the workspace is not resolvable: %w", err)
	}
	targetReal, err := filepath.EvalSymlinks(joined)
	if err != nil {
		return "", fmt.Errorf("the linked file does not exist: %w", err)
	}
	relative, err := filepath.Rel(workspaceReal, targetReal)
	if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("the linked file is outside the workspace")
	}
	return targetReal, nil
}

// readLinkedFile resolves a tool result's file link and reads the bytes, bounded by
// maxLinkedFileBytes.
func (s *playwrightSession) readLinkedFile(text string) ([]byte, error) {
	path, err := s.linkedPath(text)
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.Size() > maxLinkedFileBytes {
		return nil, fmt.Errorf("the linked file is larger than %d bytes", maxLinkedFileBytes)
	}
	return os.ReadFile(path)
}
