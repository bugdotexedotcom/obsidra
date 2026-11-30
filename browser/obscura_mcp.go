package browser

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"

	"obsidra/db"
	"obsidra/mcphttp"
)

// ObscuraMCPBackend drives one Obscura lease through its MCP interface on
// the same Streamable HTTP transport mcphttp already speaks — including the
// Obscura compatibility rule that a server identifying itself as Obscura
// must never be sent the notifications/initialized notification it rejects.
//
// Obscura's tool contract aligns its tool names with the Playwright-verified
// vocabulary where the semantics match; the result shapes differ by design:
// Obscura answers with JSON text blocks (binary payloads as base64 inside
// the JSON) instead of the Playwright server's workspace file links, so no
// shared filesystem is assumed between the engine and this process.
type ObscuraMCPBackend struct {
	endpoint *url.URL
}

// NewObscuraMCP creates the backend for one Obscura MCP endpoint (for
// example http://127.0.0.1:8931/mcp).
func NewObscuraMCP(endpoint string) (*ObscuraMCPBackend, error) {
	parsed, err := url.Parse(endpoint)
	if err != nil {
		return nil, fmt.Errorf("browser mcp: parse endpoint: %w", err)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return nil, fmt.Errorf("browser mcp: endpoint scheme must be http or https, got %q", parsed.Scheme)
	}
	if parsed.Host == "" {
		return nil, fmt.Errorf("browser mcp: endpoint needs a host")
	}
	return &ObscuraMCPBackend{endpoint: parsed}, nil
}

// Name implements Backend; it matches the engine stored on the lease.
func (b *ObscuraMCPBackend) Name() string { return "obscura-mcp" }

// Start performs the MCP handshake with the session bearer and derives the
// session's capabilities from the tools the server actually serves, so an
// engine without storage-state tools reports that honestly.
func (b *ObscuraMCPBackend) Start(ctx context.Context, cfg SessionConfig) (Session, error) {
	if err := validateSessionConfig(cfg, sessionConfigRequirements{mcpBearer: true}); err != nil {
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
	return &obscuraMCPSession{
		client:       client,
		capabilities: Capabilities{StorageState: mcpStorageStateCapable(names)},
		lease:        cfg.Lease,
		ua:           cfg.UA,
	}, nil
}

// obscuraMCPSession is one Obscura page session driven over MCP.
type obscuraMCPSession struct {
	client       *mcphttp.Client
	capabilities Capabilities
	lease        db.BrowserLease
	ua           string
	closeOnce    sync.Once
	closeErr     error
}

// Capabilities reports what the served tool list actually supports.
func (s *obscuraMCPSession) Capabilities() Capabilities { return s.capabilities }

// ConfiguredUA reports the user agent this session was configured with. The
// MCP surface has no runtime user-agent override tool, so this is the launch
// policy: the identity audit compares it against the page's reality and
// flags drift instead of assuming it.
func (s *obscuraMCPSession) ConfiguredUA() string { return s.ua }

// String renders the session without any session secret.
func (s *obscuraMCPSession) String() string {
	return fmt.Sprintf("obscuraMCPSession(lease=%d engine=%s ua=%q)", s.lease.ID, s.lease.Engine, s.ua)
}

func (s *obscuraMCPSession) Navigate(ctx context.Context, target string) error {
	_, err := s.client.Call(ctx, ToolNavigate, map[string]any{"url": target})
	return err
}

func (s *obscuraMCPSession) Evaluate(ctx context.Context, expr string) (json.RawMessage, error) {
	text, err := s.client.Call(ctx, ToolEvaluate, map[string]any{"function": expr})
	if err != nil {
		return nil, err
	}
	return mcpEvaluateJSON(text), nil
}

// Screenshot calls the Obscura screenshot tool, whose JSON text block
// carries the PNG inline as base64, and stores it as a SHA-addressed
// artifact under the lease's evidence root.
func (s *obscuraMCPSession) Screenshot(ctx context.Context, opts ScreenshotOptions) (Artifact, error) {
	text, err := s.client.Call(ctx, ToolScreenshot, map[string]any{"fullPage": opts.FullPage})
	if err != nil {
		return Artifact{}, err
	}
	var res struct {
		MIME   string `json:"mime"`
		Data   string `json:"data"`
		Width  int64  `json:"width"`
		Height int64  `json:"height"`
	}
	if err := json.Unmarshal([]byte(text), &res); err != nil {
		return Artifact{}, fmt.Errorf("%w: screenshot result is not the Obscura JSON shape: %v", ErrScreenshotFailed, err)
	}
	data, err := base64.StdEncoding.DecodeString(res.Data)
	if err != nil {
		return Artifact{}, fmt.Errorf("%w: decode Obscura screenshot: %v", ErrScreenshotFailed, err)
	}
	width, height, err := pngDimensions(data)
	if err != nil {
		return Artifact{}, fmt.Errorf("%w: %v", ErrScreenshotFailed, err)
	}
	sum := sha256Sum(data)
	name := fmt.Sprintf("screenshot-%d-%s.png", time.Now().UnixNano(), hex.EncodeToString(sum[:4]))
	path, sha, err := writeArtifactBytes(s.lease.ArtifactRoot, name, data)
	if err != nil {
		return Artifact{}, err
	}
	return screenshotArtifact(s.lease, "obscura-mcp", path, sha, width, height), nil
}

// StorageState returns the server's storage state as the Playwright
// interchange JSON.
func (s *obscuraMCPSession) StorageState(ctx context.Context) ([]byte, error) {
	if !s.capabilities.StorageState {
		return nil, ErrStorageStateUnsupported
	}
	text, err := s.client.Call(ctx, ToolStorageState, map[string]any{})
	if err != nil {
		return nil, err
	}
	return []byte(text), nil
}

// SetStorageState validates the payload and restores it server-side. The
// state travels inline as JSON, not as a shared file.
func (s *obscuraMCPSession) SetStorageState(ctx context.Context, state []byte) error {
	if !s.capabilities.StorageState {
		return ErrStorageStateUnsupported
	}
	if _, err := parseStorageState(state); err != nil {
		return err
	}
	_, err := s.client.Call(ctx, ToolSetStorageState, map[string]any{"state": json.RawMessage(state)})
	return err
}

func (s *obscuraMCPSession) Close(context.Context) error {
	s.closeOnce.Do(func() {
		s.closeErr = s.client.Close()
	})
	return s.closeErr
}

// mcpEvaluateJSON normalizes a tool evaluate result into a JSON value.
//
// The real Playwright server (0.0.83) does not answer with the bare value: it
// wraps it in a human-oriented report, with the JSON under a "### Result" heading
// followed by "### Ran Playwright code" and the evaluated source. Returning that
// report would hand the agent a markdown blob instead of the value, so the result
// section is extracted first. A server that answers with the bare value keeps
// working, and a non-JSON answer becomes a JSON string instead of a parse error.
func mcpEvaluateJSON(text string) json.RawMessage {
	trimmed := strings.TrimSpace(extractMCPResultSection(text))
	if json.Valid([]byte(trimmed)) {
		return json.RawMessage(trimmed)
	}
	quoted, err := json.Marshal(trimmed)
	if err != nil {
		return json.RawMessage("null")
	}
	return quoted
}

// extractMCPResultSection returns the value from a Playwright-style tool report:
// the lines after a "### Result" heading and before the next "### " heading. Text
// without that heading is returned unchanged, so servers that answer with the
// bare value (and every other MCP tool) are unaffected.
func extractMCPResultSection(text string) string {
	const heading = "### Result"
	start := strings.Index(text, heading)
	if start < 0 {
		return text
	}
	rest := text[start+len(heading):]
	if end := strings.Index(rest, "\n### "); end >= 0 {
		rest = rest[:end]
	}
	return strings.TrimSpace(rest)
}
