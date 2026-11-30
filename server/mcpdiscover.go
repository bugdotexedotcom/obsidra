package server

import (
	"context"
	"fmt"
	"log"
	"time"

	"obsidra-sdk/mcp"
	actool "obsidra-sdk/tool"
	"obsidra/db"
	"obsidra/mcphttp"
)

// mcpClient is the shared surface of a connected MCP server (stdio, Streamable HTTP,
// or legacy SSE),
// so tools/list and cleanup are handled uniformly regardless of transport.
type mcpClient interface {
	Tools(context.Context) ([]actool.CoreTool, error)
	Close() error
}

// connectMCP dials one MCP server per its transport. Callers must Close the client.
func connectMCP(ctx context.Context, m *db.MCPServer) (mcpClient, error) {
	switch m.Transport {
	case "stdio":
		if m.Command == "" {
			return nil, fmt.Errorf("stdio transport is missing the command")
		}
		return mcp.NewStdioClient(ctx, m.Name, m.Command, jsonStrMap(m.Env), jsonStrSlice(m.Args)...)
	case "http":
		if m.URL == "" {
			return nil, fmt.Errorf("http transport is missing the URL")
		}
		// env map doubles as HTTP headers (e.g. Authorization).
		return mcphttp.New(ctx, m.Name, m.URL, jsonStrMap(m.Env), m.Insecure)
	case "sse":
		if m.URL == "" {
			return nil, fmt.Errorf("sse transport is missing the URL")
		}
		return mcphttp.NewSSE(ctx, m.Name, m.URL, jsonStrMap(m.Env), m.Insecure)
	default:
		return nil, fmt.Errorf("unknown transport %q", m.Transport)
	}
}

// connectMCPWithRetry retries a transient MCP transport failure. A single
// Cloudflare refusal used to remove the server from the agent's deferred-tool
// set for that whole run, so the server disappeared until the next run. Three attempts
// with a short backoff keep one blip from changing the agent's toolset.
func connectMCPWithRetry(ctx context.Context, m *db.MCPServer) (mcpClient, error) {
	if m.Transport != "http" && m.Transport != "sse" {
		return connectMCP(ctx, m)
	}
	return retryMCPConnect(ctx, 4, 300*time.Millisecond, func() (mcpClient, error) {
		return connectMCP(ctx, m)
	})
}

func retryMCPConnect(ctx context.Context, attempts int, delay time.Duration, fn func() (mcpClient, error)) (mcpClient, error) {
	if attempts < 1 {
		attempts = 1
	}
	var last error
	for attempt := 1; attempt <= attempts; attempt++ {
		cl, err := fn()
		if err == nil {
			return cl, nil
		}
		last = err
		if attempt == attempts {
			break
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(delay * time.Duration(attempt)):
		}
	}
	return nil, fmt.Errorf("after %d attempts: %w", attempts, last)
}

// syncMCPToolCache records a server's live tool list when it differs from the
// cached one. This is how a server-side rename becomes visible without waiting
// for the operator to click refresh, and it feeds the capability drift check.
func syncMCPToolCache(pg *db.DB, m *db.MCPServer, ts []actool.CoreTool) {
	if pg == nil || m == nil {
		return
	}
	live := make([]db.MCPTool, 0, len(ts))
	names := make([]string, 0, len(ts))
	for _, tool := range ts {
		live = append(live, db.MCPTool{Name: tool.Name(), Description: tool.Description()})
		names = append(names, tool.Name())
	}
	cached, err := pg.MCPToolsDetailed(m.ID)
	if err != nil {
		log.Printf("[mcp] %s cache read failed: %v", m.Name, err)
		return
	}
	if sameMCPToolSet(cached, live) {
		return
	}
	if err := pg.SaveMCPTools(m.ID, live); err != nil {
		log.Printf("[mcp] %s cache refresh failed: %v", m.Name, err)
		return
	}
	log.Printf("[mcp] %s tool schema changed: cached=%d live=%d", m.Name, len(cached), len(live))
}

func sameMCPToolSet(a, b []db.MCPTool) bool {
	if len(a) != len(b) {
		return false
	}
	left := make(map[string]string, len(a))
	for _, tool := range a {
		left[tool.Name] = tool.Description
	}
	for _, tool := range b {
		description, ok := left[tool.Name]
		if !ok || description != tool.Description {
			return false
		}
	}
	return true
}

// discoverAndCacheMCP connects to one MCP, lists its tools, and persists the tool
// names to mcp_tools_cache so the UI shows them without a live connection.
func (s *Server) discoverAndCacheMCP(ctx context.Context, m *db.MCPServer) error {
	cl, err := connectMCPWithRetry(ctx, m)
	if err != nil {
		return err
	}
	defer cl.Close()
	ts, err := cl.Tools(ctx)
	if err != nil {
		return err
	}
	tools := make([]db.MCPTool, 0, len(ts))
	for _, t := range ts {
		tools = append(tools, db.MCPTool{Name: t.Name(), Description: t.Description()})
	}
	if err := s.m.pg.SaveMCPTools(m.ID, tools); err != nil {
		return err
	}
	log.Printf("[mcp] %s discovered %d tools and cached them", m.Name, len(tools))
	return nil
}

// discoverEmptyMCPsOnStartup fills the tool cache for any enabled MCP that has none
// yet (notably the seeded browser MCP on first run). Runs sequentially in one
// goroutine so we never spawn many stdio servers (npx) at once, and never blocks
// startup. Best-effort: a failure leaves the cache empty to retry next start.
func (s *Server) discoverEmptyMCPsOnStartup() {
	servers, err := s.m.pg.ListMCP()
	if err != nil {
		log.Printf("[mcp] startup discovery: failed to read the list: %v", err)
		return
	}
	for _, m := range servers {
		if !m.Enabled {
			continue
		}
		ctx, cancel := context.WithTimeout(s.ctx, 90*time.Second)
		cl, err := connectMCPWithRetry(ctx, m)
		if err != nil {
			log.Printf("[mcp] startup discovery of %s failed: %v", m.Name, err)
			cancel()
			continue
		}
		ts, err := cl.Tools(ctx)
		_ = cl.Close()
		if err != nil {
			log.Printf("[mcp] startup discovery of %s tools/list failed: %v", m.Name, err)
			cancel()
			continue
		}
		syncMCPToolCache(s.m.pg, m, ts)
		cancel()
	}
}
