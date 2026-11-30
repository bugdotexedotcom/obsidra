package server

import (
	"strings"
	"testing"

	"obsidra/db"
)

// TestBrowserMCPWithProxyOverridesOnlyTheCopy: a task-scoped browser MCP must point at
// the task proxy/CA while the stored instance-wide config stays untouched.
func TestBrowserMCPWithProxyOverridesOnlyTheCopy(t *testing.T) {
	src := &db.MCPServer{
		Name: "browser", Command: "npx",
		Args: encodeJSON([]string{"@playwright/mcp", "--proxy-server", "http://127.0.0.1:8788"}),
		Env:  encodeJSON(map[string]string{"NODE_EXTRA_CA_CERTS": "/old/ca.pem", "KEEP": "1"}),
	}
	cp := browserMCPWithProxy(src, "127.0.0.1:44505", "/new/ca.pem")
	args := decodeStrSlice(cp.Args)
	if !strings.Contains(strings.Join(args, " "), "--proxy-server 127.0.0.1:44505") {
		t.Fatalf("copy args missing task proxy: %v", args)
	}
	env := decodeStrMap(cp.Env)
	if env["NODE_EXTRA_CA_CERTS"] != "/new/ca.pem" || env["KEEP"] != "1" {
		t.Fatalf("copy env = %v", env)
	}
	if orig := decodeStrMap(src.Env); orig["NODE_EXTRA_CA_CERTS"] != "/old/ca.pem" {
		t.Fatalf("source mutated: %v", orig)
	}
}
