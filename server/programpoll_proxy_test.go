package server

import (
	"os"
	"testing"
)

// TestPlatformProxyIsResolvedOnce: the poller reads OBSIDRA_PROGRAMS_PROXY once and hands
// the same proxy to every platform client, so a blocked egress can be routed around
// without restarting the process per platform.
func TestPlatformProxyIsResolvedOnce(t *testing.T) {
	t.Setenv("OBSIDRA_PROGRAMS_PROXY", "http://127.0.0.1:8080")
	p := &ProgramPoller{}
	got := p.platformProxy("hackerone")
	if got == nil {
		t.Fatal("proxy not resolved from the environment")
	}
	if got.Host != "127.0.0.1:8080" || got.Scheme != "http" {
		t.Fatalf("proxy = %v", got)
	}
	if again := p.platformProxy("hackerone"); again != got {
		t.Fatal("the proxy must be resolved once and reused")
	}
	t.Setenv("OBSIDRA_PROGRAMS_PROXY_EXCLUDE", "hackenproof")
	if p.platformProxy("hackenproof") != nil {
		t.Fatal("excluded platform must stay direct")
	}
	if p.platformProxy("bugcrowd") == nil {
		t.Fatal("non-excluded platform must keep the proxy")
	}

	// Unset means direct: nil, not a half-built URL.
	os.Unsetenv("OBSIDRA_PROGRAMS_PROXY")
	p2 := &ProgramPoller{}
	if p2.platformProxy("hackerone") != nil {
		t.Fatal("unset proxy must mean direct")
	}
}
