package server

import "testing"

// TestTaskProxyURLForBrowser: container browser engines must be handed the obsidra
// service host, not the server's loopback, or the engine silently egresses direct.
func TestTaskProxyURLForBrowser(t *testing.T) {
	if u := taskProxyURLForBrowser("127.0.0.1:33657", "http://obsidra:8788", true); u == nil || u.Host != "obsidra:33657" {
		t.Fatalf("container mapping = %v, want obsidra:33657", u)
	}
	if u := taskProxyURLForBrowser("127.0.0.1:33657", "", false); u == nil || u.Host != "127.0.0.1:33657" {
		t.Fatalf("local mapping = %v, want loopback", u)
	}
	if u := taskProxyURLForBrowser("not-an-addr", "http://obsidra:8788", true); u != nil {
		t.Fatalf("invalid addr mapped to %v", u)
	}
}
