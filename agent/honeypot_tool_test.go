package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	actool "obsidra-sdk/tool"
)

func callHoneypot(t *testing.T, input string) string {
	t.Helper()
	tool := findTool(NewToolSet(nil, "planner").PlannerTools(), "honeypot_check")
	if tool == nil {
		t.Fatal("honeypot_check is not bound")
	}
	res, err := tool.Call(context.Background(), json.RawMessage(input), nil)
	if err != nil {
		t.Fatalf("transport error: %v", err)
	}
	var b strings.Builder
	for _, c := range res.Content {
		b.WriteString(c.Text)
	}
	return b.String()
}

// TestHoneypotCheckIsBound: both agents that may spend a round on a host can ask
// whether it is a decoy first.
func TestHoneypotCheckIsBound(t *testing.T) {
	ts := NewToolSet(nil, "planner")
	for name, tools := range map[string][]actool.CoreTool{
		"planner": ts.PlannerTools(),
		"worker":  ts.WorkerTools(),
	} {
		if findTool(tools, "honeypot_check") == nil {
			t.Fatalf("%s does not get honeypot_check", name)
		}
	}
}

// TestHoneypotCheckScoresKnownFingerprint: a cowrie banner is a strong signal,
// and the response carries the score, verdict and the signature that matched.
func TestHoneypotCheckScoresKnownFingerprint(t *testing.T) {
	got := callHoneypot(t, `{"port":22,"banner":"SSH-2.0-OpenSSH_6.0p1 Debian-4+deb7u2"}`)
	for _, want := range []string{"0.99", "likely", "cowrie"} {
		if !strings.Contains(strings.ToLower(got), want) {
			t.Fatalf("honeypot_check output missing %q:\n%s", want, got)
		}
	}
}

// TestHoneypotCheckCleanHost: an ordinary modern banner scores zero, so the tool
// does not cry honeypot on every host.
func TestHoneypotCheckCleanHost(t *testing.T) {
	got := callHoneypot(t, `{"port":443,"banner":"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6"}`)
	if !strings.Contains(got, `"score":0`) || !strings.Contains(got, "unlikely") {
		t.Fatalf("clean host was flagged:\n%s", got)
	}
}
