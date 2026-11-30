package guard

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"obsidra-sdk/hook"
	"obsidra/runctx"
)

// TestEgressScopeGate: a declared task scope is default-deny for URL egress, while
// tooling hosts, loopback, and undeclared scopes stay permissive.
func TestEgressScopeGate(t *testing.T) {
	g := New()
	g.SetScopeCheck(func(taskID int64, host string) (bool, bool, error) {
		if host == "in.example" || strings.HasSuffix(host, ".in.example") {
			return true, true, nil
		}
		return false, true, nil
	})
	ctx := runctx.With(context.Background(), runctx.Info{TaskID: 1})

	blocked := func(cmd string) bool {
		ev := hook.Event{ToolName: "Bash", Input: json.RawMessage(`{"command":` + strconvQuote(cmd) + `}`)}
		_, wasBlocked := g.enforceScope(ctx, ev, cmd)
		return wasBlocked
	}
	if !blocked(`curl -s https://out.example/api`) {
		t.Fatal("out-of-scope URL was not blocked")
	}
	if blocked(`curl -s https://in.example/api`) {
		t.Fatal("in-scope URL was blocked")
	}
	if blocked(`curl -s https://api.github.com/repos/x`) {
		t.Fatal("tooling host was blocked")
	}
	if blocked(`curl -s http://127.0.0.1:8787/api/status`) {
		t.Fatal("loopback was blocked")
	}
	if blocked(`ls -la /tmp`) {
		t.Fatal("command without egress was blocked")
	}

	// Undeclared scope: the checker reports declared=false, so nothing is blocked.
	g2 := New()
	g2.SetScopeCheck(func(int64, string) (bool, bool, error) { return false, false, nil })
	ev := hook.Event{ToolName: "Bash", Input: json.RawMessage(`{"command":"curl -s https://whatever.example"}`)}
	if _, wasBlocked := g2.enforceScope(ctx, ev, "curl -s https://whatever.example"); wasBlocked {
		t.Fatal("undeclared scope should stay permissive")
	}
}

func strconvQuote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// TestEgressScopeGateHelperReaders: the reader/archive fallback the worker prompt
// recommends must be allowed as transport while the URL it carries stays scope-checked.
// A placeholder single-label host ("https://api/...") must not block the call.
func TestEgressScopeGateHelperReaders(t *testing.T) {
	g := New()
	g.SetScopeCheck(func(_ int64, host string) (bool, bool, error) {
		if host == "in.example" || strings.HasSuffix(host, ".in.example") {
			return true, true, nil
		}
		return false, true, nil
	})
	ctx := runctx.With(context.Background(), runctx.Info{TaskID: 1})
	blocked := func(tool, cmd string) bool {
		ev := hook.Event{ToolName: tool, Input: json.RawMessage(`{"command":` + strconvQuote(cmd) + `,"url":` + strconvQuote(cmd) + `}`)}
		_, wasBlocked := g.enforceScope(ctx, ev, cmd)
		return wasBlocked
	}

	if blocked("Bash", `curl -s "https://r.jina.ai/https://in.example/page"`) {
		t.Fatal("reader with an in-scope target was blocked")
	}
	if !blocked("Bash", `curl -s "https://r.jina.ai/https://out.example/page"`) {
		t.Fatal("reader carrying an out-of-scope target was not blocked")
	}
	if blocked("Bash", `curl -s "https://web.archive.org/web/2024/https://in.example/page"`) {
		t.Fatal("archive reader with an in-scope target was blocked")
	}
	if blocked("Bash", `curl -s https://r.jina.ai/`) {
		t.Fatal("plain reader transport was blocked")
	}
	if blocked("Bash", `curl -s https://api/status`) {
		t.Fatal("single-label placeholder host blocked the call")
	}
	if !blocked("WebFetch", `https://r.jina.ai/https://out.example/page`) {
		t.Fatal("WebFetch reader carrying an out-of-scope target was not blocked")
	}
}
