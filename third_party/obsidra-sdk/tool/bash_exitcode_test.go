package tool

import (
	"fmt"
	"strings"
	"testing"
)

// The Bash tool reports every non-zero exit as an error result that ends with
// "[exit code N]". That flag is load-bearing: live task data carries real
// failures through it (curl 28 timeouts, 56 receive failures, 124 timeouts,
// signal deaths as -1). A "fix" that swallowed non-zero exits to stop grep -c
// looking like a failure would hide all of those, so the mapping is pinned here.
func TestBashExitCodeMapsToErrorResult(t *testing.T) {
	cases := []struct {
		name    string
		command string
		code    int
		wantErr bool
	}{
		{name: "success", command: "true", code: 0, wantErr: false},
		{name: "no-match", command: "exit 1", code: 1, wantErr: true},
		{name: "shell-misuse", command: "exit 2", code: 2, wantErr: true},
		{name: "curl-receive", command: "exit 56", code: 56, wantErr: true},
		{name: "curl-timeout", command: "exit 28", code: 28, wantErr: true},
		{name: "killed-by-signal", command: "kill -TERM $$", code: -1, wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := newTestManager(t)
			res := runTC(t, NewBash(), &ToolContext{Tasks: m}, map[string]any{"command": tc.command})
			text := strings.TrimSpace(res.Flatten())
			if res.IsError != tc.wantErr {
				t.Fatalf("command %q: IsError=%v want %v (text=%q)", tc.command, res.IsError, tc.wantErr, text)
			}
			if tc.wantErr && !strings.HasSuffix(text, fmt.Sprintf("[exit code %d]", tc.code)) {
				t.Fatalf("command %q: result must end with [exit code %d], got %q", tc.command, tc.code, text)
			}
			if !tc.wantErr && strings.Contains(text, "[exit code") {
				t.Fatalf("command %q: success must not carry an exit-code marker: %q", tc.command, text)
			}
		})
	}
}

// A command that does not exist is a 127 and must reach the model as an error
// with the code attached, not as empty success.
func TestBashMissingCommandIsExit127(t *testing.T) {
	m := newTestManager(t)
	res := runTC(t, NewBash(), &ToolContext{Tasks: m}, map[string]any{"command": "obsidra_no_such_command_xyz"})
	if !res.IsError {
		t.Fatalf("missing command should be an error result: %q", res.Flatten())
	}
	if !strings.HasSuffix(strings.TrimSpace(res.Flatten()), "[exit code 127]") {
		t.Fatalf("expected [exit code 127]: %q", res.Flatten())
	}
}
