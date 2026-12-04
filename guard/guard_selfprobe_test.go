package guard

import (
	"context"
	"encoding/json"
	"testing"

	"obsidra-sdk/hook"
)

func TestBlockPlatformSelfProbeBlocksHostDeviceAgentProcEnvironAndRogueADB(t *testing.T) {
	g := New()
	blockedCmds := []string{
		`curl -s --noproxy '*' http://host.docker.internal:8799/ | head -c 1000`,
		`cat /proc/$(pgrep -f 'mcp-server-mobile' | head -1)/environ`,
		`cat /proc/1/environ`,
		`unset ADB_SERVER_SOCKET; adb -P 5038 start-server`,
		`curl -s http://127.0.0.1:8787/api/settings`,
	}
	for _, cmd := range blockedCmds {
		in, _ := json.Marshal(map[string]string{"command": cmd})
		res := g.gate(context.Background(), hook.Event{ToolName: "Bash", Input: in})
		if res.Decision != "block" {
			t.Fatalf("expected platform self-probe to be blocked: %q (got %+v)", cmd, res)
		}
	}

	allowedCmds := []string{
		`curl -s https://www.betsson.com/api/v1/health`,
		`adb -s localhost:62529 exec-out screencap -p > /tmp/screen.png`,
		`frida -H host.docker.internal:27042 -f com.example.app`,
	}
	for _, cmd := range allowedCmds {
		in, _ := json.Marshal(map[string]string{"command": cmd})
		res := g.gate(context.Background(), hook.Event{ToolName: "Bash", Input: in})
		if res.Decision == "block" {
			t.Fatalf("legitimate command falsely blocked: %q (%s)", cmd, res.Message)
		}
	}
}
