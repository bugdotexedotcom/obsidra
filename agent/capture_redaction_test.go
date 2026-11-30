package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"obsidra-sdk/agentcore"
	"obsidra-sdk/llm"
	acperm "obsidra-sdk/permission"
	"obsidra-sdk/tool"
	"obsidra/account"
	"obsidra/db"
	"obsidra/intercept"
)

// TestCaptureRedactionSurvivesConversationResume reproduces the proven
// two-round leak: on round 1 the worker reveals an account password through the
// account tool and the activity stream stays clean, because captureRunSession
// learns the secret from the live tool call. On round 2 the SAME session is
// prompted again and the model echoes the password in plain text; the redaction
// set must be re-seeded from the session's message history (the judge-history
// path already re-learns it there) so the echo never reaches the activity
// stream in clear.
func TestCaptureRedactionSurvivesConversationResume(t *testing.T) {
	prior := AuthorizeAccountAction
	t.Cleanup(func() { AuthorizeAccountAction = prior })
	AuthorizeAccountAction = func(context.Context, string, json.RawMessage) acperm.Decision { return acperm.Allowed() }

	const pw = "CANARY-PW-capture-resume-5c1e9d"
	vault := newFakeAccountVault(account.Account{
		ID: "stored", Host: "t.example", Provider: "mailtm",
		Email: "a@example.test", Password: pw, ProviderToken: "tok",
	})
	ct := newProductionAccountToolForTest(vault, &fakeAccountMailbox{})

	round, turn := 0, 0
	provider := captureUsageProvider{stream: func(_ context.Context, yield func(llm.StreamEvent, error) bool) {
		turn++
		var events []llm.StreamEvent
		switch {
		case round == 1 && turn == 1:
			// Round 1, first model turn: reveal the stored account's password.
			events = []llm.StreamEvent{{Type: llm.SEToolUseStart, ToolID: "c1", ToolName: ct.Name()},
				{Type: llm.SEToolInputJSON, Text: `{"action":"get","id":"stored","reveal":true}`},
				{Type: llm.SEMessageDelta, StopReason: "tool_use"}}
		case round == 1:
			events = []llm.StreamEvent{{Type: llm.SETextDelta, Text: "got it"}, {Type: llm.SEMessageDelta, StopReason: "end_turn"}}
		default: // round 2: the model reuses the password from its context
			events = []llm.StreamEvent{{Type: llm.SETextDelta, Text: "typing password " + pw + " into the login form"}, {Type: llm.SEMessageDelta, StopReason: "end_turn"}}
		}
		for _, e := range events {
			if !yield(e, nil) {
				return
			}
		}
	}}

	ctx := intercept.WithTaskContext(context.Background(), "", "worker", nil)
	s := agentcore.NewSession(agentcore.Options{
		Provider: provider, Tools: []tool.CoreTool{ct}, PermissionMode: acperm.ModeBypass,
		WorkingDir: t.TempDir(), MaxTurns: 4,
	})
	defer s.Close()

	for r := 1; r <= 2; r++ {
		round, turn = r, 0
		var acts []db.Activity
		if _, _, err := captureRunSession(ctx, s, "round", func(a db.Activity) { acts = append(acts, a) }); err != nil {
			t.Fatalf("round %d: captureRunSession: %v", r, err)
		}
		enc, err := json.Marshal(acts)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(enc), pw) {
			t.Fatalf("round %d: the activity stream leaked the revealed password in clear", r)
		}
	}
}
