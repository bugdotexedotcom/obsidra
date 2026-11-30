package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"obsidra-sdk/permission"
)

// With no vision profile wired the tool must say so plainly instead of failing deep inside
// a provider call, and it must not be advertised as available.
// allowVision installs an approving authorizer for the duration of one test, restoring the
// previous one so tests do not leak the global.
func allowVision(t *testing.T, fn func(metadata json.RawMessage) (permission.Decision, bool)) {
	t.Helper()
	prev := AuthorizeVisionAnalysis
	t.Cleanup(func() { AuthorizeVisionAnalysis = prev })
	AuthorizeVisionAnalysis = func(_ context.Context, metadata json.RawMessage) permission.Decision {
		dec, ok := fn(metadata)
		if !ok {
			return permission.Denied("")
		}
		return dec
	}
}

func allowAllVision(t *testing.T) {
	allowVision(t, func(json.RawMessage) (permission.Decision, bool) { return permission.Allowed(), true })
}

func TestAnalyzeImageWithoutProfileExplainsItself(t *testing.T) {
	ts := &ToolSet{}
	tool := ts.analyzeImage()
	res, err := tool.Call(context.Background(), []byte(`{"path":"shot.png"}`), nil)
	if err != nil {
		t.Fatalf("a missing profile is a tool error, not a harness error: %v", err)
	}
	if !res.IsError && !strings.Contains(res.Flatten(), "not available") {
		t.Fatalf("result = %q, want a clear no-profile message", res.Flatten())
	}
	if !strings.Contains(res.Flatten(), "vision profile") {
		t.Errorf("the message must name what is missing: %q", res.Flatten())
	}
}

// The happy path passes the path and a usable question to the analyzer and returns its
// summary as the tool text.
func TestAnalyzeImagePassesRequestAndReturnsSummary(t *testing.T) {
	allowAllVision(t)
	var gotPath, gotQuestion string
	ts := &ToolSet{}
	ts.SetVisionAnalyzer(func(_ context.Context, imagePath, question string) (string, error) {
		gotPath, gotQuestion = imagePath, question
		return "a login form with email and password fields, plus a captcha", nil
	})
	res, err := ts.analyzeImage().Call(context.Background(), []byte(`{"path":"tasks/7/i3/login.png","question":"what fields are there"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if gotPath != "tasks/7/i3/login.png" || gotQuestion != "what fields are there" {
		t.Fatalf("analyzer got path=%q question=%q", gotPath, gotQuestion)
	}
	if !strings.Contains(res.Flatten(), "login form") {
		t.Errorf("summary not returned: %q", res.Flatten())
	}
}

// An empty question still asks the analyzer something useful, and a blank summary is
// reported as such rather than as success with nothing in it.
func TestAnalyzeImageDefaultsAndBlankSummary(t *testing.T) {
	allowAllVision(t)
	var gotQuestion string
	ts := &ToolSet{}
	ts.SetVisionAnalyzer(func(_ context.Context, _, question string) (string, error) {
		gotQuestion = question
		return "", nil
	})
	res, err := ts.analyzeImage().Call(context.Background(), []byte(`{"path":"a.png"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if gotQuestion == "" || !strings.Contains(gotQuestion, "security testing") {
		t.Errorf("default question = %q, want a security-oriented prompt", gotQuestion)
	}
	if !res.IsError && !strings.Contains(res.Flatten(), "no description") {
		t.Errorf("blank summary must be reported, got %q", res.Flatten())
	}
}

// A path is mandatory: an empty path must not reach the analyzer.
func TestAnalyzeImageRequiresPath(t *testing.T) {
	allowAllVision(t)
	called := false
	ts := &ToolSet{}
	ts.SetVisionAnalyzer(func(context.Context, string, string) (string, error) {
		called = true
		return "x", nil
	})
	res, err := ts.analyzeImage().Call(context.Background(), []byte(`{"path":"   "}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if called {
		t.Fatal("the analyzer must not be called without a path")
	}
	if !strings.Contains(res.Flatten(), "path is required") {
		t.Errorf("result = %q", res.Flatten())
	}
}

// An image sent to a third-party provider is a real disclosure, so the call is approved first
// and a refusal must stop it before the analyzer ever runs.
func TestAnalyzeImageRefusedByApprovalNeverLeavesTheMachine(t *testing.T) {
	called := false
	ts := &ToolSet{}
	ts.SetVisionAnalyzer(func(context.Context, string, string) (string, error) {
		called = true
		return "should not happen", nil
	})
	// A denied authorizer, and one that reports nothing (for example a prompt that timed out).
	for name, fn := range map[string]func(json.RawMessage) (permission.Decision, bool){
		"denied":    func(json.RawMessage) (permission.Decision, bool) { return permission.Denied("not now"), true },
		"timed out": func(json.RawMessage) (permission.Decision, bool) { return permission.Decision{}, false },
	} {
		allowVision(t, fn)
		res, err := ts.analyzeImage().Call(context.Background(), []byte(`{"path":"tasks/1/i2/admin.png"}`), nil)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if called {
			t.Fatalf("%s: the analyzer ran without approval", name)
		}
		if !res.IsError || !strings.Contains(res.Flatten(), "not approved") {
			t.Errorf("%s: result = %q, want an explicit not-approved error", name, res.Flatten())
		}
	}
}

// Without any authorizer wired the tool fails closed rather than sending the image.
func TestAnalyzeImageFailsClosedWithoutApprovalWorkflow(t *testing.T) {
	prev := AuthorizeVisionAnalysis
	AuthorizeVisionAnalysis = nil
	t.Cleanup(func() { AuthorizeVisionAnalysis = prev })
	called := false
	ts := &ToolSet{}
	ts.SetVisionAnalyzer(func(context.Context, string, string) (string, error) {
		called = true
		return "x", nil
	})
	res, err := ts.analyzeImage().Call(context.Background(), []byte(`{"path":"a.png"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if called {
		t.Fatal("the analyzer must not run without an approval workflow")
	}
	if !strings.Contains(res.Flatten(), "approval workflow") {
		t.Errorf("result = %q", res.Flatten())
	}
}

// The approval prompt names the file and the question so an operator can judge it.
func TestAnalyzeImageApprovalMetadataNamesTheImage(t *testing.T) {
	var seen string
	ts := &ToolSet{}
	ts.SetVisionAnalyzer(func(context.Context, string, string) (string, error) { return "ok", nil })
	allowVision(t, func(metadata json.RawMessage) (permission.Decision, bool) {
		seen = string(metadata)
		return permission.Allowed(), true
	})
	if _, err := ts.analyzeImage().Call(context.Background(), []byte(`{"path":"tasks/9/i4/panel.png","question":"what roles are listed"}`), nil); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"panel.png", "what roles are listed"} {
		if !strings.Contains(seen, want) {
			t.Errorf("approval metadata %q must contain %q", seen, want)
		}
	}
}
