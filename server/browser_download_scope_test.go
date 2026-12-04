package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"obsidra/agent"
	"obsidra/browser"
)

func TestBrowserSessionDownloadOutOfScopeRefusedEvenWhenAutoApproveEnabled(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	flow, err := browser.NewApprovalFlow(browser.ApprovalFlowDeps{
		LoadLease: func(leaseID int64) (browser.LeaseState, error) {
			return browser.LeaseState{Found: true, Status: "active"}, nil
		},
		AwaitApproval:   func(int64, string) error { return nil },
		ClearApproval:   func(int64, string) error { return nil },
		BlockLease:      func(int64, string) error { return nil },
		ConsumeApproval: func(int64, string) error { return nil },
		EnqueueApproval: func(context.Context, string, string, json.RawMessage) (int64, error) { return 1, nil },
		ApprovalStatus:  func(int64) (string, error) { return "allowed", nil },
		AutoApprove:     func(string, json.RawMessage) bool { return true },
		Key:             key,
	})
	if err != nil {
		t.Fatalf("NewApprovalFlow: %v", err)
	}

	s := &Server{
		m: &Manager{
			browserApproval:    flow,
			browserApprovalKey: key,
		},
	}
	stack := &browserSessionStack{
		authAsks:     map[string]browserSessionAuthRequest{},
		authApproved: map[string]browserSessionAuthRequest{},
		authConsumed: map[string]time.Time{},
	}
	gate := browser.NewPolicyGate(browser.PolicyGateDeps{
		Scope: func(u *url.URL) bool {
			return strings.EqualFold(u.Hostname(), "inscope.example")
		},
	})
	row := browserLeaseRow{id: 42, taskID: 7, status: "active"}
	args := browserSessionArgs{
		Action:   "navigate",
		LeaseID:  42,
		URL:      "https://evil.example/exfil.zip",
		Download: true,
	}

	res, err := s.browserSessionNavigateChecked(context.Background(), agent.RunInfo{TaskID: 7}, row, args, stack, gate)
	if err != nil {
		t.Fatalf("browserSessionNavigateChecked: %v", err)
	}
	var out browserSessionOut
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("unmarshal result %q: %v", res.Flatten(), err)
	}
	if !res.IsError || out.Status != "refused" || out.Outcome != browser.OutcomeOutOfScope || out.Host != "evil.example" {
		t.Fatalf("out-of-scope download with auto-approve = %+v (isErr=%v, raw=%s), want refused/out_of_scope for evil.example", out, res.IsError, res.Flatten())
	}
	if out.Token != "" {
		t.Fatalf("out-of-scope download must not mint an approval token: %+v", out)
	}
}

func TestBrowserSessionHTTPClientHonorsTaskProxy(t *testing.T) {
	m := &Manager{dir: t.TempDir()}
	if err := m.StartTaskJump(9, "http://127.0.0.1:9", ""); err != nil {
		t.Fatalf("StartTaskJump: %v", err)
	}
	defer m.CloseJumps()
	taskAddr, _, ok := m.TaskProxy(9)
	if !ok {
		t.Fatal("TaskProxy(9) missing")
	}

	s := &Server{m: m}
	cli := s.browserSessionHTTPClient(9)
	tr, ok := cli.Transport.(*http.Transport)
	if !ok || tr.Proxy == nil {
		t.Fatalf("expected proxy-configured transport for task 9")
	}
	req, _ := http.NewRequest(http.MethodGet, "https://example.com/", nil)
	gotProxy, err := tr.Proxy(req)
	if err != nil || gotProxy == nil || gotProxy.Host != taskAddr {
		t.Fatalf("browserSessionHTTPClient(9) proxy = %v (err=%v), want host %s", gotProxy, err, taskAddr)
	}
}
