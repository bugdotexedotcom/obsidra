package browser

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	"obsidra/db"
	"obsidra/requestpolicy"
)

// A launched engine must receive the LEASE's policy, not a global default: the
// review found the proxy/UA columns were persisted but never translated, so a
// "capture-proxy" lease ran with no proxy and the identity audit had no wire
// UA to compare. These tests pin the translation and the per-lease endpoint.

// capturePlanBackend records the last launch plan it rendered and answers
// Start immediately, so a test can inspect what the supervisor handed it.
type capturePlanBackend struct {
	plans []LaunchSpec
	cfgs  []SessionConfig
}

func (b *capturePlanBackend) Name() string { return "obscura-cdp" }

func (b *capturePlanBackend) LaunchPlan(cfg SessionConfig) LaunchSpec {
	b.cfgs = append(b.cfgs, cfg)
	// A real inert command: the local launcher requires one, and the
	// supervisor's watchdog treats the process as the engine.
	spec := LaunchSpec{Engine: b.Name(), Command: "/bin/sh", Args: []string{"-c", "sleep 300"}, Port: 9222}
	b.plans = append(b.plans, spec)
	return spec
}

func (b *capturePlanBackend) Start(_ context.Context, cfg SessionConfig) (Session, error) {
	b.cfgs = append(b.cfgs, cfg)
	return &noopSession{}, nil
}

func TestSupervisorTranslatesTheLeasePolicyIntoTheLaunch(t *testing.T) {
	store := &supFakeStore{}
	backend := &capturePlanBackend{}
	proxy, err := url.Parse("http://127.0.0.1:8788")
	if err != nil {
		t.Fatal(err)
	}
	captureProxy := *proxy
	sup := NewSupervisor(store, map[string]Backend{"obscura-cdp": backend}, SuperviseOptions{
		WatchdogInterval: time.Hour,
		CaptureProxy:     &captureProxy,
		UAFor:            func(db.BrowserLease) string { return "lease-agent" },
		AllowPrivateNetwork: func(lease db.BrowserLease) bool {
			return lease.ProxyPolicy == "lab"
		},
		EngineEndpoint: func(lease db.BrowserLease, spec LaunchSpec) string {
			return fmt.Sprintf("http://obsidra-engine-%d:%d", lease.ID, spec.Port)
		},
	})
	supAlwaysShutdown(t, sup)

	lease := supTestLease(t, 41, "obscura-cdp")
	lease.ProxyPolicy = "capture-proxy"
	lease.ProfilePath = "/data/protected/tasks/1/browser/profiles/obscura-cdp"
	if _, err := sup.Launch(context.Background(), lease); err != nil {
		t.Fatalf("launch: %v", err)
	}

	if len(backend.cfgs) == 0 {
		t.Fatal("the backend never saw a session config")
	}
	cfg := backend.cfgs[0]
	if cfg.UA != "lease-agent" {
		t.Fatalf("the lease UA policy must reach the engine, got %q", cfg.UA)
	}
	if cfg.Proxy == nil || cfg.Proxy.String() != "http://127.0.0.1:8788" {
		t.Fatalf("a capture-proxy lease must hand the engine the capture proxy, got %v", cfg.Proxy)
	}
	if cfg.AllowPrivateNetwork {
		t.Fatal("a non-lab lease must not authorize private networks")
	}
	if cfg.ProfilePath != lease.ProfilePath {
		t.Fatalf("the lease's profile must be used, got %q", cfg.ProfilePath)
	}
	// The endpoint is derived from the planned port, so it is on the config the
	// backend receives at Start, not on the one used for planning.
	startCfg := backend.cfgs[len(backend.cfgs)-1]
	if want := "http://obsidra-engine-41:9222"; startCfg.Endpoint != want {
		t.Fatalf("the per-lease endpoint must be derived from the plan, got %q want %q", startCfg.Endpoint, want)
	}
	// The planner renders from the same config, so the engine args carry it too.
	spec := backend.plans[0]
	if !strings.Contains(spec.String(), "engine=obscura-cdp") {
		t.Fatalf("unexpected plan: %s", spec.String())
	}
}

func TestSupervisorDeniesPrivateNetworkByDefaultAndAllowsLabs(t *testing.T) {
	for _, tc := range []struct {
		policy string
		want   bool
	}{{"direct", false}, {"lab", true}} {
		store := &supFakeStore{}
		backend := &capturePlanBackend{}
		sup := NewSupervisor(store, map[string]Backend{"obscura-cdp": backend}, SuperviseOptions{
			WatchdogInterval: time.Hour,
			AllowPrivateNetwork: func(lease db.BrowserLease) bool {
				return lease.ProxyPolicy == "lab"
			},
		})
		supAlwaysShutdown(t, sup)
		lease := supTestLease(t, 42, "obscura-cdp")
		lease.ProxyPolicy = tc.policy
		if _, err := sup.Launch(context.Background(), lease); err != nil {
			t.Fatalf("%s launch: %v", tc.policy, err)
		}
		if got := backend.cfgs[0].AllowPrivateNetwork; got != tc.want {
			t.Fatalf("policy %q: AllowPrivateNetwork = %v, want %v", tc.policy, got, tc.want)
		}
	}
}

func TestSupervisorNeverLaunchesWithABlankUserAgent(t *testing.T) {
	store := &supFakeStore{}
	backend := &capturePlanBackend{}
	sup := NewSupervisor(store, map[string]Backend{"obscura-cdp": backend}, SuperviseOptions{WatchdogInterval: time.Hour})
	supAlwaysShutdown(t, sup)
	lease := supTestLease(t, 43, "obscura-cdp")
	if _, err := sup.Launch(context.Background(), lease); err != nil {
		t.Fatalf("launch: %v", err)
	}
	got := backend.cfgs[0].UA
	if got == "" {
		t.Fatal("a blank UA lets a headless engine announce HeadlessChrome; the supervisor must resolve the common policy")
	}
	if got != requestpolicy.ResolveAssessmentUserAgent("") {
		t.Fatalf("default launch UA = %q, want the common assessment policy", got)
	}
}

// noopSession is a Session that does nothing, for launch-path tests.
type noopSession struct{}

func (s *noopSession) Capabilities() Capabilities { return Capabilities{} }

func (s *noopSession) Navigate(context.Context, string) error { return nil }

func (s *noopSession) Evaluate(context.Context, string) (json.RawMessage, error) {
	return nil, nil
}

func (s *noopSession) Screenshot(context.Context, ScreenshotOptions) (Artifact, error) {
	return Artifact{}, nil
}

func (s *noopSession) StorageState(context.Context) ([]byte, error)  { return nil, nil }
func (s *noopSession) SetStorageState(context.Context, []byte) error { return nil }
func (s *noopSession) Close(context.Context) error                   { return nil }
