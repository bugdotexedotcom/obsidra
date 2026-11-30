package server

import (
	"net/http"
	"testing"
)

// TestUpstreamPoolRotates: consecutive requests cycle through every proxy and wrap.
func TestUpstreamPoolRotates(t *testing.T) {
	pool, err := newUpstreamPool([]string{"http://aws1:3128", "http://do1:3128", "socks5://do2:1080"})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"aws1:3128", "do1:3128", "do2:1080", "aws1:3128"}
	req := &http.Request{}
	for i, w := range want {
		u, err := pool.pick(req)
		if err != nil || u == nil {
			t.Fatalf("pick %d: %v", i, err)
		}
		if u.Host != w {
			t.Fatalf("pick %d = %s, want %s", i, u.Host, w)
		}
	}
}

// TestStartTaskEgressPoolRegistersTaskProxy: the pool capture proxy must be exposed as
// the task's proxy so workers' Bash/browser traffic rotates through it.
func TestStartTaskEgressPoolRegistersTaskProxy(t *testing.T) {
	m := &Manager{dir: t.TempDir()}
	defer m.CloseJumps()
	if err := m.StartTaskEgressPool(7, []string{"http://127.0.0.1:9", "http://127.0.0.1:10"}); err != nil {
		t.Fatal(err)
	}
	addr, ca, ok := m.TaskProxy(7)
	if !ok || addr == "" || ca == "" {
		t.Fatalf("task proxy = %q ca=%q ok=%v", addr, ca, ok)
	}
	if err := m.StartTaskEgressPool(8, []string{"http://127.0.0.1:9"}); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := m.TaskProxy(8); !ok {
		t.Fatal("second task pool missing")
	}
	m.StopTaskJump(7)
	if _, _, ok := m.TaskProxy(7); ok {
		t.Fatal("pool not torn down")
	}
}
