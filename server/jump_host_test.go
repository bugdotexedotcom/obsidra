package server

import (
	"context"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"
)

func TestParseJumpHost(t *testing.T) {
	p, err := parseJumpHost("http://u:p@proxy:8080", "")
	if err != nil || p.proxyURL == nil || p.proxyURL.Host != "proxy:8080" {
		t.Fatalf("proxy parse: %+v err=%v", p, err)
	}
	s, err := parseJumpHost("ssh user@bastion:secret", "")
	if err != nil || s.sshUser != "user" || s.sshHost != "bastion" || s.sshPass != "secret" || s.sshPort != 22 {
		t.Fatalf("ssh parse: %+v err=%v", s, err)
	}
	s2, err := parseJumpHost("ssh user@bastion", "column-secret")
	if err != nil || s2.sshPass != "column-secret" {
		t.Fatalf("ssh column password: %+v err=%v", s2, err)
	}
	s3, err := parseJumpHost("ssh://user:pw@bastion:2222", "")
	if err != nil || s3.sshPort != 2222 || s3.sshPass != "pw" {
		t.Fatalf("ssh url: %+v err=%v", s3, err)
	}
	for _, bad := range []string{"", "ftp://x:1", "ssh user@host", "ssh"} {
		if _, err := parseJumpHost(bad, ""); err == nil {
			t.Fatalf("accepted invalid jump host %q", bad)
		}
	}
}

func TestJumpPasswordSeal(t *testing.T) {
	key := jumpEncKey([]byte("test-key"))
	enc := encryptJumpPassword(key, "s3cret")
	if enc == "" || enc == "s3cret" {
		t.Fatalf("password not sealed: %q", enc)
	}
	if _, err := base64.StdEncoding.DecodeString(enc); err != nil {
		t.Fatalf("sealed value is not base64: %v", err)
	}
	if got := decryptJumpPassword(key, enc); got != "s3cret" {
		t.Fatalf("round trip = %q", got)
	}
	if decryptJumpPassword(jumpEncKey([]byte("other")), enc) != "" {
		t.Fatal("wrong key decrypted the password")
	}
}

// TestTaskJumpFailsClosed: a task jump proxy with an unreachable upstream must
// fail the request rather than dial the target directly.
func TestTaskJumpFailsClosed(t *testing.T) {
	var hits int
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		io.WriteString(w, "target reached")
	}))
	defer target.Close()

	m := &Manager{dir: t.TempDir()}
	if err := m.StartTaskJump(1, "http://127.0.0.1:9", ""); err != nil {
		t.Fatalf("start jump: %v", err)
	}
	defer m.CloseJumps()
	if err := m.StartTaskJump(2, "socks5://127.0.0.1:9", ""); err != nil {
		t.Fatalf("start second jump: %v", err)
	}
	if _, _, ok := m.TaskProxy(2); !ok {
		t.Fatal("second task jump missing")
	}
	addr, ca, ok := m.TaskProxy(1)
	if !ok || addr == "" || ca == "" {
		t.Fatalf("task proxy = %q ca=%q ok=%v", addr, ca, ok)
	}

	proxyURL, _ := url.Parse("http://" + addr)
	client := &http.Client{
		Timeout:   3 * time.Second,
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
	}
	gotProxyFailure := false
	var lastErr error
	for i := 0; i < 20; i++ {
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, target.URL, nil)
		resp, err := client.Do(req)
		if err == nil {
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			if hits > 0 {
				t.Fatalf("request reached the target directly (status %d)", resp.StatusCode)
			}
			if resp.StatusCode == http.StatusOK {
				t.Fatal("request reached the target through the dead jump host")
			}
			gotProxyFailure = true
			break
		}
		lastErr = err
		time.Sleep(50 * time.Millisecond)
	}
	if !gotProxyFailure && lastErr == nil {
		t.Fatal("expected a failed request or a proxy error response")
	}
	if hits != 0 {
		t.Fatalf("target was hit %d times despite an unreachable jump host", hits)
	}
	// stop must be idempotent and release the listener
	m.StopTaskJump(1)
	m.StopTaskJump(1)
	if c, err := net.DialTimeout("tcp", addr, 200*time.Millisecond); err == nil {
		c.Close()
		t.Fatal("task proxy listener still open after stop")
	}
}

func TestParseBareSSHJumpHost(t *testing.T) {
	spec, err := parseJumpHost("greyboxusr@172.24.162.102", "secret")
	if err != nil {
		t.Fatal(err)
	}
	if spec.sshUser != "greyboxusr" || spec.sshHost != "172.24.162.102" || spec.sshPort != 22 || spec.sshPass != "secret" {
		t.Fatalf("bare ssh spec = %+v", spec)
	}
	if _, err := parseJumpHost("greyboxusr@172.24.162.102", ""); err == nil {
		t.Fatal("bare ssh without a password must be rejected")
	}
}

func TestParseJumpHostSSHURLMissingUserDoesNotPanic(t *testing.T) {
	for _, raw := range []string{"ssh://bastion", "ssh://bastion:2222", "ssh://:pass@bastion"} {
		_, err := parseJumpHost(raw, "secret")
		if err == nil {
			t.Fatalf("parseJumpHost(%q) succeeded, want error requiring username", raw)
		}
		if err.Error() != "ssh jump URL requires a username" {
			t.Fatalf("parseJumpHost(%q) err = %q, want %q", raw, err.Error(), "ssh jump URL requires a username")
		}
	}
}

func TestStartTaskJumpBindsLoopbackOnly(t *testing.T) {
	m := &Manager{dir: t.TempDir()}
	if err := m.StartTaskJump(42, "http://127.0.0.1:9", ""); err != nil {
		t.Fatalf("StartTaskJump: %v", err)
	}
	defer m.CloseJumps()

	m.jumpMu.Lock()
	j := m.jumps[42]
	m.jumpMu.Unlock()
	if j == nil || j.tr == nil {
		t.Fatal("missing taskJump")
	}
	gotAddr := j.tr.ProxyAddr()
	u, err := url.Parse(gotAddr)
	if err != nil {
		t.Fatalf("parse ProxyAddr %q: %v", gotAddr, err)
	}
	if u.Hostname() != "127.0.0.1" {
		t.Fatalf("task jump proxy bound to %q (%q), want 127.0.0.1", u.Hostname(), gotAddr)
	}
}
