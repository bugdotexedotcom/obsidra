package mcphttp

import (
	"context"
	"net"
	"strconv"
	"testing"
	"time"
)

func TestDialResolvedFallsBackPastRefusedAddress(t *testing.T) {
	live, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer live.Close()
	go func() {
		for {
			c, err := live.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	port := strconv.Itoa(live.Addr().(*net.TCPAddr).Port)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	dialer := &net.Dialer{Timeout: time.Second}
	// 127.0.0.2 on the same port is not bound and refuses; 127.0.0.1 answers.
	addrs := []net.IPAddr{{IP: net.ParseIP("127.0.0.2")}, {IP: net.ParseIP("127.0.0.1")}}
	conn, err := dialResolved(ctx, dialer, "tcp", port, addrs)
	if err != nil {
		t.Fatalf("fallback failed: %v", err)
	}
	conn.Close()
}

func TestDialResolvedReturnsLastError(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, err := dialResolved(ctx, &net.Dialer{Timeout: 200 * time.Millisecond}, "tcp", "1", []net.IPAddr{{IP: net.ParseIP("127.0.0.1")}}); err == nil {
		t.Fatal("expected a dial error")
	}
}
