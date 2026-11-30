package programs

import (
	"context"
	"errors"
	"net"
	"runtime"
	"sync/atomic"
	"testing"
	"time"
)

// stubHandshake installs a fake dialHandshake for one test and restores the real one.
func stubHandshake(t *testing.T, fn dialHandshakeFunc) {
	t.Helper()
	prev := dialHandshake
	dialHandshake = fn
	clearBrowserTLSHosts()
	goodAddrForHost.Range(func(k, _ any) bool { goodAddrForHost.Delete(k); return true })
	t.Cleanup(func() {
		dialHandshake = prev
		goodAddrForHost.Range(func(k, _ any) bool { goodAddrForHost.Delete(k); return true })
	})
}

// waitAttempts blocks until n handshakes have STARTED. The race returns as soon as one
// address wins, so a loser may not have been scheduled yet when the winner returns: without
// this wait the loser's attempt is counted after the assertion (or after the counter is
// reset for the next phase), which is a scheduling race in the TEST and not in the code.
func waitAttempts(t *testing.T, attempts *atomic.Int32, n int32) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for attempts.Load() < n && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if got := attempts.Load(); got < n {
		t.Fatalf("only %d of %d handshakes started", got, n)
	}
}

// fakeConn is a net.Conn whose Close is observable, so a test can prove losers are closed.
type fakeConn struct {
	net.Conn
	closed atomic.Bool
}

func (c *fakeConn) Close() error { c.closed.Store(true); return nil }

// TestRaceHandshakesPrefersTheWorkingAddress: one address accepts and then never completes
// the handshake (the measured HackenProof failure); the race must return the working one
// without waiting for the dead one's budget.
func TestRaceHandshakesPrefersTheWorkingAddress(t *testing.T) {
	good := &fakeConn{}
	var attempts atomic.Int32
	stubHandshake(t, func(ctx context.Context, network, ipPort, serverName string) (net.Conn, error) {
		attempts.Add(1)
		if ipPort == "10.0.0.1:443" {
			<-ctx.Done() // blackholed: never completes on its own
			return nil, ctx.Err()
		}
		return good, nil
	})
	conn, ip, err := raceHandshakes(context.Background(), "tcp", "example.test", "443", []string{"10.0.0.1", "10.0.0.2"})
	if err != nil {
		t.Fatal(err)
	}
	if conn != good || ip != "10.0.0.2" {
		t.Fatalf("winner = %q, want 10.0.0.2", ip)
	}
	waitAttempts(t, &attempts, 2)
	if attempts.Load() != 2 {
		t.Fatalf("attempts = %d, want both addresses raced", attempts.Load())
	}
}

// TestRaceHandshakesCancelsLosers: the dead attempt must be cancelled, not left hanging, or
// every slow address leaks a goroutine for the life of the process.
func TestRaceHandshakesCancelsLosers(t *testing.T) {
	var cancelled atomic.Int32
	stubHandshake(t, func(ctx context.Context, network, ipPort, serverName string) (net.Conn, error) {
		if ipPort == "10.1.0.1:443" {
			<-ctx.Done()
			cancelled.Add(1)
			return nil, ctx.Err()
		}
		return &fakeConn{}, nil
	})
	before := runtime.NumGoroutine()
	conn, _, err := raceHandshakes(context.Background(), "tcp", "example.test", "443", []string{"10.1.0.1", "10.1.0.2"})
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && cancelled.Load() == 0 {
		time.Sleep(10 * time.Millisecond)
	}
	if cancelled.Load() == 0 {
		t.Fatal("the losing attempt was not cancelled")
	}
	time.Sleep(100 * time.Millisecond)
	if after := runtime.NumGoroutine(); after > before+2 {
		t.Fatalf("goroutines grew from %d to %d", before, after)
	}
}

// TestDialAndHandshakeRemembersTheWorkingAddress: after a race picks an address, the next
// connection must try that address alone instead of racing every address again.
func TestDialAndHandshakeRemembersTheWorkingAddress(t *testing.T) {
	var attempts atomic.Int32
	stubHandshake(t, func(ctx context.Context, network, ipPort, serverName string) (net.Conn, error) {
		attempts.Add(1)
		if ipPort == "10.2.0.1:443" {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		return &fakeConn{}, nil
	})
	// First call: host resolves via the seam, so pass an explicit IP list through the
	// package-level resolver by using an address literal is not possible for two IPs;
	// exercise the race through raceHandshakes and then the affinity cache directly.
	conn, ip, err := raceHandshakes(context.Background(), "tcp", "affinity.test", "443", []string{"10.2.0.1", "10.2.0.2"})
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	// Both first-round attempts must have registered before the counter is reset, or the
	// loser's increment lands in the second round's count.
	waitAttempts(t, &attempts, 2)
	goodAddrForHost.Store("affinity.test", ip)
	attempts.Store(0)

	// Second call through the real entry point: it must use the remembered address only.
	conn2, err := dialAndHandshakeIPv4(context.Background(), "tcp", "affinity.test:443")
	if err != nil {
		t.Fatal(err)
	}
	conn2.Close()
	if got := attempts.Load(); got != 1 {
		t.Fatalf("attempts = %d, want 1 (the remembered address, no race)", got)
	}
}

// TestRaceHandshakesReportsAllFailures: when every address fails, the error surfaces rather
// than hanging or returning a nil connection.
func TestRaceHandshakesReportsAllFailures(t *testing.T) {
	stubHandshake(t, func(context.Context, string, string, string) (net.Conn, error) {
		return nil, errors.New("refused")
	})
	if _, _, err := raceHandshakes(context.Background(), "tcp", "dead.test", "443", []string{"10.3.0.1", "10.3.0.2"}); err == nil {
		t.Fatal("want an error when no address answers")
	}
}
