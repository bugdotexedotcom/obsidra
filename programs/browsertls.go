package programs

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"strings"
	"sync"
	"time"

	utls "github.com/refraction-networking/utls"
)

// Why this file exists: a platform CDN in front of the bounty platforms started rejecting
// Go's TLS ClientHello (the handshake times out while curl, Python and any real browser get
// through in well under a second). The block is on the fingerprint of the ClientHello, not
// on the request: no header change, HTTP version or cipher-suite tweak from crypto/tls gets
// past it. So the handshake is performed with a browser's ClientHello (uTLS) and the
// resulting connection is handed to net/http, which then speaks ordinary HTTP/1.1.

// browserHelloSpec is the Chrome ClientHello with ALPN narrowed to HTTP/1.1. The ALPN
// values are part of the fingerprint, but negotiating h2 would be worse than a slightly
// different list: Go's HTTP client would then be talking HTTP/1.1 over an HTTP/2 connection.
var browserHelloSpec = sync.OnceValue(func() *utls.ClientHelloSpec {
	spec, err := utls.UTLSIdToSpec(utls.HelloChrome_Auto)
	if err != nil {
		return nil
	}
	for _, ext := range spec.Extensions {
		if alpn, ok := ext.(*utls.ALPNExtension); ok {
			alpn.AlpnProtocols = []string{"http/1.1"}
		}
	}
	return &spec
})

// browserHandshake completes a TLS handshake on an already dialled connection using a
// browser ClientHello. serverName is the host the certificate must be valid for.
func browserHandshake(ctx context.Context, raw net.Conn, serverName string) (net.Conn, error) {
	spec := browserHelloSpec()
	if spec == nil {
		// The library could not produce a spec in this build; a standard handshake is
		// better than failing the platform outright, even if the CDN may reject it.
		return standardHandshake(ctx, raw, serverName)
	}
	cfg := &utls.Config{ServerName: serverName, NextProtos: []string{"http/1.1"}}
	conn := utls.UClient(raw, cfg, utls.HelloCustom)
	if err := conn.ApplyPreset(spec); err != nil {
		_ = raw.Close()
		return standardHandshakeRedial()
	}
	if err := conn.HandshakeContext(ctx); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

// standardHandshake is the fallback used only when a browser spec cannot be built.
func standardHandshake(ctx context.Context, raw net.Conn, serverName string) (net.Conn, error) {
	cfg := &tls.Config{ServerName: serverName, NextProtos: []string{"http/1.1"}, MinVersion: tls.VersionTLS12}
	conn := tls.Client(raw, cfg)
	if err := conn.HandshakeContext(ctx); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

// standardHandshakeRedial exists so the ApplyPreset failure path still returns the right
// error type; it reports that the browser profile could not be applied rather than silently
// downgrading, because silently downgrading would hide a real library problem.
func standardHandshakeRedial() (net.Conn, error) {
	return nil, &browserTLSUnavailableError{}
}

type browserTLSUnavailableError struct{}

func (*browserTLSUnavailableError) Error() string {
	return "programs: the browser TLS profile could not be applied, so the connection was not attempted"
}

// dialAndHandshakeIPv4 dials and completes a stock TLS handshake against each IPv4 the
// host resolves to, returning the first connection that gets through.
//
// A CDN answer can include an address that accepts the TCP connection and then drops the
// TLS handshake (measured on HackenProof: 172.67.71.196 hung 15s and returned EOF while
// its two siblings completed in 0.1s). Picking one address and hoping is not enough, so
// every IPv4 is tried with a short budget before giving up. ALPN stays http/1.1 because
// the caller's transport is configured for HTTP/1.1 only.
// goodAddrForHost remembers the address that last completed a handshake for a host, so a
// repeat request tries it alone instead of racing every address again. Cleared when that
// address stops working.
var goodAddrForHost sync.Map // host -> string

// dialHandshakeFunc performs one dial + TLS handshake against a single address. A variable
// so tests can drive the racing and affinity logic without real network addresses.
type dialHandshakeFunc func(ctx context.Context, network, ipPort, serverName string) (net.Conn, error)

var dialHandshake dialHandshakeFunc = realDialHandshake

func realDialHandshake(ctx context.Context, network, ipPort, serverName string) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: 4 * time.Second, KeepAlive: 30 * time.Second}
	raw, err := dialer.DialContext(ctx, network, ipPort)
	if err != nil {
		return nil, err
	}
	// Offer HTTP/2 as well: one of these platforms answers an HTTP/1.1 request by hanging
	// until the client times out, while its HTTP/2 path answers at once.
	tc := tls.Client(raw, &tls.Config{ServerName: serverName, NextProtos: []string{"h2", "http/1.1"}, MinVersion: tls.VersionTLS12})
	if err := tc.HandshakeContext(ctx); err != nil {
		raw.Close()
		return nil, err
	}
	return tc, nil
}

// dialAndHandshakeIPv4 connects to a host, completing the TLS handshake against every IPv4
// address it resolves to.
//
// A CDN answer can include an address that accepts the TCP connection and then drops the
// handshake (measured on HackenProof: 172.67.71.196 hung 15s and returned EOF while its two
// siblings completed in 0.1s). Picking one address and hoping is not enough, and trying them
// in turn costs the full budget of the dead one first, so the addresses are raced and the
// first handshake to complete wins. The winner is remembered per host and tried alone next
// time, which keeps the connection count down.
func dialAndHandshakeIPv4(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("programs: bad address %q: %w", addr, err)
	}
	// Affinity first, before DNS: the address that completed a handshake last time is
	// known-good, and trying it first means a DNS hiccup does not cost the connection.
	if v, ok := goodAddrForHost.Load(host); ok {
		if ip, _ := v.(string); ip != "" {
			conn, derr := dialHandshake(ctx, network, net.JoinHostPort(ip, port), host)
			if derr == nil {
				return conn, nil
			}
			goodAddrForHost.Delete(host)
		}
	}
	ips, err := hostIPv4s(ctx, host)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("programs: %s has no IPv4 address", host)
	}
	if len(ips) == 1 {
		conn, derr := dialHandshake(ctx, network, net.JoinHostPort(ips[0], port), host)
		if derr == nil {
			goodAddrForHost.Store(host, ips[0])
		}
		return conn, derr
	}
	conn, ip, err := raceHandshakes(ctx, network, host, port, ips)
	if err != nil {
		return nil, err
	}
	goodAddrForHost.Store(host, ip)
	return conn, nil
}

// hostIPv4s lists a host's IPv4 addresses, or the host itself when it is already an address.
func hostIPv4s(ctx context.Context, host string) ([]string, error) {
	if ip := net.ParseIP(host); ip != nil {
		if ip.To4() == nil {
			return nil, fmt.Errorf("programs: %s is not an IPv4 address", host)
		}
		return []string{host}, nil
	}
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(addrs))
	for _, a := range addrs {
		if a.IP.To4() != nil {
			out = append(out, a.IP.String())
		}
	}
	return out, nil
}

// raceHandshakes dials every address concurrently and returns the first connection that
// completes its handshake, cancelling the rest. It reports which address won so the caller
// can remember it.
func raceHandshakes(ctx context.Context, network, host, port string, ips []string) (net.Conn, string, error) {
	type result struct {
		conn net.Conn
		ip   string
		err  error
	}
	attemptCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	results := make(chan result, len(ips))
	started := time.Now()
	for _, ip := range ips {
		go func(ip string) {
			conn, err := dialHandshake(attemptCtx, network, net.JoinHostPort(ip, port), host)
			results <- result{conn: conn, ip: ip, err: err}
		}(ip)
	}
	var lastErr error
	for i := 0; i < len(ips); i++ {
		select {
		case <-ctx.Done():
			return nil, "", ctx.Err()
		case r := <-results:
			if r.conn != nil {
				log.Printf("[programs] %s connected via %s in %dms (raced %d addresses)",
					host, r.ip, time.Since(started).Milliseconds(), len(ips))
				cancel()
				return r.conn, r.ip, nil
			}
			lastErr = r.err
		}
	}
	if lastErr == nil {
		lastErr = errors.New("no address answered")
	}
	return nil, "", lastErr
}

// dialPreferringIPv4 is the shared IPv4-first dialer: container NAT setups often accept the
// IPv6 SYN and then blackhole the stream, so the handshake hangs while IPv4 works. IPv6-only
// networks still work because the fallback dials the original address.
func dialPreferringIPv4(ctx context.Context, network, addr string) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
	if host, port, err := net.SplitHostPort(addr); err == nil {
		if net.ParseIP(host) == nil {
			if addrs, rerr := net.DefaultResolver.LookupIPAddr(ctx, host); rerr == nil {
				for _, a := range addrs {
					if a.IP.To4() != nil {
						return dialer.DialContext(ctx, network, net.JoinHostPort(a.IP.String(), port))
					}
				}
			}
		}
	}
	return dialer.DialContext(ctx, network, addr)
}

// browserTLSPlatforms are the platforms whose CDN has rejected the standard handshake. The
// browser handshake is only ever used for them, and only after the standard one failed:
// measured against a healthy route it costs nothing on HackerOne but up to 15 seconds on
// HackenProof, and a poll round reads the HackenProof sitemap before every program page.
func browserTLSPlatforms() []string {
	return []string{"hackerone.com", "hackenproof.com"}
}

// isBrowserTLSPlatform reports whether host belongs to one of those platforms.
func isBrowserTLSPlatform(host string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	for _, h := range browserTLSPlatforms() {
		if host == h || strings.HasSuffix(host, "."+h) {
			return true
		}
	}
	return false
}

// browserTLSForgetAfter is how long a host stays on the browser handshake before the cheap
// path is tried again. Long enough to stop paying a handshake timeout every round while a
// block is active, short enough to return to the cheap path when it lifts.
const browserTLSForgetAfter = 10 * time.Minute

// browserTLSHosts remembers which hosts currently need the browser handshake.
var browserTLSHosts sync.Map // host -> time.Time (when the mark expires)

// hostNeedsBrowserTLS reports whether this host recently failed the standard handshake and
// should therefore go straight to the browser one.
func hostNeedsBrowserTLS(host string) bool {
	key := strings.ToLower(host)
	if v, ok := browserTLSHosts.Load(key); ok {
		if expiry, ok := v.(time.Time); ok && time.Now().Before(expiry) {
			return true
		}
		browserTLSHosts.Delete(key)
	}
	return false
}

// markHostNeedsBrowserTLS records that this host rejected the standard handshake.
func markHostNeedsBrowserTLS(host string) {
	browserTLSHosts.Store(strings.ToLower(host), time.Now().Add(browserTLSForgetAfter))
}

// clearBrowserTLSHosts drops every mark. Tests use it; production does not need it because
// the marks expire on their own.
func clearBrowserTLSHosts() {
	browserTLSHosts.Range(func(k, _ any) bool { browserTLSHosts.Delete(k); return true })
}

// isTLSHandshakeFailure reports whether an error is the fingerprint block (or the IPv6
// blackhole that presents the same way) rather than something a retry cannot fix, such as a
// certificate error or a refused connection.
func isTLSHandshakeFailure(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "tls handshake") || strings.Contains(msg, "handshake timeout") ||
		strings.Contains(msg, "tls: handshake failure") || strings.Contains(msg, "connection reset by peer") ||
		strings.Contains(msg, "unexpected eof")
}

// dialPlatformTLS is the DialTLSContext of the platform transport. It tries the cheap
// standard handshake first and only pays for the browser handshake on a platform host that
// failed it, or that failed it recently. Either way a failure is retried once with the other
// stack, so a single interrupted handshake does not fail the round.
func dialPlatformTLS(ctx context.Context, network, addr string) (net.Conn, error) {
	host, _, splitErr := net.SplitHostPort(addr)
	if splitErr != nil {
		host = addr
	}
	platform := isBrowserTLSPlatform(host)
	if platform && hostNeedsBrowserTLS(host) {
		conn, err := dialWith(ctx, network, addr, host, true)
		if err == nil {
			return conn, nil
		}
		// The browser handshake is not a guarantee either; fall back once, and return to
		// the cheap path if it works again.
		conn, fallbackErr := dialWith(ctx, network, addr, host, false)
		if fallbackErr == nil {
			browserTLSHosts.Delete(strings.ToLower(host))
			return conn, nil
		}
		return nil, err
	}
	conn, err := dialWith(ctx, network, addr, host, false)
	if err == nil {
		return conn, nil
	}
	if !platform || !isTLSHandshakeFailure(err) {
		return nil, err
	}
	// The cheap path failed the way the fingerprint block fails: remember it and try the
	// browser handshake in this same call, so the round still succeeds instead of burning
	// another poll interval. The retry needs its own deadline: the transport's TLS handshake
	// timeout has just elapsed on the first attempt, so the inherited context is already done.
	markHostNeedsBrowserTLS(host)
	retryCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), browserTLSRetryTimeout)
	defer cancel()
	return dialWith(retryCtx, network, addr, host, true)
}

// browserTLSRetryTimeout bounds the browser-handshake retry that follows a failed standard
// handshake: it has to outlive the transport's own handshake timeout, and it should not
// double the time a round can spend on one dead connection.
const browserTLSRetryTimeout = 20 * time.Second

// dialWith dials and completes one handshake, choosing the stack.
func dialWith(ctx context.Context, network, addr, host string, browser bool) (net.Conn, error) {
	raw, err := dialPreferringIPv4(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	if browser {
		return browserHandshake(ctx, raw, host)
	}
	return standardHandshake(ctx, raw, host)
}
