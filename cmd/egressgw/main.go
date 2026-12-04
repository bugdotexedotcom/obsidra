// Command egressgw is a small rotating egress gateway: HTTP clients send CONNECT
// or plain HTTP to it, and it forwards each request through the next upstream
// proxy. Upstreams may be http:// or socks5://. Rotation is round-robin per
// request; a "sticky-<key>" proxy username pins a session to one upstream.
//
// Env:
//
//	EGRESS_LISTEN     listen address (default 127.0.0.1:18080)
//	EGRESS_UPSTREAMS  comma-separated upstreams (http:// or socks5://)
//	EGRESS_COOLDOWN   seconds to skip an upstream after a failure (default 30)
package main

import (
	"bufio"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type upstream struct {
	url      *url.URL
	raw      string
	failures int64
	oks      atomic.Int64 // successful canary/real probes
	blocks   atomic.Int64 // canary responses that looked like a WAF/geo block
	failedAt atomic.Int64 // unix seconds of last failure or block
}

type gateway struct {
	upstreams   []*upstream
	next        atomic.Uint64
	cooldown    time.Duration
	canaryURL   string        // optional: probe each upstream and cool down blocked exits
	canaryEvery time.Duration // default 60s
}

func main() {
	addrs := strings.TrimSpace(os.Getenv("EGRESS_LISTEN"))
	if addrs == "" {
		addrs = "127.0.0.1:18080"
	}
	cooldown := 30 * time.Second
	if v := strings.TrimSpace(os.Getenv("EGRESS_COOLDOWN")); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			cooldown = time.Duration(n) * time.Second
		}
	}
	up, err := parseUpstreams(os.Getenv("EGRESS_UPSTREAMS"))
	if err != nil {
		log.Fatalf("egressgw: %v", err)
	}
	g := &gateway{upstreams: up, cooldown: cooldown}
	g.canaryURL = strings.TrimSpace(os.Getenv("EGRESS_CANARY_URL"))
	g.canaryEvery = 60 * time.Second
	if v := strings.TrimSpace(os.Getenv("EGRESS_CANARY_INTERVAL")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			g.canaryEvery = time.Duration(n) * time.Second
		}
	}
	if g.canaryURL != "" {
		go g.canaryLoop()
	}
	log.Printf("egressgw: %d upstream(s) on %s (canary %q every %s)", len(up), addrs, g.canaryURL, g.canaryEvery)
	srv := &http.Server{Addr: addrs, Handler: g, ReadHeaderTimeout: 20 * time.Second}
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("egressgw: %v", err)
	}
}

func parseUpstreams(raw string) ([]*upstream, error) {
	var out []*upstream
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		u, err := url.Parse(part)
		if err != nil || u.Host == "" {
			return nil, fmt.Errorf("invalid upstream %q", part)
		}
		switch u.Scheme {
		case "http", "https", "socks5", "socks5h":
		default:
			return nil, fmt.Errorf("unsupported upstream scheme %q", u.Scheme)
		}
		out = append(out, &upstream{url: u, raw: part})
	}
	if len(out) == 0 {
		return nil, errors.New("EGRESS_UPSTREAMS is empty")
	}
	return out, nil
}

// pick returns the upstream for a request: sticky keys hash to a fixed slot,
// everything else round-robins, skipping upstreams in cooldown.
func (g *gateway) pick(sticky string) *upstream {
	n := len(g.upstreams)
	now := time.Now().Unix()
	start := 0
	if sticky != "" {
		start = int(stickyHash(sticky) % uint64(n))
	} else {
		start = int(g.next.Add(1)-1) % n
	}
	for i := 0; i < n; i++ {
		u := g.upstreams[(start+i)%n]
		last := u.failedAt.Load()
		if last > 0 && now-last < int64(g.cooldown.Seconds()) {
			continue // in cooldown
		}
		return u
	}
	return g.upstreams[start%n] // all cooling down: use it anyway rather than fail closed
}

// blockedStatus reports whether an HTTP status from the canary is the shape of a
// WAF/geo block rather than a real answer. A blocked exit is cooled down exactly like a
// dead one, so the next requests move to another IP.
func blockedStatus(code int) bool {
	switch code {
	case http.StatusForbidden, http.StatusTooManyRequests, http.StatusUnavailableForLegalReasons, http.StatusServiceUnavailable:
		return true
	}
	return false
}

// canaryLoop probes every upstream through the canary URL. This is the difference
// between "the proxy is dead" (handled by in-request failover) and "this exit's IP is
// blocked by the target's edge" (a TCP-healthy proxy that must be skipped): a blocked
// or failed canary cools the upstream down for the normal cooldown window.
func (g *gateway) canaryLoop() {
	u, err := url.Parse(g.canaryURL)
	if err != nil || u.Host == "" {
		log.Printf("egressgw: canary URL %q is invalid; canary disabled", g.canaryURL)
		return
	}
	port := u.Port()
	if port == "" {
		port = "80"
		if u.Scheme == "https" {
			port = "443"
		}
	}
	target := u.Hostname() + ":" + port
	for {
		parts := make([]string, 0, len(g.upstreams))
		for i, up := range g.upstreams {
			code, err := probeThrough(up, u, target)
			switch {
			case err != nil:
				up.failed()
				parts = append(parts, fmt.Sprintf("up%d(error:%v)", i, err))
			case blockedStatus(code):
				up.blocks.Add(1)
				up.failedAt.Store(time.Now().Unix())
				parts = append(parts, fmt.Sprintf("up%d(blocked:%d)", i, code))
			default:
				up.oks.Add(1)
				parts = append(parts, fmt.Sprintf("up%d(ok:%d)", i, code))
			}
		}
		log.Printf("egressgw canary %s: %s", u.Redacted(), strings.Join(parts, " "))
		time.Sleep(g.canaryEvery)
	}
}

// probeThrough sends one GET request through the upstream (HEAD is rejected by some
// CDNs with a 520, which would make every upstream look broken) and returns the status code.
// The canary only answers "is this exit usable for this class of traffic", so TLS
// verification is intentionally relaxed: the tunnels are the operator's own boxes.
func probeThrough(up *upstream, u *url.URL, target string) (int, error) {
	conn, err := dialUpstream(up, target)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	var rw io.ReadWriter = conn
	if u.Scheme == "https" {
		tc := tls.Client(conn, &tls.Config{ServerName: u.Hostname(), InsecureSkipVerify: true, MinVersion: tls.VersionTLS12})
		if err := tc.Handshake(); err != nil {
			return 0, err
		}
		rw = tc
	}
	_ = conn.SetDeadline(time.Now().Add(12 * time.Second))
	fmt.Fprintf(rw, "GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36\r\nAccept: */*\r\nConnection: close\r\n\r\n", u.RequestURI(), u.Host)
	resp, err := http.ReadResponse(bufio.NewReader(rw), nil)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	return resp.StatusCode, nil
}

func stickyHash(s string) uint64 {
	var h uint64 = 1469598103934665603
	for i := 0; i < len(s); i++ {
		h ^= uint64(s[i])
		h *= 1099511628211
	}
	return h
}

func (u *upstream) failed() {
	u.failures++
	u.failedAt.Store(time.Now().Unix())
}

func stickyKey(r *http.Request) string {
	h := r.Header.Get("Proxy-Authorization")
	if h == "" {
		return ""
	}
	const prefix = "Basic "
	if !strings.HasPrefix(h, prefix) {
		return ""
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(h[len(prefix):]))
	if err != nil {
		return ""
	}
	user, _, _ := strings.Cut(string(raw), ":")
	if strings.HasPrefix(user, "sticky-") {
		return strings.TrimPrefix(user, "sticky-")
	}
	return ""
}

func (g *gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	up := g.pick(stickyKey(r))
	if r.Method == http.MethodConnect {
		g.handleConnect(w, r, up)
		return
	}
	g.handleHTTP(w, r, up)
}

// dialWithFailover tries the selected upstream, then the rest of the pool (round-robin,
// skipping cooled ones) until one accepts the CONNECT. Each failed attempt is marked so
// the upstream cools down for subsequent requests.
func (g *gateway) dialWithFailover(first *upstream, target, sticky string) (net.Conn, *upstream, error) {
	up := first
	var lastErr error
	for attempt := 0; attempt < len(g.upstreams); attempt++ {
		conn, err := dialUpstream(up, target)
		if err == nil {
			return conn, up, nil
		}
		lastErr = err
		up.failed()
		if sticky != "" {
			break // a pinned session must not silently move to another exit
		}
		up = g.pick("")
	}
	if lastErr == nil {
		lastErr = errors.New("no upstream available")
	}
	return nil, up, lastErr
}

func (g *gateway) handleConnect(w http.ResponseWriter, r *http.Request, up *upstream) {
	target := r.Host
	if target == "" {
		http.Error(w, "missing CONNECT target", http.StatusBadRequest)
		return
	}
	// Fail over inside the SAME request: a dead/blocked upstream must not cost the
	// client a failed request. Sticky sessions stay on their pinned upstream (a
	// pinned session that dies is reported so the client can rotate).
	conn, picked, err := g.dialWithFailover(up, target, stickyKey(r))
	if err != nil {
		http.Error(w, "upstream: "+err.Error(), http.StatusBadGateway)
		return
	}
	up = picked
	defer conn.Close()
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijack unsupported", http.StatusInternalServerError)
		return
	}
	client, _, err := hj.Hijack()
	if err != nil {
		return
	}
	defer client.Close()
	if _, err := client.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		return
	}
	go io.Copy(conn, client)
	io.Copy(client, conn)
}

func (g *gateway) handleHTTP(w http.ResponseWriter, r *http.Request, up *upstream) {
	if up.url.Scheme == "socks5" || up.url.Scheme == "socks5h" {
		conn, picked, err := g.dialWithFailover(up, targetAddr(r.Host, "80"), stickyKey(r))
		if err != nil {
			http.Error(w, "upstream: "+err.Error(), http.StatusBadGateway)
			return
		}
		up = picked
		defer conn.Close()
		if err := r.Write(conn); err != nil {
			return
		}
		resp, err := http.ReadResponse(bufio.NewReader(conn), r)
		if err != nil {
			up.failed()
			return
		}
		defer resp.Body.Close()
		for k, vs := range resp.Header {
			for _, v := range vs {
				w.Header().Add(k, v)
			}
		}
		w.WriteHeader(resp.StatusCode)
		io.Copy(w, resp.Body)
		return
	}
	// HTTP upstream: forward through it using the stdlib transport.
	tr := &http.Transport{Proxy: http.ProxyURL(up.url)}
	defer tr.CloseIdleConnections()
	out := r.Clone(r.Context())
	out.RequestURI = ""
	resp, err := tr.RoundTrip(out)
	if err != nil {
		up.failed()
		http.Error(w, "upstream: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	for k, vs := range resp.Header {
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	io.Copy(w, resp.Body)
}

// dialUpstream opens a tunnel to target through one upstream.
// targetAddr adds the default scheme port when the request has none.
func targetAddr(host, defaultPort string) string {
	if _, _, err := net.SplitHostPort(host); err == nil {
		return host
	}
	return net.JoinHostPort(strings.Trim(host, "[]"), defaultPort)
}

func dialUpstream(up *upstream, target string) (net.Conn, error) {
	switch up.url.Scheme {
	case "http", "https":
		conn, err := net.DialTimeout("tcp", up.url.Host, 15*time.Second)
		if err != nil {
			return nil, err
		}
		req := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n", target, target)
		if up.url.User != nil {
			pass, _ := up.url.User.Password()
			req += "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(up.url.User.Username()+":"+pass)) + "\r\n"
		}
		if _, err := conn.Write([]byte(req + "\r\n")); err != nil {
			conn.Close()
			return nil, err
		}
		br := bufio.NewReader(conn)
		resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
		if err != nil {
			conn.Close()
			return nil, err
		}
		if resp.StatusCode != http.StatusOK {
			conn.Close()
			return nil, fmt.Errorf("upstream CONNECT status %d", resp.StatusCode)
		}
		return conn, nil
	case "socks5", "socks5h":
		return dialSOCKS5(up, target)
	default:
		return nil, fmt.Errorf("unsupported scheme %s", up.url.Scheme)
	}
}

// dialSOCKS5 does a minimal SOCKS5 CONNECT. When the upstream URL carries
// credentials they are sent; Tor uses a random username per connection to
// isolate circuits (see IsolateSOCKSAuth), which is how per-request rotation is
// achieved against a single Tor endpoint.
func dialSOCKS5(up *upstream, target string) (net.Conn, error) {
	conn, err := net.DialTimeout("tcp", up.url.Host, 20*time.Second)
	if err != nil {
		return nil, err
	}
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		conn.Close()
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		conn.Close()
		return nil, err
	}
	hasAuth := up.url.User != nil
	methods := []byte{0x00}
	if hasAuth {
		methods = []byte{0x00, 0x02}
	}
	if _, err := conn.Write(append([]byte{0x05, byte(len(methods))}, methods...)); err != nil {
		conn.Close()
		return nil, err
	}
	resp := make([]byte, 2)
	if _, err := io.ReadFull(conn, resp); err != nil {
		conn.Close()
		return nil, err
	}
	if resp[0] != 0x05 {
		conn.Close()
		return nil, errors.New("socks5: bad version")
	}
	if resp[1] == 0x02 { // username/password auth
		user := up.url.User.Username()
		pass, _ := up.url.User.Password()
		msg := []byte{0x01, byte(len(user))}
		msg = append(msg, user...)
		msg = append(msg, byte(len(pass)))
		msg = append(msg, pass...)
		if _, err := conn.Write(msg); err != nil {
			conn.Close()
			return nil, err
		}
		if _, err := io.ReadFull(conn, resp); err != nil {
			conn.Close()
			return nil, err
		}
		if resp[1] != 0x00 {
			conn.Close()
			return nil, errors.New("socks5: auth failed")
		}
	}
	req := []byte{0x05, 0x01, 0x00}
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			req = append(req, 0x01)
			req = append(req, ip4...)
		} else {
			req = append(req, 0x04)
			req = append(req, ip.To16()...)
		}
	} else {
		if len(host) > 255 {
			conn.Close()
			return nil, errors.New("socks5: host too long")
		}
		req = append(req, 0x03, byte(len(host)))
		req = append(req, host...)
	}
	var p [2]byte
	binary.BigEndian.PutUint16(p[:], uint16(port))
	req = append(req, p[:]...)
	if _, err := conn.Write(req); err != nil {
		conn.Close()
		return nil, err
	}
	head := make([]byte, 4)
	if _, err := io.ReadFull(conn, head); err != nil {
		conn.Close()
		return nil, err
	}
	if head[1] != 0x00 {
		conn.Close()
		return nil, fmt.Errorf("socks5: connect status %d", head[1])
	}
	switch head[3] {
	case 0x01:
		_, err = io.CopyN(io.Discard, conn, 4)
	case 0x03:
		l := make([]byte, 1)
		_, err = io.ReadFull(conn, l)
		if err == nil {
			_, err = io.CopyN(io.Discard, conn, int64(l[0]))
		}
	case 0x04:
		_, err = io.CopyN(io.Discard, conn, 16)
	default:
		err = errors.New("socks5: bad address type")
	}
	if err != nil {
		conn.Close()
		return nil, err
	}
	if _, err = io.CopyN(io.Discard, conn, 2); err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

// keep net and sync referenced for readers of the file; both are used above.
var _ = net.IPv4len
var _ = sync.Mutex{}
