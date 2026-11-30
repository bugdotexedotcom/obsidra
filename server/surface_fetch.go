package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"time"

	"obsidra/agent"
)

// configureSurfaceFetch wires map_surface's egress fetcher through the capture proxy,
// using a browser-shaped user agent: the target WAF rejects scanner fingerprints
// (ffuf's default UA was 100% rejected on the live target) while browser/curl shapes
// passed. Bodies are capped so one bundle cannot exhaust memory.
func configureSurfaceFetch(m *Manager) {
	if m == nil || m.Traffic() == nil {
		agent.SurfaceFetch = nil
		return
	}
	store := m.Traffic()
	transport := &http.Transport{DisableKeepAlives: false}
	if pu, err := url.Parse(store.ProxyAddr()); err == nil {
		transport.Proxy = http.ProxyURL(pu)
		if pem, rerr := os.ReadFile(store.CACertPath()); rerr == nil {
			pool, perr := x509.SystemCertPool()
			if perr != nil {
				pool = x509.NewCertPool()
			}
			if pool.AppendCertsFromPEM(pem) {
				transport.TLSClientConfig = &tls.Config{RootCAs: pool}
			}
		}
	}
	client := &http.Client{Transport: transport, Timeout: 30 * time.Second}
	const maxBody = 8 << 20
	fetch := func(ctx context.Context, rawURL string, extra map[string]string) (int, string, []byte, map[string][]string, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
		if err != nil {
			return 0, "", nil, nil, err
		}
		req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36")
		req.Header.Set("Accept", "*/*")
		for k, v := range extra {
			req.Header.Set(k, v)
		}
		resp, err := client.Do(req)
		if err != nil {
			return 0, "", nil, nil, err
		}
		defer resp.Body.Close()
		body, rerr := io.ReadAll(io.LimitReader(resp.Body, maxBody))
		if rerr != nil {
			return resp.StatusCode, resp.Header.Get("Content-Type"), body, resp.Header, fmt.Errorf("read body: %w", rerr)
		}
		return resp.StatusCode, resp.Header.Get("Content-Type"), body, resp.Header, nil
	}
	agent.SurfaceFetch = func(ctx context.Context, rawURL string) (int, string, []byte, error) {
		st, ct, body, _, err := fetch(ctx, rawURL, nil)
		return st, ct, body, err
	}
	agent.SurfaceFetchHeaders = fetch
}
