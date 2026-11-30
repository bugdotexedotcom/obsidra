package programs

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// PlatformProxyFromEnv returns the proxy the platform clients should use, or nil.
//
// A platform can block an egress address outright (measured: bugcrowd.com stopped
// answering this host after a burst of polling). Routing the poll through an HTTP or
// SOCKS proxy is the only lever an operator has at that point, so the clients accept one.
// The value comes from OBSIDRA_PROGRAMS_PROXY and is a standard proxy URL:
//
//	http://127.0.0.1:8080   socks5://127.0.0.1:1080
func PlatformProxyFromEnv(getenv func(string) string) (*url.URL, error) {
	raw := strings.TrimSpace(getenv("OBSIDRA_PROGRAMS_PROXY"))
	if raw == "" {
		return nil, nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("OBSIDRA_PROGRAMS_PROXY: %w", err)
	}
	if u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("OBSIDRA_PROGRAMS_PROXY: %q is not a proxy URL (want scheme://host:port)", raw)
	}
	return u, nil
}

// platformRedirectPolicy pins redirects to one platform's own hosts. The clients carry
// API tokens and session cookies; a redirect off the platform must fail rather than be
// followed, even though net/http drops most credential headers on a cross-host hop.
func platformRedirectPolicy(allowedSuffixes ...string) func(*http.Request, []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return fmt.Errorf("programs: stopped after %d redirects", len(via))
		}
		host := strings.ToLower(req.URL.Hostname())
		for _, suffix := range allowedSuffixes {
			suffix = strings.ToLower(strings.TrimPrefix(suffix, "."))
			if host == suffix || strings.HasSuffix(host, "."+suffix) {
				return nil
			}
		}
		return fmt.Errorf("programs: refusing redirect to %q (outside the platform)", host)
	}
}
