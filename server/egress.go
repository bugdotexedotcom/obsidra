package server

import (
	"fmt"
	"net/url"
	"strings"
)

// validateEgressProxies checks a task's egress pool before it is stored: only
// explicit proxy URLs, so a typo cannot silently send traffic direct.
func validateEgressProxies(proxies []string) error {
	for _, raw := range proxies {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" {
			return fmt.Errorf("invalid proxy URL %q", raw)
		}
		switch u.Scheme {
		case "http", "https", "socks5":
		default:
			return fmt.Errorf("unsupported proxy scheme in %q: use http, https or socks5", raw)
		}
	}
	return nil
}
