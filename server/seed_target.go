package server

import (
	"strings"

	"obsidra/db"
)

// programPlatformHosts are bug-bounty platforms whose pages describe a program; the
// page itself is never the authorized target, even when the description links to it.
// Seeding hackerone.com as the target is what sent task 498's first intents to the
// wrong host while its real scope was discovered separately.
var programPlatformHosts = []string{
	"hackerone.com", "bugcrowd.com", "yeswehack.com", "intigriti.com",
	"hackenproof.com", "openbugbounty.org", "synack.com", "cobalt.io",
}

func isProgramPlatformHost(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	for _, p := range programPlatformHosts {
		if host == p || strings.HasSuffix(host, "."+p) {
			return true
		}
	}
	return false
}

// scopeSeedHost returns the host a task explicitly declared in scope: a root domain
// first, then the first subdomain or IP. Empty means the task has no usable scope
// host yet and seeding must not guess from prose.
func scopeSeedHost(scopes []db.TaskScope) string {
	var fallback string
	for _, sc := range scopes {
		switch sc.Kind {
		case "root_domain":
			if d := strings.TrimSpace(sc.Domain); d != "" {
				return d
			}
		case "subdomain":
			if d := strings.TrimSpace(sc.Domain); d != "" && fallback == "" {
				fallback = d
			}
		case "ip":
			if ip := strings.TrimSpace(sc.Net); ip != "" && fallback == "" {
				fallback = ip
			}
		}
	}
	return fallback
}
