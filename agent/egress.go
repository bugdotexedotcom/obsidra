package agent

import (
	"os"
	"strings"
)

// httpProxies returns the operator-configured egress proxy pool from
// OBSIDRA_HTTP_PROXIES (comma separated). Empty means WebFetch keeps its current
// behaviour: direct, or through the recording proxy when one is configured.
// egressPool returns the task's own proxy pool when it has one, otherwise the
// instance-wide pool from the environment.
func egressPool(taskProxies []string) []string {
	if len(taskProxies) > 0 {
		return taskProxies
	}
	return httpProxies()
}

func httpProxies() []string {
	raw := strings.TrimSpace(os.Getenv("OBSIDRA_HTTP_PROXIES"))
	if raw == "" {
		return nil
	}
	var out []string
	for _, part := range strings.Split(raw, ",") {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}
