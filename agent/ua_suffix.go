package agent

import "strings"

// withUASuffix appends the program-required User-Agent suffix to the UA values the
// Bash subprocess inherits (UA and OBSIDRA_USER_AGENT), leaving every other entry as-is.
func withUASuffix(env []string, suffix string) []string {
	if suffix == "" {
		return env
	}
	out := make([]string, 0, len(env)+1)
	for _, kv := range env {
		if strings.HasPrefix(kv, "UA=") || strings.HasPrefix(kv, "OBSIDRA_USER_AGENT=") {
			kv += " " + suffix
		}
		out = append(out, kv)
	}
	// The curl/wget wrappers and sitecustomize read this to suffix explicit UA overrides.
	out = append(out, "OBSIDRA_USER_AGENT_SUFFIX="+suffix)
	return out
}

// suffixUserAgents returns the pool with the required suffix appended to each identity.
func suffixUserAgents(list []string, suffix string) []string {
	if suffix == "" {
		return list
	}
	out := make([]string, 0, len(list))
	for _, ua := range list {
		out = append(out, ua+" "+suffix)
	}
	return out
}

// uaSuffixGuidance tells the agent the program's UA rule and that the pooled identity
// already carries the suffix; explicit identity overrides must append it too.
func uaSuffixGuidance(suffix string) string {
	return "\n\n### Program User-Agent rule\n\nEvery HTTP request must carry the required User-Agent suffix `" + suffix + "`. The platform's default identity and WebFetch pool already include it; when you pass an explicit `-A`/`User-Agent` or a browser identity, append `" + suffix + "` as well. Requests without it violate the program's traffic-identification rule."
}
