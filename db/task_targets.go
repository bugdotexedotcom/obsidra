package db

import (
	"net"
	"regexp"
	"strings"
)

// TaskTarget is one target explicitly named by the operator in a task's description or
// goal. Single means exactly that host; wildcard ("*.example.com") means its subtree.
type TaskTarget struct {
	Host     string // lower-case, no port, no trailing dot
	Wildcard bool
}

var (
	taskWildcardRe = regexp.MustCompile(`(?i)(?:\*\.)((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24})`)
	taskURLHostRe  = regexp.MustCompile(`(?i)https?://([a-z0-9](?:[a-z0-9.-]*[a-z0-9])?)`)
	taskBareHostRe = regexp.MustCompile(`(?i)((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24})`)
)

// ParseTaskTargets extracts the explicit targets from a task input. Deliberately
// conservative: wildcard host trees, http(s) URL hosts, and bare hostnames that are not
// mobile artifacts and not reverse-DNS package names. It never invents a parent domain.
func ParseTaskTargets(text string) []TaskTarget {
	low := strings.ToLower(text)
	seen := map[string]bool{}
	var out []TaskTarget
	add := func(host string, wildcard bool) {
		host = normalizeTargetHost(host)
		if host == "" || looksLikeArtifactOrPackage(host) {
			return
		}
		key := host
		if wildcard {
			key = "*." + host
		}
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, TaskTarget{Host: host, Wildcard: wildcard})
	}
	for _, m := range taskWildcardRe.FindAllStringSubmatch(low, -1) {
		add(m[1], true)
	}
	for _, m := range taskURLHostRe.FindAllStringSubmatch(low, -1) {
		add(m[1], false)
	}
	for _, loc := range taskBareHostRe.FindAllStringSubmatchIndex(low, -1) {
		start, end := loc[0], loc[1]
		// RE2 has no lookbehind/lookahead: reject a match glued to a longer token
		// (path segments, package ids, hostnames with a port) manually.
		if start > 0 {
			switch low[start-1] {
			case '/', '.', '-', '_', '@', ':':
				continue
			}
			if isHostChar(low[start-1]) {
				continue
			}
		}
		if end < len(low) {
			switch low[end] {
			case '.', '-', '_', '@', ':':
				continue
			}
			if isHostChar(low[end]) {
				continue
			}
		}
		add(low[loc[2]:loc[3]], false)
	}
	return out
}

// taskTargetsAllow reports whether host is inside the declared target set: exact match
// for a single target, host or subdomain match for a wildcard target.
func taskTargetsAllow(host string, targets []TaskTarget) bool {
	host = normalizeTargetHost(host)
	if host == "" {
		return false
	}
	for _, t := range targets {
		if t.Wildcard {
			if host == t.Host || strings.HasSuffix(host, "."+t.Host) {
				return true
			}
			continue
		}
		if host == t.Host {
			return true
		}
	}
	return false
}

func normalizeTargetHost(host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	host = strings.TrimSuffix(host, ".")
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.TrimPrefix(host, "*.")
	return host
}

// looksLikeArtifactOrPackage filters APK/IPA names and reverse-DNS package ids out of
// the bare-hostname pass: neither is a network target.
func looksLikeArtifactOrPackage(host string) bool {
	if strings.HasSuffix(host, ".apk") || strings.HasSuffix(host, ".ipa") {
		return true
	}
	parts := strings.Split(host, ".")
	if len(parts) >= 3 {
		switch parts[0] {
		case "com", "org", "net", "io", "co", "dev", "app", "ai", "gov", "edu":
			return true
		}
	}
	return false
}

func isHostChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}
