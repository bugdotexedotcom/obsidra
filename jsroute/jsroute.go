// Package jsroute mines endpoint routes out of JavaScript bundles so the asset graph
// learns surfaces the target's own client code references. A route found in a bundle
// is a lead, not a fact: the planner still has to request it.
package jsroute

import (
	"net/url"
	"path"
	"regexp"
	"sort"
	"strings"
)

// staticExt lists bundle-referenced asset extensions that are not API/UI routes.
var staticExt = regexp.MustCompile(`(?i)\.(js|mjs|css|map|png|jpe?g|gif|svg|ico|woff2?|ttf|eot|mp4|webm|wasm|pdf|zip|gz)$`)

// dynamicSegments normalizes ids that vary per user/data so routes dedupe.
var (
	segUUID = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	segHex  = regexp.MustCompile(`(?i)^[0-9a-f]{8,}$`)
	segNum  = regexp.MustCompile(`^\d+$`)
	quoted  = regexp.MustCompile("[\"'`]([^\"'`\\s]{2,300})[\"'`]")
)

// ExtractRoutes returns normalized absolute-path routes referenced by one JS bundle.
// bundlePath is the bundle's request path (e.g. /DCPAdmin/app.js), used to resolve
// dot-relative references.
func ExtractRoutes(js []byte, bundlePath string) []string {
	baseDir := path.Dir(strings.Split(bundlePath, "?")[0])
	seen := map[string]bool{}
	var out []string
	for _, m := range quoted.FindAllSubmatch(js, -1) {
		raw := string(m[1])
		route := normalizeRoute(raw, baseDir)
		if route == "" || seen[route] {
			continue
		}
		seen[route] = true
		out = append(out, route)
	}
	sort.Strings(out)
	return out
}

func normalizeRoute(raw, baseDir string) string {
	s := strings.TrimSpace(raw)
	if s == "" || strings.ContainsAny(s, " \t\n#${}") {
		return ""
	}
	// Absolute URL: keep only the path component (the host is a different surface).
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil || u.Path == "" {
			return ""
		}
		s = u.Path
	} else if strings.HasPrefix(s, "//") {
		return ""
	} else if strings.HasPrefix(s, "./") || strings.HasPrefix(s, "../") || !strings.HasPrefix(s, "/") {
		if !strings.HasPrefix(s, "./") && !strings.HasPrefix(s, "../") {
			// Bare relative references are ambiguous without a document base.
			return ""
		}
		joined := path.Join(baseDir, s)
		if !strings.HasPrefix(joined, "/") {
			joined = "/" + joined
		}
		s = joined
	}
	if i := strings.IndexAny(s, "?#"); i >= 0 {
		s = s[:i]
	}
	// Collapse duplicate slashes and strip a trailing slash except root.
	for strings.Contains(s, "//") {
		s = strings.ReplaceAll(s, "//", "/")
	}
	if len(s) > 1 {
		s = strings.TrimSuffix(s, "/")
	}
	if s == "/" || staticExt.MatchString(s) || strings.Contains(strings.ToLower(s), "sockjs") {
		return ""
	}
	// Reject expression fragments the minifier leaves quoted (real bundle yielded
	// "/=" and "/>"): a route is a path, not code.
	if strings.ContainsAny(s, "=<>(){}[]\\*") || len(s) < 2 {
		return ""
	}
	parts := strings.Split(s, "/")
	for i, p := range parts {
		switch {
		case segUUID.MatchString(p):
			parts[i] = "{uuid}"
		case segNum.MatchString(p):
			parts[i] = "{id}"
		case segHex.MatchString(p):
			parts[i] = "{hash}"
		}
	}
	return strings.Join(parts, "/")
}

// scriptSrc matches <script src=...> and rel=preload/modulepreload links in HTML.
var (
	scriptSrcBlock = regexp.MustCompile(`(?is)<script[^>]*\ssrc\s*=\s*["']([^"']+)["']`)
	linkHrefBlock  = regexp.MustCompile(`(?is)<link[^>]*\shref\s*=\s*["']([^"']+)["'][^>]*>`)
)

// ExtractScriptURLs returns the JavaScript URLs a page loads, resolved against the
// page URL. This is the fetch step for surface bootstrapping: bundles are fetched and
// mined with ExtractRoutes, including bundles served by a dependency host (CDN/SDK).
func ExtractScriptURLs(html []byte, pageURL string) []string {
	base, err := url.Parse(pageURL)
	if err != nil || base.Scheme == "" || base.Host == "" {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	add := func(raw string) {
		raw = strings.TrimSpace(raw)
		if raw == "" || strings.HasPrefix(raw, "data:") {
			return
		}
		ref, err := url.Parse(raw)
		if err != nil {
			return
		}
		abs := base.ResolveReference(ref)
		if abs.Scheme != "http" && abs.Scheme != "https" {
			return
		}
		u := abs.String()
		if seen[u] {
			return
		}
		seen[u] = true
		out = append(out, u)
	}
	for _, m := range scriptSrcBlock.FindAllSubmatch(html, -1) {
		add(string(m[1]))
	}
	for _, m := range linkHrefBlock.FindAllSubmatch(html, -1) {
		tag := strings.ToLower(string(m[0]))
		if strings.Contains(tag, "modulepreload") || strings.Contains(strings.ToLower(string(m[1])), ".js") {
			add(string(m[1]))
		}
	}
	return out
}
