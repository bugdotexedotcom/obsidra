package jsanalysis

import (
	"bytes"
	"regexp"
	"strings"
)

// Chunk reconstruction covers the loader conventions actually emitted by
// Webpack, Vite and Next.js production builds. Only references found in the
// supplied body are reconstructed; nothing is fetched. Because bundle content
// is untrusted, every expansion is guarded: manifest routes may reference
// other routes, so expansion tracks the visiting set and skips cycles, and
// template parsing retries a bounded number of progressively simpler
// strategies before giving up with a warning.
const (
	maxChunks         = 200
	maxManifestRegion = 64 << 10
	maxChunkStrategy  = 3
	manifestScanLimit = 4096
	// maxManifestExpansions is the global expansion-call budget. Manifest
	// content is untrusted, so even memoization-friendly shapes are bounded;
	// real build manifests carry dozens of routes, not thousands.
	maxManifestExpansions = 1_000
	// maxManifestDepth flags hostile route-graph depth. Real build manifests
	// are one or two levels deep; the expansion still completes through the
	// memoized branches, but the depth itself is reported as degraded input.
	maxManifestDepth = 16
	// manifestWarningCap bounds how many times each manifest warning kind is
	// emitted, so a hostile graph cannot grow the warning list unboundedly.
	manifestWarningCap = 5
)

var (
	webpackPublicPathPattern = regexp.MustCompile(`__webpack_require__\.p\s*=\s*["']([^"']*)["']`)
	webpackChunkCallPattern  = regexp.MustCompile(`__webpack_require__\.e\s*\(\s*["']([^"']+)["']\s*\)`)
	webpackTemplatePattern   = regexp.MustCompile(`__webpack_require__\.u\s*=`)
	webpackStringPattern     = regexp.MustCompile(`["']([^"']*)["']`)
	webpackObjectPattern     = regexp.MustCompile(`\{([^{}]*)\}`)

	viteImportPattern  = regexp.MustCompile(`\bimport\s*\(\s*["']([^"']+\.js)["']\s*\)`)
	vitePreloadPattern = regexp.MustCompile(`__vitePreload\s*\(`)
	viteAssetPattern   = regexp.MustCompile(`["']([^"']*\.js)["']`)

	nextBuildIDPattern    = regexp.MustCompile(`"(?:buildId|build_id)"\s*:\s*"([^"]{1,128})"`)
	nextChunkLitPattern   = regexp.MustCompile(`["']((?:_next/)?static/chunks/[^"']+\.js)["']`)
	nextManifestPattern   = regexp.MustCompile(`__BUILD_MANIFEST`)
	manifestRoutePattern  = regexp.MustCompile(`["']?([A-Za-z0-9_./~-]{1,128})["']?\s*:\s*\[([^\]]{0,1000})\]`)
	manifestQuotedPattern = regexp.MustCompile(`["']([^"']+)["']`)

	// Minified Webpack 4/5 runtime patterns (r.u = e => ..., r.p = "...", {12:"hash"}[e])
	minifiedWebpackPublicPath = regexp.MustCompile(`\b[A-Za-z_$][\w$]{0,16}\.p\s*=\s*["']((?:https?://|/)[^"'\n]{0,200})["']`)
	minifiedWebpackUAssign    = regexp.MustCompile(`\b[A-Za-z_$][\w$]{0,16}\.u\s*=\s*(?:function\s*\(\s*([A-Za-z_$][\w$]*)\s*\)|(?:\(\s*)?([A-Za-z_$][\w$]*)(?:\s*\))?\s*=>)`)
	minifiedChunkHashMap      = regexp.MustCompile(`\{((?:\s*["']?[A-Za-z0-9_-]{1,40}["']?\s*:\s*["'][A-Za-z0-9_.-]{4,64}["']\s*,?){2,})\}\s*\[`)
	viteMapDepsPattern        = regexp.MustCompile(`__vite__mapDeps\s*=\s*[^[]*\[([^\]]+)\]`)
	explicitChunkAssetPattern = regexp.MustCompile(`["']((?:https?://|/|./)?[A-Za-z0-9_./~-]{1,160}\.(?:chunk\.js|bundle\.js|js\.map))["']`)
)

type chunkOutput struct {
	chunks   []string
	warnings []string
	metadata map[string]any
	degraded bool
}

type chunkCollector struct {
	out     *chunkOutput
	seen    map[string]bool
	capped  bool
	resolve func(string) string
}

func (c *chunkCollector) add(ref string) {
	if ref == "" || c.seen[ref] {
		return
	}
	if len(c.out.chunks) >= maxChunks {
		if !c.capped {
			c.capped = true
			c.out.warnings = append(c.out.warnings, "Chunk references were capped at the analysis limit, so later chunks were not recorded.")
			c.out.degraded = true
		}
		return
	}
	c.seen[ref] = true
	c.out.chunks = append(c.out.chunks, c.resolve(ref))
}

func reconstructChunks(body []byte, resolver referenceResolver) chunkOutput {
	out := chunkOutput{metadata: map[string]any{}}
	collector := &chunkCollector{
		out:     &out,
		seen:    map[string]bool{},
		resolve: func(ref string) string { return resolveChunkRef(ref, resolver) },
	}
	reconstructWebpackChunks(body, collector)
	reconstructMinifiedWebpackChunks(body, collector)
	reconstructViteChunks(body, collector)
	reconstructNextChunks(body, collector)
	reconstructExplicitChunkRefs(body, collector)
	return out
}

// reconstructMinifiedWebpackChunks handles minified Webpack 4/5 runtime chunk
// builders such as:
//   r.u = e => "static/js/" + ({12:"admin",15:"billing"}[e]||e) + "." + {12:"a1b2c3",15:"d4e5f6"}[e] + ".chunk.js"
//   n.u = function(e){ return "chunks/" + e + "." + {96:"d9f4e1a2",313:"b7c391ab"}[e] + ".js"; }
func reconstructMinifiedWebpackChunks(body []byte, collector *chunkCollector) {
	publicPath := ""
	if p, ok := collector.out.metadata["webpack_public_path"].(string); ok {
		publicPath = p
	}
	if publicPath == "" {
		if m := minifiedWebpackPublicPath.FindSubmatch(body); m != nil {
			publicPath = string(m[1])
			collector.out.metadata["webpack_public_path"] = publicPath
		}
	}
	for _, loc := range minifiedWebpackUAssign.FindAllSubmatchIndex(body, 6) {
		rhs := statementAfter(body, loc[1])
		maps := minifiedChunkHashMap.FindAllStringSubmatchIndex(rhs, 4)
		if len(maps) == 0 {
			continue
		}
		var nameMap, hashMap map[string]string
		if len(maps) >= 2 {
			nameMap = parseHashEntries(rhs[maps[0][2]:maps[0][3]])
			hashMap = parseHashEntries(rhs[maps[1][2]:maps[1][3]])
		} else {
			hashMap = parseHashEntries(rhs[maps[0][2]:maps[0][3]])
		}
		if len(hashMap) == 0 {
			continue
		}
		// Extract surrounding literal fragments (prefix, middle, suffix).
		prefix, middle, suffix := "", ".", ".js"
		firstMapStart := maps[0][0]
		lastMapEnd := maps[len(maps)-1][1]
		preLits := webpackStringPattern.FindAllStringSubmatch(rhs[:firstMapStart], -1)
		if len(preLits) >= 1 {
			prefix = preLits[0][1]
		}
		if len(preLits) >= 2 {
			middle = preLits[len(preLits)-1][1]
		} else if len(maps) >= 2 {
			midLits := webpackStringPattern.FindAllStringSubmatch(rhs[maps[0][1]:maps[1][0]], -1)
			if len(midLits) >= 1 {
				middle = midLits[len(midLits)-1][1]
			}
		}
		sufLits := webpackStringPattern.FindAllStringSubmatch(rhs[lastMapEnd:], -1)
		if len(sufLits) >= 1 {
			suffix = sufLits[0][1]
		}
		if !strings.HasSuffix(suffix, ".js") && !strings.HasSuffix(suffix, ".mjs") {
			continue
		}
		for cid, chash := range hashMap {
			namePart := cid
			if nameMap != nil {
				if mapped, ok := nameMap[cid]; ok && mapped != "" {
					namePart = mapped
				}
			}
			ref := publicPath + prefix + namePart + middle + chash + suffix
			collector.add(ref)
		}
	}
}

func reconstructExplicitChunkRefs(body []byte, collector *chunkCollector) {
	for _, match := range explicitChunkAssetPattern.FindAllSubmatch(body, 80) {
		ref := string(match[1])
		if strings.HasPrefix(ref, "./") {
			ref = strings.TrimPrefix(ref, "./")
		}
		collector.add(ref)
	}
}

// resolveChunkRef resolves a chunk reference like a path reference; absolute
// URLs pass through unchanged and unknown bases keep the raw reference.
func resolveChunkRef(ref string, resolver referenceResolver) string {
	for _, prefix := range httpSchemes {
		if strings.HasPrefix(ref, prefix) {
			return ref
		}
	}
	kind := refPath
	if !strings.HasPrefix(ref, "/") && !strings.HasPrefix(ref, "./") && !strings.HasPrefix(ref, "../") {
		kind = refRelative
	}
	resolved, _ := resolver.resolve(ref, kind)
	return resolved
}

func reconstructWebpackChunks(body []byte, collector *chunkCollector) {
	publicPath := ""
	if match := webpackPublicPathPattern.FindSubmatch(body); match != nil {
		publicPath = string(match[1])
		collector.out.metadata["webpack_public_path"] = publicPath
	}
	names := orderedChunkNames(body)
	if len(names) == 0 {
		return
	}
	assign := webpackTemplatePattern.FindIndex(body)
	if assign == nil {
		return
	}
	rhs := statementAfter(body, assign[1])
	if template, ok := parseWebpackTemplate(rhs); ok {
		// Strategy 1: the full production template, prefix + name + middle +
		// hash + suffix. A name missing from the hash map falls back to the
		// prefix-only shape for that name alone.
		for _, name := range names {
			if hash, ok := template.hashes[name]; ok {
				collector.add(publicPath + template.prefix + name + template.middle + hash + template.suffix)
				continue
			}
			collector.add(publicPath + template.prefix + name + ".js")
			collector.out.warnings = append(collector.out.warnings, "The Webpack chunk template has no hash for one chunk, so that URL was reconstructed without it.")
			collector.out.degraded = true
		}
		return
	}
	// Strategy 2: the first template string alone (usually the directory
	// prefix), reconstructing name-based URLs without hashes.
	strategy := 2
	prefix := ""
	if match := webpackStringPattern.FindStringSubmatch(rhs); match != nil {
		prefix = match[1]
	}
	if prefix == "" {
		// Strategy 3: nothing about the template parsed; chunk names only.
		strategy = 3
	}
	for _, name := range names {
		collector.add(publicPath + prefix + name + ".js")
	}
	if strategy == 2 {
		collector.out.warnings = append(collector.out.warnings, "The Webpack chunk template could not be parsed completely, so chunk URLs were reconstructed without hashes.")
	} else {
		collector.out.warnings = append(collector.out.warnings, "The Webpack chunk template could not be parsed, so chunk URLs were reconstructed from chunk names only.")
	}
	collector.out.degraded = true
}

// orderedChunkNames lists chunk names in order of first appearance: names
// loaded through __webpack_require__.e first, then any additional names found
// in the template's hash map.
func orderedChunkNames(body []byte) []string {
	var names []string
	seen := map[string]bool{}
	add := func(name string) {
		if name == "" || seen[name] {
			return
		}
		seen[name] = true
		names = append(names, name)
	}
	for _, match := range webpackChunkCallPattern.FindAllSubmatch(body, -1) {
		add(string(match[1]))
	}
	if assign := webpackTemplatePattern.FindIndex(body); assign != nil {
		rhs := statementAfter(body, assign[1])
		if object := webpackObjectPattern.FindStringSubmatchIndex(rhs); object != nil {
			for name := range parseHashEntries(rhs[object[2]:object[3]]) {
				add(name)
			}
		}
	}
	return names
}

type webpackTemplate struct {
	prefix, middle, suffix string
	hashes                 map[string]string
}

// parseWebpackTemplate recognizes the canonical production shape
// "prefix" + e + "middle" + {hash map}[e] + "suffix". It refuses anything
// else so the bounded fallback strategies take over.
func parseWebpackTemplate(rhs string) (webpackTemplate, bool) {
	object := webpackObjectPattern.FindStringSubmatchIndex(rhs)
	if object == nil {
		return webpackTemplate{}, false
	}
	hashes := parseHashEntries(rhs[object[2]:object[3]])
	if len(hashes) == 0 {
		return webpackTemplate{}, false
	}
	outside := rhs[:object[0]] + rhs[object[1]:]
	literals := webpackStringPattern.FindAllStringSubmatchIndex(outside, -1)
	values := make([]string, 0, len(literals))
	for _, literal := range literals {
		values = append(values, outside[literal[2]:literal[3]])
	}
	if len(values) < 3 {
		return webpackTemplate{}, false
	}
	return webpackTemplate{prefix: values[0], middle: values[1], suffix: values[2], hashes: hashes}, true
}

func parseHashEntries(inner string) map[string]string {
	out := map[string]string{}
	for _, entry := range splitObjectEntries(inner) {
		key, value, ok := strings.Cut(entry, ":")
		if !ok {
			continue
		}
		key = strings.Trim(strings.TrimSpace(key), `"'`)
		value = strings.Trim(strings.TrimSpace(value), `"'`)
		if key != "" && value != "" {
			out[key] = value
		}
	}
	return out
}

// statementAfter returns the expression text following an assignment,
// bounded by the statement end and a hard byte cap.
func statementAfter(body []byte, from int) string {
	end := from + manifestScanLimit
	if end > len(body) {
		end = len(body)
	}
	segment := body[from:end]
	if idx := bytes.IndexByte(segment, ';'); idx >= 0 {
		segment = segment[:idx]
	}
	if idx := bytes.IndexByte(segment, '\n'); idx >= 0 {
		segment = segment[:idx]
	}
	return string(segment)
}

func reconstructViteChunks(body []byte, collector *chunkCollector) {
	for _, match := range viteImportPattern.FindAllSubmatch(body, -1) {
		collector.add(string(match[1]))
	}
	for _, match := range viteMapDepsPattern.FindAllSubmatch(body, 20) {
		for _, asset := range viteAssetPattern.FindAllSubmatch(match[1], -1) {
			collector.add(string(asset[1]))
		}
	}
	for _, location := range vitePreloadPattern.FindAllIndex(body, -1) {
		end := location[1] + 512
		if end > len(body) {
			end = len(body)
		}
		for _, match := range viteAssetPattern.FindAllSubmatch(body[location[1]:end], -1) {
			collector.add(string(match[1]))
		}
	}
}

func reconstructNextChunks(body []byte, collector *chunkCollector) {
	if match := nextBuildIDPattern.FindSubmatch(body); match != nil {
		collector.out.metadata["next_build_id"] = string(match[1])
	}
	keyMap, keyOrder := parseNextManifest(body)
	// Manifest expansion is bounded three ways: completed keys are memoized
	// so a layered DAG is traversed once per key instead of once per
	// root-to-leaf path; a global call budget stops adversarial shapes; and
	// each warning kind is emitted at most manifestWarningCap times.
	warned := map[string]int{}
	exhausted := false
	emit := func(kind, message string) {
		if kind == "manifest-budget" {
			exhausted = true
		}
		collector.out.degraded = true
		if warned[kind] >= manifestWarningCap {
			return
		}
		warned[kind]++
		collector.out.warnings = append(collector.out.warnings, message)
	}
	budget := maxManifestExpansions
	memo := map[string][]string{}
	var expand func(key string, depth int, visiting map[string]bool) []string
	expand = func(key string, depth int, visiting map[string]bool) []string {
		if items, complete := memo[key]; complete {
			return items
		}
		if budget <= 0 {
			emit("manifest-budget", "The build manifest expansion exceeded its call budget, so the remaining routes were skipped.")
			return nil
		}
		budget--
		if visiting[key] {
			emit("manifest-cycle", "A chunk reference cycle was detected while expanding the build manifest, so the repeated branch was skipped.")
			return nil
		}
		if depth > maxManifestDepth {
			emit("manifest-depth", "The build manifest route graph is unusually deep, so its expansion was memoized and bounded.")
		}
		visiting[key] = true
		defer delete(visiting, key)
		// Each expansion keeps only distinct references: concatenating child
		// expansions verbatim would make every list exponential in depth even
		// though each key is expanded once. Lists are additionally capped at
		// the global chunk limit, which the collector enforces anyway.
		items := make([]string, 0, len(keyMap[key]))
		seen := make(map[string]struct{}, len(keyMap[key]))
		add := func(item string) {
			if _, duplicate := seen[item]; duplicate {
				return
			}
			seen[item] = struct{}{}
			if len(items) >= maxChunks {
				emit("manifest-items", "The build manifest expansion produced more chunk references than the analysis limit, so the extra references were dropped.")
				return
			}
			items = append(items, item)
		}
		for _, item := range keyMap[key] {
			if _, nested := keyMap[item]; nested {
				for _, nestedItem := range expand(item, depth+1, visiting) {
					add(nestedItem)
				}
				continue
			}
			if isChunkPath(item) {
				add(item)
			}
		}
		// A budget-truncated expansion is best-effort output, not a completed
		// key, so it is never memoized as authoritative.
		if !exhausted {
			memo[key] = items
		}
		return items
	}
	for _, key := range keyOrder {
		for _, item := range expand(key, 1, map[string]bool{}) {
			collector.add(item)
		}
	}
	// Flight payloads and inline scripts carry chunk paths as plain string
	// literals outside the manifest as well.
	for _, match := range nextChunkLitPattern.FindAllSubmatch(body, -1) {
		collector.add(string(match[1]))
	}
}

// parseNextManifest extracts the route-to-chunk mapping from
// self.__BUILD_MANIFEST. Route values may reference other route keys, which
// the bounded expansion above follows with cycle detection.
func parseNextManifest(body []byte) (map[string][]string, []string) {
	keyMap := map[string][]string{}
	var keyOrder []string
	location := nextManifestPattern.FindIndex(body)
	if location == nil {
		return keyMap, keyOrder
	}
	region := body[location[1]:min(location[1]+maxManifestRegion, len(body))]
	open := bytes.IndexByte(region, '{')
	if open < 0 {
		return keyMap, keyOrder
	}
	depth := 0
	close := -1
	for i := open; i < len(region); i++ {
		switch region[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				close = i
			}
		}
		if close >= 0 {
			break
		}
	}
	if close < 0 {
		return keyMap, keyOrder
	}
	manifest := string(region[open : close+1])
	for _, match := range manifestRoutePattern.FindAllStringSubmatch(manifest, -1) {
		key := match[1]
		var items []string
		for _, quoted := range manifestQuotedPattern.FindAllStringSubmatch(match[2], -1) {
			items = append(items, quoted[1])
		}
		if _, exists := keyMap[key]; !exists {
			keyOrder = append(keyOrder, key)
		}
		keyMap[key] = items
	}
	return keyMap, keyOrder
}

func isChunkPath(value string) bool {
	return strings.Contains(value, "/") && strings.HasSuffix(value, ".js")
}
