package jsanalysis

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Source-map handling never fetches anything. A sourceMappingURL declares a
// candidate for later scoped retrieval; recovery reads only data URIs carried
// inside the analyzed body or files already present under the trusted
// workspace, with traversal, symlink and size bounds.
const (
	maxSourceMapBytes   = 2 << 20
	maxSourceMapSources = 200
	maxSourceNameLength = 512
)

var sourceMappingURLPattern = regexp.MustCompile(`//[#@]\s*sourceMappingURL=(.*)`)

type sourceMapResult struct {
	reference string
	url       string
	recovered bool
	sources   []string
	content   []byte
	warnings  []string
	degraded  bool
}

// analyzeSourceMap finds the last sourceMappingURL declaration, records its
// resolved candidate URL and, when safely possible, recovers the original
// source names.
func analyzeSourceMap(body []byte, opts Options, resolver referenceResolver) sourceMapResult {
	var out sourceMapResult
	// Search the WHOLE body for the declaration, not just its tail. The tail window
	// was 8 KiB while the decoder accepts inline maps up to 2 MiB, and an inline
	// base64 map is virtually always larger than 8 KiB (a 400-source map is ~28 KB),
	// so the declaration sat outside the window: real inline maps were never found,
	// no warning was emitted, and the 2 MiB bound and the "inline base64" support
	// were dead code for anything but toy inputs.
	//
	// The value itself is still bounded: only the declaration line is taken, and the
	// decoder enforces maxSourceMapBytes.
	search := body
	var reference string
	for _, location := range sourceMappingURLPattern.FindAllSubmatchIndex(search, -1) {
		value := string(search[location[2]:location[3]])
		if newline := strings.IndexByte(value, '\n'); newline >= 0 {
			value = value[:newline]
		}
		value = strings.Trim(strings.TrimSpace(value), `"'`)
		if value != "" {
			reference = value
		}
	}
	if reference == "" {
		return out
	}
	out.reference = reference
	if strings.HasPrefix(reference, "data:") {
		out.url = reference
		sources, content, err := decodeInlineSourceMap(reference)
		if err != nil {
			out.warnings = append(out.warnings, "The inline source map could not be parsed, so original sources were not recovered.")
			out.degraded = true
			return out
		}
		out.recovered = true
		out.sources = sources
		out.content = content
		return out
	}
	kind := classifyReference(reference)
	if kind == "" {
		kind = refPath
	}
	resolved, _ := resolver.resolve(reference, kind)
	out.url = resolved
	if strings.TrimSpace(opts.Workspace) == "" {
		return out
	}
	sources, content, ok, warning := recoverLocalSourceMap(reference, strings.TrimSpace(opts.Workspace))
	if warning != "" {
		out.warnings = append(out.warnings, warning)
		out.degraded = true
		return out
	}
	if ok {
		out.recovered = true
		out.sources = sources
		out.content = content
	}
	return out
}

// recoverLocalSourceMap reads a workspace-local source map. It returns a
// warning when the reference or the local layout is unsafe; a plain missing
// file is not a warning because recovery is opportunistic.
func recoverLocalSourceMap(reference, workspace string) (sources []string, content []byte, ok bool, warning string) {
	if urlSchemePattern.MatchString(reference) || strings.HasPrefix(reference, "//") {
		// Remote references stay candidates; no local file can satisfy them.
		return nil, nil, false, ""
	}
	if strings.HasPrefix(reference, "/") || strings.ContainsAny(reference, "\\\x00") {
		return nil, nil, false, "The source map reference is not path-local, so local recovery was skipped."
	}
	for _, segment := range strings.Split(reference, "/") {
		if segment == ".." || segment == "" {
			return nil, nil, false, "The source map reference escapes the workspace, so local recovery was skipped."
		}
	}
	root, err := os.Lstat(workspace)
	if err != nil || !root.IsDir() || root.Mode()&os.ModeSymlink != 0 {
		return nil, nil, false, "The source map workspace is not a trusted directory, so recovery was refused."
	}
	clean := filepath.Clean(filepath.FromSlash(reference))
	if clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) || filepath.IsAbs(clean) {
		return nil, nil, false, "The source map reference escapes the workspace, so local recovery was skipped."
	}
	current := workspace
	components := strings.Split(clean, string(filepath.Separator))
	var final os.FileInfo
	for i, component := range components {
		current = filepath.Join(current, component)
		info, err := os.Lstat(current)
		if err != nil {
			if os.IsNotExist(err) && i == len(components)-1 {
				return nil, nil, false, ""
			}
			return nil, nil, false, "The local source map could not be inspected, so recovery was skipped."
		}
		if info.Mode()&os.ModeSymlink != 0 {
			if i == len(components)-1 {
				return nil, nil, false, "The local source map is a symlink, so recovery was refused."
			}
			return nil, nil, false, "The local source map path crosses a symlink, so recovery was refused."
		}
		if i < len(components)-1 && !info.IsDir() {
			return nil, nil, false, "The local source map path crosses a non-directory, so recovery was refused."
		}
		if i == len(components)-1 {
			final = info
		}
	}
	if final == nil || !final.Mode().IsRegular() {
		return nil, nil, false, "The local source map is not a regular file, so recovery was refused."
	}
	if final.Size() > maxSourceMapBytes {
		return nil, nil, false, "The local source map exceeds the recovery size limit, so it was not read."
	}
	raw, err := os.ReadFile(filepath.Join(workspace, clean))
	if err != nil {
		return nil, nil, false, "The local source map could not be read, so recovery was skipped."
	}
	sources, content, err = parseSourceMapSources(raw)
	if err != nil {
		return nil, nil, false, "The local source map could not be parsed, so original sources were not recovered."
	}
	return sources, content, true, ""
}

// parseSourceMapSources extracts the bounded original source names and embedded
// sourcesContent bodies so endpoints and call sites in unminified sources can be mined.
func parseSourceMapSources(raw []byte) ([]string, []byte, error) {
	var document struct {
		Sources        []string `json:"sources"`
		SourcesContent []string `json:"sourcesContent"`
	}
	if err := json.Unmarshal(raw, &document); err != nil {
		return nil, nil, err
	}
	out := make([]string, 0, min(len(document.Sources), maxSourceMapSources))
	for _, source := range document.Sources {
		source = strings.TrimSpace(source)
		if source == "" || len(source) > maxSourceNameLength {
			continue
		}
		out = append(out, source)
		if len(out) >= maxSourceMapSources {
			break
		}
	}
	var contentBuf strings.Builder
	for i, srcBody := range document.SourcesContent {
		if i >= maxSourceMapSources || contentBuf.Len() >= maxSourceMapBytes {
			break
		}
		srcBody = strings.TrimSpace(srcBody)
		if srcBody == "" {
			continue
		}
		rem := maxSourceMapBytes - contentBuf.Len()
		if len(srcBody) > rem {
			srcBody = srcBody[:rem]
		}
		if contentBuf.Len() > 0 {
			contentBuf.WriteByte('\n')
		}
		contentBuf.WriteString(srcBody)
	}
	return out, []byte(contentBuf.String()), nil
}

func decodeInlineSourceMap(reference string) ([]string, []byte, error) {
	comma := strings.Index(reference, ",")
	if comma < 0 {
		return nil, nil, errors.New("jsanalysis: data source map has no payload")
	}
	payload := reference[comma+1:]
	var raw []byte
	if strings.Contains(reference[:comma], ";base64") {
		decoded, err := base64.StdEncoding.DecodeString(payload)
		if err != nil {
			return nil, nil, err
		}
		raw = decoded
	} else {
		if unescaped, err := url.QueryUnescape(payload); err == nil {
			payload = unescaped
		}
		raw = []byte(payload)
	}
	if len(raw) > maxSourceMapBytes {
		return nil, nil, errors.New("jsanalysis: data source map exceeds the recovery size limit")
	}
	return parseSourceMapSources(raw)
}
