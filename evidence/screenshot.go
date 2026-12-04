package evidence

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// ScreenshotInput is the normalized HTTP request/response pair rendered into a
// shareable, HackerOne/Bugcrowd-ready evidence PNG (inspired by Caido Screenshot Mode).
type ScreenshotInput struct {
	Method        string
	URL           string
	Status        int
	Role          string // proof | baseline | verification | supporting | ""
	Title         string // optional finding title or exchange label
	Severity      string // optional finding severity (critical|high|medium|low|info)
	Note          string // optional evidence note
	CapturedAt    int64  // unix seconds
	ReqHead       string
	ReqBody       string
	RespHead      string
	RespBody      string
	ReqTruncated  bool
	RespTruncated bool
	ReqBytes      int64
	RespBytes     int64
}

// ScreenshotOptions controls visual rendering of an evidence screenshot.
type ScreenshotOptions struct {
	Theme      string   // "dark" (default) | "light"
	Layout     string   // "split" (default) | "stacked"
	Redact     bool     // mask Authorization / Cookie / Set-Cookie / API-key header values
	Highlights []string // case-insensitive substrings highlighted in amber
	Width      int      // viewport CSS width in px (960..1920, default 1440)
}

const (
	maxScreenshotSideChars  = 16000
	maxScreenshotSideLines  = 140
	defaultScreenshotWidth  = 1440
	minScreenshotWidth      = 960
	maxScreenshotWidth      = 1920
	minScreenshotHeight     = 480
	maxScreenshotHeight     = 2600
	chromeScreenshotTimeout = 15 * time.Second
)

var sensitiveHeaderNames = map[string]bool{
	"authorization":             true,
	"proxy-authorization":       true,
	"cookie":                    true,
	"set-cookie":                true,
	"x-api-key":                 true,
	"api-key":                   true,
	"apikey":                    true,
	"x-auth-token":              true,
	"x-access-token":            true,
	"x-session-token":           true,
	"x-csrf-token":              true,
	"x-xsrf-token":              true,
	"ocp-apim-subscription-key": true,
	"x-functions-key":           true,
	"x-client-secret":           true,
	"client-secret":             true,
	"client_secret":             true,
}

// NormalizeScreenshotOptions clamps/defaults theme, layout, width, and highlights.
func NormalizeScreenshotOptions(opts ScreenshotOptions) ScreenshotOptions {
	if strings.EqualFold(strings.TrimSpace(opts.Theme), "light") {
		opts.Theme = "light"
	} else {
		opts.Theme = "dark"
	}
	if strings.EqualFold(strings.TrimSpace(opts.Layout), "stacked") {
		opts.Layout = "stacked"
	} else {
		opts.Layout = "split"
	}
	if opts.Width <= 0 {
		opts.Width = defaultScreenshotWidth
	}
	if opts.Width < minScreenshotWidth {
		opts.Width = minScreenshotWidth
	}
	if opts.Width > maxScreenshotWidth {
		opts.Width = maxScreenshotWidth
	}
	cleanHL := make([]string, 0, len(opts.Highlights))
	seen := map[string]bool{}
	for _, h := range opts.Highlights {
		h = strings.TrimSpace(h)
		if h == "" || len(h) > 160 {
			continue
		}
		key := strings.ToLower(h)
		if seen[key] {
			continue
		}
		seen[key] = true
		cleanHL = append(cleanHL, h)
		if len(cleanHL) >= 8 {
			break
		}
	}
	opts.Highlights = cleanHL
	return opts
}

// RenderEvidenceHTML builds a self-contained, CSP-locked static HTML document
// (no scripts, no external resources) for headless Chromium PNG capture.
// Returns the HTML document and the estimated viewport height in CSS pixels.
func RenderEvidenceHTML(in ScreenshotInput, opts ScreenshotOptions) (string, int) {
	opts = NormalizeScreenshotOptions(opts)

	reqHeadHTML, reqHeadLines := formatHTTPHeadHTML(in.ReqHead, true, opts.Redact, opts.Highlights)
	reqBodyHTML, reqBodyLines := formatHTTPBodyHTML(in.ReqBody, in.ReqTruncated, in.ReqBytes, opts.Highlights)
	respHeadHTML, respHeadLines := formatHTTPHeadHTML(in.RespHead, false, opts.Redact, opts.Highlights)
	respBodyHTML, respBodyLines := formatHTTPBodyHTML(in.RespBody, in.RespTruncated, in.RespBytes, opts.Highlights)

	reqTotalLines := reqHeadLines + reqBodyLines + 3
	respTotalLines := respHeadLines + respBodyLines + 3
	var bodyLines int
	if opts.Layout == "stacked" {
		bodyLines = reqTotalLines + respTotalLines + 6
	} else {
		bodyLines = reqTotalLines
		if respTotalLines > bodyLines {
			bodyLines = respTotalLines
		}
	}
	// Estimate height tightly: header chrome (~170px) + optional note (~48px) + lines*19px + footer (~54px).
	estHeight := 210 + bodyLines*19
	if strings.TrimSpace(in.Note) != "" {
		estHeight += 52
	}
	if strings.TrimSpace(in.Title) != "" {
		estHeight += 34
	}
	if estHeight < minScreenshotHeight {
		estHeight = minScreenshotHeight
	}
	if estHeight > maxScreenshotHeight {
		estHeight = maxScreenshotHeight
	}

	method := strings.ToUpper(strings.TrimSpace(in.Method))
	if method == "" {
		method = "HTTP"
	}
	statusText := ""
	if in.Status > 0 {
		if st := http.StatusText(in.Status); st != "" {
			statusText = fmt.Sprintf("%d %s", in.Status, st)
		} else {
			statusText = fmt.Sprintf("%d", in.Status)
		}
	}

	tsText := ""
	if in.CapturedAt > 0 {
		tsText = time.Unix(in.CapturedAt, 0).UTC().Format("2006-01-02 15:04:05 UTC")
	}

	var b strings.Builder
	b.WriteString("<!doctype html>\n<html lang=\"en\" data-theme=\"")
	b.WriteString(opts.Theme)
	b.WriteString("\"><head><meta charset=\"utf-8\">\n")
	// Hard CSP: zero script execution, zero network fetches — untrusted target payloads cannot run.
	b.WriteString(`<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline';">`)
	b.WriteString("\n<style>\n")
	b.WriteString(screenshotCSS)
	b.WriteString("\n</style></head><body>\n")
	b.WriteString(`<div class="frame"><div class="card">`)

	// Top macOS-style bar
	b.WriteString(`<div class="topbar"><div class="dots"><span class="dot r"></span><span class="dot y"></span><span class="dot g"></span></div>`)
	b.WriteString(`<div class="brand">OBSIDRA EVIDENCE</div>`)
	if role := strings.ToLower(strings.TrimSpace(in.Role)); role != "" {
		b.WriteString(`<span class="pill role-` + html.EscapeString(sanitizeCSSIdent(role)) + `">` + html.EscapeString(strings.ToUpper(role)) + `</span>`)
	}
	if sev := strings.ToLower(strings.TrimSpace(in.Severity)); sev != "" {
		b.WriteString(`<span class="pill sev-` + html.EscapeString(sanitizeCSSIdent(sev)) + `">` + html.EscapeString(strings.ToUpper(sev)) + `</span>`)
	}
	if opts.Redact {
		b.WriteString(`<span class="pill redacted">SECRETS REDACTED</span>`)
	}
	if tsText != "" {
		b.WriteString(`<span class="ts">` + html.EscapeString(tsText) + `</span>`)
	}
	b.WriteString(`</div>`)

	if title := strings.TrimSpace(in.Title); title != "" {
		b.WriteString(`<div class="titlebar">` + html.EscapeString(title) + `</div>`)
	}

	// Request target bar
	b.WriteString(`<div class="urlbar">`)
	b.WriteString(`<span class="method m-` + html.EscapeString(sanitizeCSSIdent(strings.ToLower(method))) + `">` + html.EscapeString(method) + `</span>`)
	b.WriteString(`<span class="url">` + applyHighlightsHTML(html.EscapeString(strings.TrimSpace(in.URL)), opts.Highlights) + `</span>`)
	if statusText != "" {
		b.WriteString(`<span class="status ` + statusBadgeClass(in.Status) + `">` + html.EscapeString(statusText) + `</span>`)
	}
	b.WriteString(`</div>`)

	if note := strings.TrimSpace(in.Note); note != "" {
		b.WriteString(`<div class="notebar"><strong>Note:</strong> ` + applyHighlightsHTML(html.EscapeString(note), opts.Highlights) + `</div>`)
	}

	// Panes
	paneClass := "panes split"
	if opts.Layout == "stacked" {
		paneClass = "panes stacked"
	}
	b.WriteString(`<div class="` + paneClass + `">`)

	// Request pane
	b.WriteString(`<section class="pane"><header class="pane-head"><span>REQUEST</span>`)
	if in.ReqBytes > 0 {
		b.WriteString(`<span class="meta">` + html.EscapeString(formatByteCount(in.ReqBytes)) + ` body</span>`)
	}
	b.WriteString(`</header><pre class="code">`)
	b.WriteString(reqHeadHTML)
	if reqBodyHTML != "" {
		b.WriteString("\n\n")
		b.WriteString(reqBodyHTML)
	}
	b.WriteString(`</pre></section>`)

	// Response pane
	b.WriteString(`<section class="pane"><header class="pane-head"><span>RESPONSE</span>`)
	if in.RespBytes > 0 {
		b.WriteString(`<span class="meta">` + html.EscapeString(formatByteCount(in.RespBytes)) + ` body</span>`)
	}
	b.WriteString(`</header><pre class="code">`)
	b.WriteString(respHeadHTML)
	if respBodyHTML != "" {
		b.WriteString("\n\n")
		b.WriteString(respBodyHTML)
	}
	b.WriteString(`</pre></section>`)

	b.WriteString(`</div></div></div></body></html>`)
	return b.String(), estHeight
}

// RenderEvidencePNG renders an HTTP request/response pair into a 2x retina PNG
// using headless Chromium (no JS execution, no network access).
func RenderEvidencePNG(ctx context.Context, in ScreenshotInput, opts ScreenshotOptions) ([]byte, error) {
	chromeBin, err := findChromiumBinary()
	if err != nil {
		return nil, err
	}
	opts = NormalizeScreenshotOptions(opts)
	doc, height := RenderEvidenceHTML(in, opts)

	tmpDir, err := os.MkdirTemp("", "obsidra-shot-*")
	if err != nil {
		return nil, fmt.Errorf("create screenshot temp dir: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	htmlPath := filepath.Join(tmpDir, "evidence.html")
	pngPath := filepath.Join(tmpDir, "evidence.png")
	profileDir := filepath.Join(tmpDir, "profile")
	if err := os.WriteFile(htmlPath, []byte(doc), 0o600); err != nil {
		return nil, fmt.Errorf("write screenshot html: %w", err)
	}

	runCtx, cancel := context.WithTimeout(ctx, chromeScreenshotTimeout)
	defer cancel()

	cmd := exec.CommandContext(runCtx, chromeBin,
		"--headless=new",
		"--user-data-dir="+profileDir,
		"--no-first-run",
		"--disable-crash-reporter",
		"--disable-breakpad",
		"--disable-gpu",
		"--no-sandbox",
		"--disable-dev-shm-usage",
		"--disable-javascript",
		"--disable-extensions",
		"--disable-background-networking",
		"--hide-scrollbars",
		"--force-device-scale-factor=2",
		fmt.Sprintf("--window-size=%d,%d", opts.Width, height),
		"--screenshot="+pngPath,
		"file://"+htmlPath,
	)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	runErr := cmd.Run()
	pngBytes, readErr := os.ReadFile(pngPath)
	if readErr == nil && len(pngBytes) >= 64 && string(pngBytes[:8]) == "\x89PNG\r\n\x1a\n" {
		// Accept a complete valid PNG even if Chrome's crashpad/teardown watchdog
		// exited non-zero after flushing the screenshot file.
		return pngBytes, nil
	}
	if runErr != nil {
		return nil, fmt.Errorf("chromium screenshot failed: %w (%s)", runErr, strings.TrimSpace(stderr.String()))
	}
	if readErr != nil {
		return nil, fmt.Errorf("read rendered png: %w", readErr)
	}
	return nil, errors.New("chromium did not produce a valid PNG image")
}

func findChromiumBinary() (string, error) {
	candidates := []string{
		os.Getenv("OBSIDRA_CHROME_BIN"),
		"/opt/google/chrome/chrome",
		"/usr/bin/chromium",
		"/usr/bin/chromium-browser",
		"/usr/bin/google-chrome",
		"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
	}
	for _, c := range candidates {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			return c, nil
		}
	}
	for _, name := range []string{"chromium", "chromium-browser", "google-chrome"} {
		if p, err := exec.LookPath(name); err == nil && p != "" {
			return p, nil
		}
	}
	return "", errors.New("headless Chromium binary not found (expected /opt/google/chrome/chrome)")
}

func formatHTTPHeadHTML(raw string, isReq bool, redact bool, highlights []string) (string, int) {
	raw = strings.ReplaceAll(strings.TrimSpace(raw), "\r\n", "\n")
	if raw == "" {
		return `<span class="dim">(no headers captured)</span>`, 1
	}
	lines := strings.Split(raw, "\n")
	var out []string
	for i, line := range lines {
		if i == 0 && !strings.Contains(line, ":") {
			// Request line or HTTP status line.
			cls := "firstline-req"
			if !isReq {
				cls = "firstline-resp"
			}
			out = append(out, `<span class="`+cls+`">`+applyHighlightsHTML(html.EscapeString(line), highlights)+`</span>`)
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			out = append(out, applyHighlightsHTML(html.EscapeString(line), highlights))
			continue
		}
		key := strings.TrimSpace(k)
		val := strings.TrimSpace(v)
		if redact && sensitiveHeaderNames[strings.ToLower(key)] {
			val = redactHeaderValue(key, val)
		}
		out = append(out, `<span class="hk">`+applyHighlightsHTML(html.EscapeString(key), highlights)+`</span><span class="hp">: </span><span class="hv">`+applyHighlightsHTML(html.EscapeString(val), highlights)+`</span>`)
	}
	return strings.Join(out, "\n"), len(out)
}

func redactHeaderValue(key, val string) string {
	lowKey := strings.ToLower(strings.TrimSpace(key))
	if lowKey == "cookie" || lowKey == "set-cookie" {
		parts := strings.Split(val, ";")
		out := make([]string, 0, len(parts))
		for idx, p := range parts {
			p = strings.TrimSpace(p)
			if p == "" {
				continue
			}
			ck, cv, hasEq := strings.Cut(p, "=")
			if !hasEq {
				out = append(out, p)
				continue
			}
			// Preserve Set-Cookie attributes (Path, Domain, SameSite, Max-Age, Expires).
			if lowKey == "set-cookie" && idx > 0 {
				out = append(out, p)
				continue
			}
			out = append(out, strings.TrimSpace(ck)+"="+maskSecretToken(strings.TrimSpace(cv)))
		}
		return strings.Join(out, "; ")
	}
	if scheme, rest, hasSpace := strings.Cut(val, " "); hasSpace {
		lowScheme := strings.ToLower(strings.TrimSpace(scheme))
		if lowScheme == "bearer" || lowScheme == "basic" || lowScheme == "token" || lowScheme == "apikey" {
			return scheme + " " + maskSecretToken(strings.TrimSpace(rest))
		}
	}
	return maskSecretToken(val)
}

func maskSecretToken(s string) string {
	n := len(s)
	if n == 0 {
		return ""
	}
	if n <= 8 {
		return "••••••••"
	}
	return s[:4] + "••••••" + s[n-4:]
}

var reJSONLine = regexp.MustCompile(`^(\s*)("(?:\\.|[^"\\])*")(\s*:\s*)(.*)$`)

func formatHTTPBodyHTML(body string, truncated bool, totalBytes int64, highlights []string) (string, int) {
	trimmed := strings.TrimSpace(body)
	if trimmed == "" {
		return "", 0
	}
	isJSON := false
	if (strings.HasPrefix(trimmed, "{") && strings.HasSuffix(trimmed, "}")) ||
		(strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]")) {
		var pretty bytes.Buffer
		if json.Indent(&pretty, []byte(trimmed), "", "  ") == nil {
			trimmed = pretty.String()
			isJSON = true
		}
	}
	clipped := truncated
	if len(trimmed) > maxScreenshotSideChars {
		trimmed = trimmed[:maxScreenshotSideChars]
		clipped = true
	}
	lines := strings.Split(strings.ReplaceAll(trimmed, "\r\n", "\n"), "\n")
	if len(lines) > maxScreenshotSideLines {
		lines = lines[:maxScreenshotSideLines]
		clipped = true
	}

	out := make([]string, 0, len(lines)+1)
	for _, line := range lines {
		if isJSON {
			out = append(out, highlightJSONLine(line, highlights))
		} else {
			out = append(out, applyHighlightsHTML(html.EscapeString(line), highlights))
		}
	}
	if clipped {
		note := "... [truncated for screenshot]"
		if totalBytes > 0 {
			note = fmt.Sprintf("... [truncated for screenshot; full body %s]", formatByteCount(totalBytes))
		}
		out = append(out, `<span class="dim">`+html.EscapeString(note)+`</span>`)
	}
	return strings.Join(out, "\n"), len(out)
}

func highlightJSONLine(line string, highlights []string) string {
	m := reJSONLine.FindStringSubmatch(line)
	if len(m) != 5 {
		return applyHighlightsHTML(html.EscapeString(line), highlights)
	}
	indent, keyTok, colon, valTok := m[1], m[2], m[3], m[4]
	valCls := "jv"
	tv := strings.TrimSuffix(strings.TrimSpace(valTok), ",")
	switch {
	case strings.HasPrefix(tv, `"`):
		valCls = "js"
	case tv == "true" || tv == "false" || tv == "null":
		valCls = "jb"
	case len(tv) > 0 && ((tv[0] >= '0' && tv[0] <= '9') || tv[0] == '-'):
		valCls = "jn"
	}
	return html.EscapeString(indent) +
		`<span class="jk">` + applyHighlightsHTML(html.EscapeString(keyTok), highlights) + `</span>` +
		html.EscapeString(colon) +
		`<span class="` + valCls + `">` + applyHighlightsHTML(html.EscapeString(valTok), highlights) + `</span>`
}

// applyHighlightsHTML wraps case-insensitive occurrences of highlight terms
// inside an ALREADY html-escaped string with <mark>...</mark>.
func applyHighlightsHTML(escaped string, highlights []string) string {
	if escaped == "" || len(highlights) == 0 {
		return escaped
	}
	for _, raw := range highlights {
		escTerm := html.EscapeString(raw)
		if escTerm == "" {
			continue
		}
		re, err := regexp.Compile("(?i)" + regexp.QuoteMeta(escTerm))
		if err != nil {
			continue
		}
		escaped = re.ReplaceAllStringFunc(escaped, func(match string) string {
			return "<mark>" + match + "</mark>"
		})
	}
	return escaped
}

func statusBadgeClass(code int) string {
	switch {
	case code >= 200 && code < 300:
		return "st-2xx"
	case code >= 300 && code < 400:
		return "st-3xx"
	case code >= 400 && code < 500:
		return "st-4xx"
	case code >= 500:
		return "st-5xx"
	default:
		return "st-0"
	}
}

func sanitizeCSSIdent(s string) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func formatByteCount(n int64) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KB", float64(n)/(1<<10))
	default:
		return fmt.Sprintf("%d B", n)
	}
}

const screenshotCSS = `
:root {
  --bg-outer: #090c12;
  --bg-card: #0f141e;
  --bg-bar: #151c29;
  --bg-pane: #0c1018;
  --border: #243045;
  --text: #e2e8f0;
  --dim: #7b8aa5;
  --hk: #7dd3fc;
  --hv: #cbd5e1;
  --req-line: #a78bfa;
  --resp-line: #34d399;
  --jk: #93c5fd;
  --js: #86efac;
  --jn: #fcd34d;
  --jb: #f472b6;
  --mark-bg: rgba(250, 204, 21, 0.32);
  --mark-fg: #fef08a;
}
html[data-theme="light"] {
  --bg-outer: #eef2f7;
  --bg-card: #ffffff;
  --bg-bar: #f8fafc;
  --bg-pane: #ffffff;
  --border: #d5deea;
  --text: #0f172a;
  --dim: #64748b;
  --hk: #0369a1;
  --hv: #334155;
  --req-line: #6d28d9;
  --resp-line: #047857;
  --jk: #1d4ed8;
  --js: #15803d;
  --jn: #b45309;
  --jb: #be185d;
  --mark-bg: #fef08a;
  --mark-fg: #713f12;
}
* { box-sizing: border-box; }
html, body {
  margin: 0;
  padding: 0;
  background: var(--bg-outer);
  color: var(--text);
  font-family: ui-sans-serif, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  -webkit-font-smoothing: antialiased;
}
.frame { padding: 24px; }
.card {
  background: var(--bg-card);
  border: 1px solid var(--border);
  border-radius: 12px;
  overflow: hidden;
  box-shadow: 0 20px 50px rgba(0, 0, 0, 0.35);
}
.topbar {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 12px 16px;
  background: var(--bg-bar);
  border-bottom: 1px solid var(--border);
}
.dots { display: flex; gap: 6px; margin-right: 4px; }
.dot { width: 11px; height: 11px; border-radius: 50%; display: inline-block; }
.dot.r { background: #ef4444; }
.dot.y { background: #f59e0b; }
.dot.g { background: #22c55e; }
.brand {
  font-size: 11px;
  font-weight: 700;
  letter-spacing: 0.12em;
  color: var(--dim);
}
.ts { margin-left: auto; font-size: 11px; font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; color: var(--dim); }
.pill {
  font-size: 10px;
  font-weight: 700;
  letter-spacing: 0.08em;
  padding: 2px 8px;
  border-radius: 999px;
  border: 1px solid transparent;
}
.role-proof { background: rgba(16, 185, 129, 0.16); color: #34d399; border-color: rgba(16, 185, 129, 0.35); }
.role-baseline { background: rgba(148, 163, 184, 0.16); color: #94a3b8; border-color: rgba(148, 163, 184, 0.35); }
.role-verification { background: rgba(139, 92, 246, 0.16); color: #a78bfa; border-color: rgba(139, 92, 246, 0.35); }
.role-supporting { background: rgba(59, 130, 246, 0.16); color: #60a5fa; border-color: rgba(59, 130, 246, 0.35); }
.sev-critical { background: rgba(239, 68, 68, 0.18); color: #f87171; border-color: rgba(239, 68, 68, 0.4); }
.sev-high { background: rgba(249, 115, 22, 0.18); color: #fb923c; border-color: rgba(249, 115, 22, 0.4); }
.sev-medium { background: rgba(234, 179, 8, 0.18); color: #facc15; border-color: rgba(234, 179, 8, 0.4); }
.sev-low { background: rgba(59, 130, 246, 0.18); color: #60a5fa; border-color: rgba(59, 130, 246, 0.4); }
.redacted { background: rgba(245, 158, 11, 0.15); color: #fbbf24; border-color: rgba(245, 158, 11, 0.35); }
.titlebar {
  padding: 10px 16px 0;
  font-size: 14px;
  font-weight: 600;
  color: var(--text);
}
.urlbar {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 10px 16px;
  border-bottom: 1px solid var(--border);
  background: var(--bg-card);
}
.method {
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  font-size: 11px;
  font-weight: 700;
  padding: 3px 8px;
  border-radius: 6px;
  background: rgba(99, 102, 241, 0.18);
  color: #818cf8;
  flex-shrink: 0;
}
.m-get { background: rgba(34, 197, 94, 0.16); color: #4ade80; }
.m-post { background: rgba(59, 130, 246, 0.16); color: #60a5fa; }
.m-put, .m-patch { background: rgba(245, 158, 11, 0.16); color: #fbbf24; }
.m-delete { background: rgba(239, 68, 68, 0.16); color: #f87171; }
.url {
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  font-size: 12.5px;
  color: var(--text);
  word-break: break-all;
  flex: 1;
}
.status {
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  font-size: 11px;
  font-weight: 700;
  padding: 3px 9px;
  border-radius: 6px;
  flex-shrink: 0;
}
.st-2xx { background: rgba(34, 197, 94, 0.18); color: #4ade80; }
.st-3xx { background: rgba(59, 130, 246, 0.18); color: #60a5fa; }
.st-4xx { background: rgba(245, 158, 11, 0.18); color: #fbbf24; }
.st-5xx { background: rgba(239, 68, 68, 0.18); color: #f87171; }
.notebar {
  padding: 8px 16px;
  font-size: 12px;
  color: var(--hv);
  background: var(--bg-bar);
  border-bottom: 1px solid var(--border);
}
.panes.split {
  display: grid;
  grid-template-columns: 1fr 1fr;
}
.panes.stacked {
  display: flex;
  flex-direction: column;
}
.pane {
  min-width: 0;
  background: var(--bg-pane);
}
.panes.split .pane:first-child { border-right: 1px solid var(--border); }
.panes.stacked .pane:first-child { border-bottom: 1px solid var(--border); }
.pane-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 8px 16px;
  font-size: 10.5px;
  font-weight: 700;
  letter-spacing: 0.1em;
  color: var(--dim);
  background: var(--bg-bar);
  border-bottom: 1px solid var(--border);
}
.meta { font-weight: 500; letter-spacing: 0; font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; }
.code {
  margin: 0;
  padding: 14px 16px;
  font-family: "JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  font-size: 12px;
  line-height: 1.52;
  white-space: pre-wrap;
  word-break: break-word;
  overflow-wrap: anywhere;
}
.firstline-req { color: var(--req-line); font-weight: 700; }
.firstline-resp { color: var(--resp-line); font-weight: 700; }
.hk { color: var(--hk); font-weight: 600; }
.hp { color: var(--dim); }
.hv { color: var(--hv); }
.jk { color: var(--jk); }
.js { color: var(--js); }
.jn { color: var(--jn); }
.jb { color: var(--jb); }
.dim { color: var(--dim); font-style: italic; }
mark {
  background: var(--mark-bg);
  color: var(--mark-fg);
  padding: 0 2px;
  border-radius: 3px;
  font-weight: 700;
}
`
