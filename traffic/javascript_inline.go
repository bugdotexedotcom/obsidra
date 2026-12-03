package traffic

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"mime"
	"os"
	"regexp"
	"strings"
)

const (
	inlineHTMLMaxReadBytes = 4 << 20
	inlineMinScriptBytes   = 24
	inlineMaxScriptsPerDoc = 20
)

var (
	htmlScriptTagPattern   = regexp.MustCompile(`(?is)<script\b([^>]*)>(.*?)</script>`)
	htmlAttrSrcPattern     = regexp.MustCompile(`(?i)\bsrc\s*=`)
	htmlAttrTypePattern    = regexp.MustCompile(`(?i)\btype\s*=\s*["']?([^"'\s>]+)`)
	htmlAttrIDPattern      = regexp.MustCompile(`(?i)\bid\s*=\s*["']?([^"'\s>]+)`)
	htmlModulePreloadRegex = regexp.MustCompile(`(?is)<link\b[^>]*\brel\s*=\s*["']?modulepreload["']?[^>]*\bhref\s*=\s*["']([^"'\s>]+)["']`)
)

// ExportInlineScriptsScoped extracts inline <script> bodies, SSR state blobs
// (__NEXT_DATA__, __NUXT__, __INITIAL_STATE__), and <link rel="modulepreload">
// references from recorded in-scope HTML responses, writing each unique body
// content-addressed (0600) into the task's protected JS directory.
func (t *Traffic) ExportInlineScriptsScoped(ctx context.Context, limit int, dir string, hostSuffixes []string, sinceTS int64) ([]JSRecord, error) {
	if t == nil || t.db == nil {
		return nil, errors.New("traffic javascript: recording storage is unavailable")
	}
	if limit <= 0 {
		limit = 100
	}
	if err := prepareJavaScriptDestination(dir); err != nil {
		return nil, err
	}

	query := `SELECT id,url,content_type,status,ts FROM exchanges`
	var conds []string
	var args []any
	if len(hostSuffixes) > 0 {
		ph := make([]string, 0, len(hostSuffixes))
		for _, h := range hostSuffixes {
			ph = append(ph, `host LIKE ?`)
			args = append(args, "%"+h)
		}
		conds = append(conds, `(`+strings.Join(ph, ` OR `)+`)`)
	}
	if sinceTS > 0 {
		conds = append(conds, `ts >= ?`)
		args = append(args, sinceTS)
	}
	if len(conds) > 0 {
		query += ` WHERE ` + strings.Join(conds, ` AND `)
	}
	query += ` ORDER BY ts DESC,id DESC`

	rows, err := t.db.QueryContext(ctx, query, args...)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errors.New("traffic javascript: query html exchange index")
	}
	var htmlDocs []JSRecord
	for rows.Next() {
		var rec JSRecord
		if err := rows.Scan(&rec.ID, &rec.URL, &rec.ContentType, &rec.Status, &rec.TS); err != nil {
			rows.Close()
			return nil, errors.New("traffic javascript: read html exchange index")
		}
		if rec.Status >= 200 && rec.Status < 400 && isHTMLContentType(rec.ContentType) {
			htmlDocs = append(htmlDocs, rec)
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, errors.New("traffic javascript: read html exchange index")
	}
	_ = rows.Close()

	var out []JSRecord
	seenSHA := map[string]bool{}
	for _, doc := range htmlDocs {
		if len(out) >= limit || ctx.Err() != nil {
			break
		}
		var extracted []extractedInlineScript
		err := t.ReadEvidence(ctx, []string{doc.ID}, func(exchange EvidenceExchange) error {
			decoded, closeDec, derr := decodeJavaScriptBody(responseContentEncoding(exchange.RespHead), exchange.Response)
			if derr != nil {
				return nil
			}
			defer closeDec()
			raw, rerr := io.ReadAll(io.LimitReader(decoded, inlineHTMLMaxReadBytes))
			if rerr != nil || len(raw) == 0 || bytes.IndexByte(raw[:min(len(raw), 1024)], 0) >= 0 {
				return nil
			}
			extracted = extractInlineScriptsFromHTML(raw)
			return nil
		})
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			continue
		}
		for _, item := range extracted {
			if len(out) >= limit {
				break
			}
			sum := sha256.Sum256(item.body)
			sha := hex.EncodeToString(sum[:])
			if seenSHA[sha] {
				continue
			}
			seenSHA[sha] = true
			path, werr := writeProtectedJSBytes(dir, sha, item.body)
			if werr != nil {
				continue
			}
			rec := doc
			rec.URL = doc.URL + "#" + item.fragment
			rec.ContentType = "application/javascript"
			rec.SHA256 = sha
			rec.Path = path
			rec.Bytes = int64(len(item.body))
			out = append(out, rec)
		}
	}
	return out, nil
}

type extractedInlineScript struct {
	fragment string
	body     []byte
}

func extractInlineScriptsFromHTML(html []byte) []extractedInlineScript {
	var out []extractedInlineScript
	scriptIdx := 0

	for _, m := range htmlScriptTagPattern.FindAllSubmatch(html, inlineMaxScriptsPerDoc*2) {
		if len(out) >= inlineMaxScriptsPerDoc {
			break
		}
		attrs := string(m[1])
		inner := bytes.TrimSpace(m[2])
		if len(inner) < inlineMinScriptBytes {
			continue
		}
		scriptType := ""
		if tm := htmlAttrTypePattern.FindStringSubmatch(attrs); tm != nil {
			scriptType = strings.ToLower(strings.TrimSpace(tm[1]))
		}
		scriptID := ""
		if im := htmlAttrIDPattern.FindStringSubmatch(attrs); im != nil {
			scriptID = strings.TrimSpace(im[1])
		}

		// Handle SSR JSON state scripts (Next.js __NEXT_DATA__, Nuxt, etc.).
		if scriptType == "application/json" || scriptType == "importmap" {
			if scriptID == "__NEXT_DATA__" || strings.Contains(strings.ToUpper(scriptID), "STATE") || strings.Contains(strings.ToUpper(scriptID), "NUXT") {
				wrapped := append([]byte("/* "+scriptID+" */\nwindow."+scriptID+" = "), inner...)
				wrapped = append(wrapped, ';')
				out = append(out, extractedInlineScript{fragment: scriptID, body: wrapped})
				continue
			}
			if scriptType == "importmap" {
				wrapped := append([]byte("/* importmap */\nconst __importmap = "), inner...)
				wrapped = append(wrapped, ';')
				out = append(out, extractedInlineScript{fragment: "importmap", body: wrapped})
			}
			continue
		}
		// Skip non-JS script types (ld+json, templates, specs) and external <script src=...>.
		if htmlAttrSrcPattern.MatchString(attrs) {
			continue
		}
		if scriptType != "" && scriptType != "module" && !isJSMime(scriptType) {
			continue
		}
		scriptIdx++
		frag := fmt.Sprintf("inline-script-%d", scriptIdx)
		if scriptID != "" && len(scriptID) <= 48 {
			frag = "inline-" + scriptID
		}
		out = append(out, extractedInlineScript{fragment: frag, body: inner})
	}

	// Capture <link rel="modulepreload" href="...js"> as a synthetic module ref list
	// so chunk discovery fetches them automatically.
	var preloads []string
	seenPre := map[string]bool{}
	for _, pm := range htmlModulePreloadRegex.FindAllSubmatch(html, 60) {
		href := strings.TrimSpace(string(pm[1]))
		if href != "" && !seenPre[href] {
			seenPre[href] = true
			preloads = append(preloads, fmt.Sprintf("import(%q);", href))
		}
	}
	if len(preloads) > 0 {
		body := []byte("/* html modulepreload */\n" + strings.Join(preloads, "\n"))
		out = append(out, extractedInlineScript{fragment: "modulepreload", body: body})
	}
	return out
}

func isHTMLContentType(ct string) bool {
	mediaType, _, err := mime.ParseMediaType(ct)
	if err != nil {
		mediaType = strings.TrimSpace(strings.SplitN(ct, ";", 2)[0])
	}
	mediaType = strings.ToLower(mediaType)
	return mediaType == "text/html" || mediaType == "application/xhtml+xml"
}

func isJSMime(mediaType string) bool {
	_, ok := javascriptMIMETypes[strings.ToLower(mediaType)]
	return ok
}

func writeProtectedJSBytes(dir, hash string, body []byte) (string, error) {
	file, err := os.CreateTemp(dir, ".javascript-*")
	if err != nil {
		return "", errors.New("traffic javascript: create protected temporary file")
	}
	tmp := file.Name()
	defer func() {
		if file != nil {
			_ = file.Close()
		}
		_ = os.Remove(tmp)
	}()
	if err := file.Chmod(0o600); err != nil {
		return "", errors.New("traffic javascript: protect temporary file")
	}
	if _, err := file.Write(body); err != nil {
		return "", errors.New("traffic javascript: write inline script body")
	}
	if err := file.Sync(); err != nil {
		return "", errors.New("traffic javascript: sync protected file")
	}
	if err := file.Close(); err != nil {
		return "", errors.New("traffic javascript: close protected file")
	}
	file = nil
	return installJavaScriptFile(tmp, dir, hash, int64(len(body)))
}
