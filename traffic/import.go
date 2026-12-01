package traffic

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"

	"obsidra/db"
)

// Import limits. A browser capture is untrusted input: every size is bounded
// before any bytes reach the index or the blob store, so one pasted exchange
// cannot bloat a recording database or push an oversized value through a
// downstream consumer.
const (
	// maxImportURL bounds the raw URL exactly as supplied. 8 KiB is the common
	// practical ceiling for a request line and well above any real browser URL.
	maxImportURL = 8192
	// maxImportHeaders bounds one side's header count and total serialized size.
	maxImportHeaders     = 200
	maxImportHeaderBytes = 64 << 10
	// maxImportBodyBytes matches the 512 KiB ceiling the recording pipeline
	// already assumes for a single body.
	maxImportBodyBytes = 512 << 10
)

// ImportedTrafficIDPrefix marks a stored exchange as supplied by the user rather
// than observed by the recording proxy. The id is the only existing field that
// can carry provenance without a schema change, and every reader that shows a
// row (traffic_search, the traffic page, findings, archives) shows its id, so
// imported bytes can never be mistaken for platform-observed evidence.
const ImportedTrafficIDPrefix = "browser-"

// ImportedTrafficCaveat is prepended to traffic_get output for an imported
// exchange. It states the provenance and the resulting gaps; it never implies
// the target answered this way, because obsidra did not send the request.
const ImportedTrafficCaveat = "Imported from a browser capture: Obsidra never sent or retested this exchange, and identity headers or the response body may be missing, so an absent value is not evidence about the target."

// IsImportedTrafficID reports whether a traffic id names an imported exchange.
func IsImportedTrafficID(id string) bool {
	return strings.HasPrefix(id, ImportedTrafficIDPrefix)
}

// ImportHeader is one request or response header supplied by a browser capture.
// The order given is preserved: it is part of the captured bytes.
type ImportHeader struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// BrowserExchange is one exchange a hunter captured manually. The request is
// always required; the response is optional, because DevTools can copy a request
// without its response (or the response body may have been omitted).
type BrowserExchange struct {
	URL                 string         `json:"url"`
	Method              string         `json:"method"`
	Headers             []ImportHeader `json:"headers"`
	Body                string         `json:"body"`
	Status              int            `json:"status"`
	ResponseHeaders     []ImportHeader `json:"response_headers"`
	ResponseBody        string         `json:"response_body"`
	ResponseBodyOmitted bool           `json:"response_body_omitted,omitempty"`
}

// httpToken is the RFC 9110 token charset. A method or header name outside it
// could smuggle whitespace, a colon, or a control character into the canonical
// head, so it is rejected rather than escaped.
var httpToken = regexp.MustCompile("^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")

// ImportBrowserExchange records bytes the hunter supplied; it never dials the
// network. The request and optional response are validated, rebuilt into a
// canonical CRLF HTTP/1.1 head (no obs-fold, no control characters) and stored
// through the same index/blob path the recording proxy uses. The id is derived
// from the canonical bytes, so importing the same exchange twice reports
// created=false and keeps the first row.
func (t *Traffic) ImportBrowserExchange(ctx context.Context, ex BrowserExchange) (trafficID string, created bool, err error) {
	if t == nil || t.db == nil {
		return "", false, errors.New("traffic store is not initialized")
	}
	if err := ctx.Err(); err != nil {
		return "", false, err
	}
	canonical, err := canonicalizeBrowserExchange(ex)
	if err != nil {
		return "", false, err
	}
	id := importedExchangeID(canonical)
	t.wmu.Lock()
	defer t.wmu.Unlock()
	var exists int
	err = t.db.QueryRowContext(ctx, `SELECT 1 FROM exchanges WHERE id=?`, id).Scan(&exists)
	switch {
	case err == nil:
		return id, false, nil
	case !errors.Is(err, sql.ErrNoRows):
		return "", false, err
	}
	// Bodies are spilled before the transaction opens for the same reason
	// record() does it: filesystem work must not sit inside the SQLite write lock.
	reqBody := t.spill(canonical.reqBody, canonical.reqContentType)
	respBody := t.spill(canonical.respBody, canonical.respContentType)
	tx, err := t.db.BeginTx(ctx, nil)
	if err != nil {
		return "", false, err
	}
	defer tx.Rollback() //nolint:errcheck // no-op once committed
	res, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,?,?,?,?,?,?,?,?,?,'')`, id, time.Now().Unix(), canonical.host, canonical.method,
		canonical.urlTemplate, canonical.url, canonical.status, canonical.respContentType,
		len(canonical.reqBody), len(canonical.respBody))
	if err != nil {
		return "", false, err
	}
	rows, err := res.RowsAffected()
	if err != nil {
		return "", false, err
	}
	if rows == 0 {
		// A second process stored the same canonical bytes between the existence
		// check and this insert; its row already owns these bytes.
		return id, false, nil
	}
	rowID, err := res.LastInsertId()
	if err != nil {
		return "", false, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO exchange_bodies(id,req_head,req_body,req_blob,resp_head,resp_body,resp_blob)
VALUES(?,?,?,?,?,?,?)`, id, canonical.reqHead, reqBody.inline, nullIfEmpty(reqBody.hash),
		canonical.respHead, respBody.inline, nullIfEmpty(respBody.hash)); err != nil {
		return "", false, err
	}
	for _, hash := range []string{reqBody.hash, respBody.hash} {
		if hash == "" {
			continue
		}
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO blob_refs(hash,exchange_id) VALUES(?,?)`, hash, id); err != nil {
			return "", false, err
		}
	}
	if t.fts {
		content := strings.Join([]string{canonical.url, canonical.reqHead, reqBody.index, canonical.respHead, respBody.index}, "\n")
		if _, err := tx.ExecContext(ctx, `INSERT INTO ex_fts(rowid,content) VALUES(?,?)`, rowID, content); err != nil {
			return "", false, err
		}
	}
	if err := tx.Commit(); err != nil {
		return "", false, err
	}
	t.invalidateCount()
	return id, true, nil
}

// canonicalBrowserExchange is one validated exchange rebuilt into exactly what
// will be stored. Keeping it separate makes the canonical bytes and the hash
// derived from them one source of truth.
type canonicalBrowserExchange struct {
	reqHead, respHead               string
	reqBody, respBody               []byte
	host, method, url, urlTemplate  string
	status                          int
	reqContentType, respContentType string
}

// canonicalizeBrowserExchange validates every field and returns the canonical
// head/body pair. The response head is empty when the caller supplied no
// response at all, so a request-only import does not fabricate a status line.
func canonicalizeBrowserExchange(ex BrowserExchange) (canonicalBrowserExchange, error) {
	var out canonicalBrowserExchange
	u, err := parseImportURL(ex.URL)
	if err != nil {
		return out, err
	}
	if !httpToken.MatchString(ex.Method) {
		return out, fmt.Errorf("invalid HTTP method %q", ex.Method)
	}
	if len(ex.Body) > maxImportBodyBytes {
		return out, fmt.Errorf("request body exceeds %d bytes", maxImportBodyBytes)
	}
	if len(ex.ResponseBody) > maxImportBodyBytes {
		return out, fmt.Errorf("response body exceeds %d bytes", maxImportBodyBytes)
	}
	if ex.ResponseBodyOmitted && ex.ResponseBody != "" {
		return out, errors.New("response_body_omitted is set but response_body is not empty")
	}
	reqHeaders, hostSeen, err := canonicalImportHeaders(ex.Headers)
	if err != nil {
		return out, fmt.Errorf("request headers: %w", err)
	}
	respHeaders, _, err := canonicalImportHeaders(ex.ResponseHeaders)
	if err != nil {
		return out, fmt.Errorf("response headers: %w", err)
	}
	hasResponse := ex.Status != 0 || len(ex.ResponseHeaders) > 0 || ex.ResponseBody != ""
	if hasResponse && (ex.Status < 100 || ex.Status > 599) {
		return out, fmt.Errorf("response status %d is outside the HTTP range 100-599", ex.Status)
	}
	var req strings.Builder
	req.WriteString(ex.Method)
	req.WriteByte(' ')
	req.WriteString(u.RequestURI())
	req.WriteString(" HTTP/1.1\r\n")
	if !hostSeen {
		req.WriteString("Host: ")
		req.WriteString(u.Host)
		req.WriteString("\r\n")
	}
	req.WriteString(reqHeaders)
	out = canonicalBrowserExchange{
		reqHead:         req.String(),
		reqBody:         []byte(ex.Body),
		host:            u.Hostname(),
		method:          ex.Method,
		url:             ex.URL,
		urlTemplate:     db.TemplatePath(u.EscapedPath()),
		reqContentType:  importContentType(ex.Headers),
		respContentType: importContentType(ex.ResponseHeaders),
	}
	if hasResponse {
		out.status = ex.Status
		out.respHead = fmt.Sprintf("HTTP/1.1 %d\r\n%s", ex.Status, respHeaders)
		out.respBody = []byte(ex.ResponseBody)
	}
	return out, nil
}

// parseImportURL accepts only absolute http(s) URLs with no credentials. The
// recording proxy only ever captures those, and a URL with userinfo would put a
// secret in a row the model reads verbatim.
func parseImportURL(raw string) (*url.URL, error) {
	if len(raw) > maxImportURL {
		return nil, fmt.Errorf("URL exceeds %d bytes", maxImportURL)
	}
	if hasImportURLControl(raw) {
		return nil, errors.New("URL contains control characters")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid URL: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("unsupported URL scheme %q (only http and https are accepted)", u.Scheme)
	}
	if u.User != nil {
		return nil, errors.New("URL must not contain credentials")
	}
	if u.Hostname() == "" {
		return nil, errors.New("URL has no host")
	}
	return u, nil
}

// canonicalImportHeaders rebuilds one side's headers with CRLF framing, drops
// HTTP/2 pseudo-headers (they have no HTTP/1.1 form), and reports whether a Host
// header was supplied so the caller can synthesize one from the URL.
func canonicalImportHeaders(headers []ImportHeader) (serialized string, hostSeen bool, err error) {
	if len(headers) > maxImportHeaders {
		return "", false, fmt.Errorf("too many headers: %d (maximum %d)", len(headers), maxImportHeaders)
	}
	var b strings.Builder
	for _, h := range headers {
		if strings.HasPrefix(h.Name, ":") {
			continue
		}
		if !httpToken.MatchString(h.Name) {
			return "", false, fmt.Errorf("invalid header name %q", h.Name)
		}
		if hasImportHeaderControl(h.Value) {
			return "", false, fmt.Errorf("header %q value contains control characters", h.Name)
		}
		b.WriteString(h.Name)
		b.WriteString(": ")
		b.WriteString(h.Value)
		b.WriteString("\r\n")
		if b.Len() > maxImportHeaderBytes {
			return "", false, fmt.Errorf("headers exceed %d bytes", maxImportHeaderBytes)
		}
		if strings.EqualFold(h.Name, "Host") {
			hostSeen = true
		}
	}
	return b.String(), hostSeen, nil
}

// importContentType returns the last Content-Type header, matching how the
// recorder treats duplicates and how the spill decision picks a binary body.
func importContentType(headers []ImportHeader) string {
	contentType := ""
	for _, h := range headers {
		if strings.EqualFold(h.Name, "Content-Type") {
			contentType = h.Value
		}
	}
	return contentType
}

// hasImportHeaderControl rejects every C0 control character except HTAB, plus
// DEL. CR and LF are the injection vector; the rest would corrupt the stored
// head just as effectively.
func hasImportHeaderControl(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < 0x20 && c != '\t') || c == 0x7f {
			return true
		}
	}
	return false
}

// hasImportURLControl is stricter than the header check: a URL has no legal
// horizontal tab either.
func hasImportURLControl(s string) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i]; c < 0x20 || c == 0x7f {
			return true
		}
	}
	return false
}

// importedExchangeID hashes the canonical bytes with explicit length framing, so
// two different exchanges can never concatenate to the same input.
func importedExchangeID(c canonicalBrowserExchange) string {
	h := sha256.New()
	var size [8]byte
	write := func(b []byte) {
		binary.BigEndian.PutUint64(size[:], uint64(len(b)))
		h.Write(size[:])
		h.Write(b)
	}
	write([]byte(c.reqHead))
	write(c.reqBody)
	write([]byte(c.respHead))
	write(c.respBody)
	return ImportedTrafficIDPrefix + hex.EncodeToString(h.Sum(nil))
}
