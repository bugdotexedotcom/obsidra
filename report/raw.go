package report

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// maxReplayBodyBytes caps a body embedded in a packet. Above the cap the body
// is left out with a note: a packet replayed with half a body is a different
// request, so omission is safer than truncation for a capture meant to be
// replayed.
const maxReplayBodyBytes = 1 << 20

// packetBodyOmitted is a header-shaped note placed inside the packet. It stays
// a valid HTTP header, so the block can still be pasted into a replay tool,
// unlike a free-form comment line; it also tells a reader who copies only the
// packet why the body is absent.
const packetBodyOmitted = "X-Obsidra-Body-Omitted"

// looseStatusLineRe matches the status line this project's own recorder writes
// ("HTTP 200", see traffic.record): it carries the real status code and reason
// but no HTTP version. Keeping that line byte-for-byte would leave the fence
// malformed for the report gate and for Burp, so it gets the request's captured
// version while the code and reason stay as captured.
var looseStatusLineRe = regexp.MustCompile(`^HTTP \d{3}(?:[ \t].*)?$`)

// builtPacket is one normalized HTTP message. notes are rendered outside the
// fence; ok is false when the capture cannot become a packet at all, such as a
// response captured without a status line.
type builtPacket struct {
	text  string
	notes []string
	ok    bool
}

// packetParts is the raw material of a packet before framing is rewritten.
type packetParts struct {
	start     string
	headers   []string
	body      []byte
	truncated bool
	url       string
	request   bool
}

// buildRequestPacket normalizes one captured request. The request line is kept
// when captured and reconstructed from method and URL otherwise, and a missing
// Host is filled from the finding URL, so the result is replayable rather than
// a header dump.
func buildRequestPacket(x CapturedExchange) builtPacket {
	head := normalizeHead(x.ReqHead)
	line, rest := firstLine(head), withoutFirstLine(head)
	if !requestLineRe.MatchString(line) {
		method := strings.TrimSpace(x.Method)
		if method == "" {
			method = "GET"
		}
		line = method + " " + requestPath(x.URL) + " HTTP/1.1"
		rest = head
	}
	return normalizePacket(packetParts{
		start:     line,
		headers:   headerBlock(rest),
		body:      x.ReqBody,
		truncated: x.ReqBodyTruncated,
		url:       x.URL,
		request:   true,
	})
}

// buildResponsePacket normalizes one captured response. A response head with no
// status line yields ok=false: the renderer omits the block instead of
// inventing a status line that was never observed.
func buildResponsePacket(x CapturedExchange) builtPacket {
	head := normalizeHead(x.RespHead)
	line, rest := firstLine(head), withoutFirstLine(head)
	var notes []string
	switch {
	case statusLineRe.MatchString(line):
		// Kept exactly as captured.
	case looseStatusLineRe.MatchString(line):
		version := capturedHTTPVersion(x)
		notes = append(notes, "captured status line had no HTTP version; rendered as "+version+" so the packet can be replayed")
		line = version + strings.TrimPrefix(line, "HTTP")
	default:
		return builtPacket{ok: false}
	}
	res := normalizePacket(packetParts{
		start:     line,
		headers:   headerBlock(rest),
		body:      x.RespBody,
		truncated: x.RespBodyTruncated,
	})
	res.notes = notes
	return res
}

// capturedHTTPVersion reads the HTTP version from the captured request line so
// a loose response status line borrows a version the capture actually saw.
func capturedHTTPVersion(x CapturedExchange) string {
	line := firstLine(normalizeHead(x.ReqHead))
	if !requestLineRe.MatchString(line) {
		return "HTTP/1.1"
	}
	fields := strings.Fields(line)
	if len(fields) >= 3 && strings.HasPrefix(fields[len(fields)-1], "HTTP/") {
		return fields[len(fields)-1]
	}
	return "HTTP/1.1"
}

// normalizePacket drops framing headers that no longer describe the body,
// inserts a Host when the capture lacks one, decodes a body when that is safe,
// and recomputes Content-Length from the body actually emitted.
func normalizePacket(p packetParts) builtPacket {
	encoding := headerValue(p.headers, "Content-Encoding")
	emit, decoded, omitReason := resolvePacketBody(p.body, p.truncated, encoding)

	hasHost := false
	kept := make([]string, 0, len(p.headers)+2)
	for _, line := range p.headers {
		switch {
		case strings.EqualFold(headerName(line), "Content-Length"),
			strings.EqualFold(headerName(line), "Transfer-Encoding"):
			continue
		case strings.EqualFold(headerName(line), "Content-Encoding") && (decoded || len(emit) == 0):
			continue
		case strings.EqualFold(headerName(line), "Host"):
			hasHost = true
		}
		kept = append(kept, line)
	}

	out := make([]string, 0, len(kept)+4)
	out = append(out, p.start)
	if p.request && !hasHost {
		if host := hostOf(p.url); host != "" {
			out = append(out, "Host: "+host)
		}
	}
	out = append(out, kept...)
	switch {
	case len(emit) > 0:
		out = append(out, "Content-Length: "+strconv.Itoa(len(emit)))
	case omitReason != "":
		out = append(out, packetBodyOmitted+": "+omitReason)
	}

	text := strings.Join(out, "\n")
	if len(emit) > 0 {
		text += "\n\n" + string(emit)
	}
	return builtPacket{text: text, ok: true}
}

// resolvePacketBody returns the body a packet should carry, whether it was
// decoded, and, when the body cannot be represented faithfully, the reason it
// is omitted. It never returns a truncated body.
func resolvePacketBody(body []byte, truncated bool, encoding string) ([]byte, bool, string) {
	if len(body) == 0 {
		return nil, false, ""
	}
	enc := strings.ToLower(strings.TrimSpace(encoding))
	raw := enc == "" || enc == "identity"
	if truncated {
		reasons := []string{"capture was truncated at the read cap"}
		if raw && isBinary(body) {
			reasons = append(reasons, "binary payload")
		}
		return nil, false, omitBodyNote(len(body), reasons...)
	}
	if len(body) > maxReplayBodyBytes {
		return nil, false, omitBodyNote(len(body), fmt.Sprintf("over the %d-byte replay cap", maxReplayBodyBytes))
	}
	if raw {
		if isBinary(body) {
			return nil, false, omitBodyNote(len(body), "binary payload")
		}
		return packetBodyText(body), false, ""
	}
	decodedBody, ok := decodePacketBody(body, enc)
	if !ok {
		return nil, false, omitBodyNote(len(body), fmt.Sprintf("Content-Encoding %q could not be decoded into text", enc))
	}
	if len(decodedBody) > maxReplayBodyBytes {
		return nil, false, omitBodyNote(len(body), fmt.Sprintf("decoded body exceeds the %d-byte replay cap", maxReplayBodyBytes))
	}
	if isBinary(decodedBody) {
		return nil, false, omitBodyNote(len(body), "decoded binary payload")
	}
	return packetBodyText(decodedBody), true, ""
}

// decodePacketBody decodes the content codings a target commonly puts on the
// wire. Every read is capped so a compression bomb cannot expand without
// limit; anything else is reported as undecodable and omitted.
func decodePacketBody(body []byte, encoding string) ([]byte, bool) {
	switch encoding {
	case "gzip", "x-gzip":
		zr, err := gzip.NewReader(bytes.NewReader(body))
		if err != nil {
			return nil, false
		}
		defer zr.Close()
		return readCappedBody(zr)
	case "deflate":
		// HTTP deflate is zlib-wrapped by specification, but servers in the
		// wild also send a raw deflate stream. The zlib header decides which
		// stream this is; after that, a decode failure is a decode failure and
		// must not be reinterpreted as a different coding.
		if zr, err := zlib.NewReader(bytes.NewReader(body)); err == nil {
			defer zr.Close()
			return readCappedBody(zr)
		}
		fr := flate.NewReader(bytes.NewReader(body))
		defer fr.Close()
		return readCappedBody(fr)
	default:
		return nil, false
	}
}

func readCappedBody(r io.Reader) ([]byte, bool) {
	decoded, err := io.ReadAll(io.LimitReader(r, maxReplayBodyBytes+1))
	if err != nil || len(decoded) > maxReplayBodyBytes {
		return nil, false
	}
	return decoded, true
}

// packetBodyText makes a text body safe for the Markdown fence: CRLF to LF and
// no trailing blank line. Content-Length is computed from this exact text, so
// the framing matches what a reader copies out of the fence.
func packetBodyText(body []byte) []byte {
	text := bytes.ReplaceAll(body, []byte("\r\n"), []byte("\n"))
	return bytes.TrimRight(text, "\n")
}

func omitBodyNote(size int, reasons ...string) string {
	return fmt.Sprintf("%d bytes: %s; body omitted", size, strings.Join(reasons, ", "))
}

// isBinary reports whether a body cannot be embedded as text. Valid UTF-8
// without NUL bytes is text; everything else is opaque.
func isBinary(body []byte) bool {
	return bytes.IndexByte(body, 0) >= 0 || !utf8.Valid(body)
}

// headerBlock normalizes a captured head's header lines, dropping the blank
// line some captures carry at the end.
func headerBlock(head string) []string {
	if strings.TrimSpace(head) == "" {
		return nil
	}
	lines := strings.Split(head, "\n")
	out := make([]string, 0, len(lines))
	for _, line := range lines {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		out = append(out, line)
	}
	return out
}

func headerName(line string) string {
	if i := strings.IndexByte(line, ':'); i > 0 {
		return strings.TrimSpace(line[:i])
	}
	return ""
}

func headerValue(headers []string, name string) string {
	for _, line := range headers {
		if strings.EqualFold(headerName(line), name) {
			if i := strings.IndexByte(line, ':'); i >= 0 {
				return strings.TrimSpace(line[i+1:])
			}
		}
	}
	return ""
}
