package report

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

// CapturedExchange is one request/response pair bound to a finding by the
// capture store. The head blocks are the bytes up to (not including) the blank
// line; bodies are not embedded in this version, and the renderer states their
// captured sizes instead of inventing them.
type CapturedExchange struct {
	Role     string // proof, baseline, verification, supporting
	Note     string
	Method   string
	URL      string
	Status   int
	ReqHead  string
	RespHead string
	// Bodies are embedded in the packet only when they can be represented
	// faithfully. A binary, oversized, or truncated body is omitted with a note
	// inside the packet instead of being cut mid-body.
	ReqBody           []byte
	RespBody          []byte
	ReqBodyTruncated  bool
	RespBodyTruncated bool
	ReqLen            int64
	RespLen           int64
}

var (
	requestLineRe = regexp.MustCompile(`^[A-Z][A-Z0-9+_-]* \S+ HTTP/\d(?:\.\d)?`)
	statusLineRe  = regexp.MustCompile(`^HTTP/\d(?:\.\d)? \d{3}`)
)

// normalizeHead makes a captured head block safe for a Markdown fence: CRLF to
// LF, and no trailing blank line.
func normalizeHead(head string) string {
	head = strings.ReplaceAll(head, "\r\n", "\n")
	head = strings.ReplaceAll(head, "\r", "\n")
	return strings.TrimRight(head, "\n")
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

func withoutFirstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[i+1:]
	}
	return ""
}

// hostOf extracts the Host value a captured URL implies.
func hostOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return ""
	}
	return u.Host
}

// requestPath is the request target for the packet's request line.
func requestPath(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Path == "" {
		if u != nil && u.Host != "" && u.RawQuery != "" {
			return "/?" + u.RawQuery
		}
		return "/"
	}
	if u.RawQuery != "" {
		return u.Path + "?" + u.RawQuery
	}
	return u.Path
}

func fence(packet string) string {
	marker := "```"
	if strings.Contains(packet, "```") {
		marker = "~~~~"
	}
	return marker + "http\n" + packet + "\n" + marker + "\n"
}

// renderCapturedTraffic writes the finding's bound exchanges in recorded order:
// the proof first, then baselines and verification runs. A response the capture
// cannot represent as a replayable packet is omitted with a note rather than
// invented.
func renderCapturedTraffic(b *strings.Builder, exchanges []CapturedExchange) {
	for _, x := range exchanges {
		role := strings.TrimSpace(x.Role)
		if role == "" {
			role = "supporting"
		}
		heading := "**Captured request (" + role + ")**"
		if strings.TrimSpace(x.Note) != "" {
			heading += " - " + strings.TrimSpace(x.Note)
		}
		b.WriteString(heading + "\n\n")
		req := buildRequestPacket(x)
		b.WriteString(fence(req.text))

		resp := buildResponsePacket(x)
		if resp.ok {
			b.WriteString("\n**Captured response (" + role + ")**\n\n")
			b.WriteString(fence(resp.text))
			for _, note := range resp.notes {
				fmt.Fprintf(b, "\n_Response %s._\n", note)
			}
		} else {
			b.WriteString("\n_Response omitted: the capture has no status line, and the report does not invent one._\n")
		}
		if x.ReqLen > 0 || x.RespLen > 0 {
			fmt.Fprintf(b, "\n_Captured sizes: request %d bytes, response %d bytes._\n", x.ReqLen, x.RespLen)
		}
		b.WriteString("\n")
	}
}
