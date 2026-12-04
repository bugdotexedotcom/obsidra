package traffic

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"io"
	"net/http"
	"strings"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
)

// decodeBody undoes a single Content-Encoding layer (gzip, deflate, br, or zstd)
// and returns at most limit decoded bytes. The proxy records bodies as they
// crossed the wire, so a compressed body has to be decoded before its text can
// be indexed or matched.
func decodeBody(header http.Header, body []byte, limit int) (out []byte, ok bool) {
	enc := strings.ToLower(strings.TrimSpace(header.Get("Content-Encoding")))
	if enc == "" || enc == "identity" || len(body) == 0 || strings.Contains(enc, ",") {
		return nil, false
	}
	var zr io.Reader
	switch enc {
	case "gzip", "x-gzip":
		gz, err := gzip.NewReader(bytes.NewReader(body))
		if err != nil {
			return nil, false
		}
		zr = gz
	case "deflate":
		if z, err := zlib.NewReader(bytes.NewReader(body)); err == nil {
			zr = z
		} else {
			zr = flate.NewReader(bytes.NewReader(body))
		}
	case "br":
		zr = brotli.NewReader(bytes.NewReader(body))
	case "zstd":
		dec, err := zstd.NewReader(bytes.NewReader(body))
		if err != nil {
			return nil, false
		}
		defer dec.Close()
		zr = dec
	default:
		return nil, false
	}
	out, err := io.ReadAll(io.LimitReader(zr, int64(limit)))
	if err != nil && len(out) == 0 {
		return nil, false
	}
	return out, true
}

// indexBody returns the full-text index text of a compressed body. ok is false
// when the body is not one decodeBody handles, and the index text spill
// computes stands. It does no locking, so callers run it before taking wmu.
func indexBody(header http.Header, body []byte) (text string, ok bool) {
	ct := header.Get("Content-Type")
	if isBinaryBody(ct, nil) {
		return "", false
	}
	dec, ok := decodeBody(header, body, maxIndexBody)
	if !ok {
		return "", false
	}
	if isBinaryBody(ct, dec) {
		return "", true
	}
	return string(dec), true
}

func headerValueFromStoredHead(respHead, name string) string {
	lines := strings.Split(strings.ReplaceAll(respHead, "\r\n", "\n"), "\n")
	for _, line := range lines[1:] {
		k, v, ok := strings.Cut(line, ":")
		if ok && strings.EqualFold(strings.TrimSpace(k), name) {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// decodeStoredBody loads a spilled body from blob storage when needed (empty
// inline body, compressed spilled body, or truncated preview shorter than
// limit) and decodes any single Content-Encoding layer via decodeBody.
func (t *Traffic) decodeStoredBody(head string, body []byte, blob string, limit int) []byte {
	if limit <= 0 {
		limit = maxIndexBody
	}
	ce := headerValueFromStoredHead(head, "Content-Encoding")
	compressed := ce != "" && !strings.EqualFold(ce, "identity")
	if t != nil && blob != "" && (len(body) == 0 || compressed || len(body) < limit) {
		if f, _, err := t.Blob(blob); err == nil {
			readCap := int64(limit)
			if compressed && readCap < maxIndexBody {
				readCap = maxIndexBody
			}
			if raw, rerr := io.ReadAll(io.LimitReader(f, readCap)); rerr == nil && len(raw) > 0 {
				body = raw
			}
			_ = f.Close()
		}
	}
	return decodeBodyFromStoredHead(head, body, limit)
}

func decodeBodyFromStoredHead(head string, body []byte, limit int) []byte {
	if len(body) == 0 {
		return body
	}
	if limit <= 0 {
		limit = maxIndexBody
	}
	ce := headerValueFromStoredHead(head, "Content-Encoding")
	if ce != "" && !strings.EqualFold(ce, "identity") {
		h := http.Header{}
		h.Set("Content-Encoding", ce)
		if dec, ok := decodeBody(h, body, limit); ok {
			return dec
		}
	}
	if len(body) > limit {
		return body[:limit]
	}
	return body
}
