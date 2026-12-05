package server

import (
	"compress/gzip"
	"io"
	"net/http"
	"strings"
	"sync"
)

var gzipWriterPool = sync.Pool{
	New: func() any {
		w, _ := gzip.NewWriterLevel(io.Discard, gzip.BestSpeed)
		return w
	},
}

func gzipMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Bypass when client does not accept gzip, on WebSocket upgrades, or on
		// Server-Sent Events stream endpoints where immediate flushing is required.
		if !strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") ||
			strings.EqualFold(r.Header.Get("Upgrade"), "websocket") ||
			strings.HasSuffix(r.URL.Path, "/stream") {
			next.ServeHTTP(w, r)
			return
		}
		gw := &gzipResponseWriter{ResponseWriter: w}
		defer gw.Close()
		next.ServeHTTP(gw, r)
	})
}

type gzipResponseWriter struct {
	http.ResponseWriter
	gz          *gzip.Writer
	decided     bool
	compress    bool
	wroteHeader bool
}

func shouldCompressContentType(ct string) bool {
	ct = strings.ToLower(strings.TrimSpace(ct))
	if idx := strings.IndexByte(ct, ';'); idx >= 0 {
		ct = strings.TrimSpace(ct[:idx])
	}
	if ct == "" {
		return true
	}
	if ct == "text/event-stream" {
		return false
	}
	return strings.HasPrefix(ct, "text/") ||
		ct == "application/json" ||
		ct == "application/javascript" ||
		ct == "application/xml" ||
		ct == "image/svg+xml" ||
		strings.HasSuffix(ct, "+json") ||
		strings.HasSuffix(ct, "+xml")
}

func (g *gzipResponseWriter) decide(status int, sample []byte) {
	if g.decided {
		return
	}
	g.decided = true
	if status == http.StatusNoContent || status == http.StatusNotModified || (status >= 100 && status < 200) {
		return
	}
	hdr := g.Header()
	if hdr.Get("Content-Encoding") != "" {
		return
	}
	ct := hdr.Get("Content-Type")
	if ct == "" && len(sample) > 0 {
		ct = http.DetectContentType(sample)
		hdr.Set("Content-Type", ct)
	}
	if !shouldCompressContentType(ct) {
		return
	}
	hdr.Del("Content-Length")
	hdr.Set("Content-Encoding", "gzip")
	hdr.Add("Vary", "Accept-Encoding")
	w := gzipWriterPool.Get().(*gzip.Writer)
	w.Reset(g.ResponseWriter)
	g.gz = w
	g.compress = true
}

func (g *gzipResponseWriter) WriteHeader(code int) {
	if g.wroteHeader {
		return
	}
	g.wroteHeader = true
	g.decide(code, nil)
	g.ResponseWriter.WriteHeader(code)
}

func (g *gzipResponseWriter) Write(p []byte) (int, error) {
	if !g.wroteHeader {
		g.wroteHeader = true
		g.decide(http.StatusOK, p)
		g.ResponseWriter.WriteHeader(http.StatusOK)
	}
	if g.compress && g.gz != nil {
		return g.gz.Write(p)
	}
	return g.ResponseWriter.Write(p)
}

func (g *gzipResponseWriter) Flush() {
	if g.compress && g.gz != nil {
		_ = g.gz.Flush()
	}
	if f, ok := g.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (g *gzipResponseWriter) Unwrap() http.ResponseWriter {
	return g.ResponseWriter
}

func (g *gzipResponseWriter) Close() {
	if g.gz != nil {
		_ = g.gz.Close()
		g.gz.Reset(io.Discard)
		gzipWriterPool.Put(g.gz)
		g.gz = nil
	}
}
