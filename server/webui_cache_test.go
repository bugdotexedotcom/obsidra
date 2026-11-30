package server

import (
	"net/http"
	"strings"
	"testing"
)

func TestWebuiCacheControl(t *testing.T) {
	cases := []struct {
		name string
		want string
	}{
		// Content-hashed build assets are safe to cache forever.
		{"_next/static/chunks/0rt_vl2q-1xu_.js", "public, max-age=31536000, immutable"},
		{"_next/static/css/abc123.css", "public, max-age=31536000, immutable"},
		{"_next/static/media/jetbrains.woff2", "public, max-age=31536000, immutable"},
		// The document shell must always revalidate, otherwise a deploy leaves the
		// browser holding HTML that references chunks the new build deleted.
		{"index.html", "no-cache"},
		{"function/programs/index.html", "no-cache"},
		{"function/programs/detail/index.html", "no-cache"},
		{"favicon.ico", "no-cache"},
	}
	for _, tc := range cases {
		header := http.Header{}
		applyWebuiCacheControl(header, tc.name)
		if got := header.Get("Cache-Control"); got != tc.want {
			t.Errorf("applyWebuiCacheControl(%q) = %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestWebuiCacheControlOnlyHashesAssets(t *testing.T) {
	// A route directory that merely contains "static" in its name is still a
	// document, not a hashed asset.
	for _, name := range []string{"static/index.html", "_next/data/index.html", "settings.html"} {
		header := http.Header{}
		applyWebuiCacheControl(header, name)
		if strings.Contains(header.Get("Cache-Control"), "immutable") {
			t.Errorf("%q was cached immutably but is a document", name)
		}
	}
}
