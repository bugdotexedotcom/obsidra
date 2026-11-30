package server

import (
	"net/http"
	"strings"
)

// applyWebuiCacheControl sets the cache policy for one embedded frontend file.
//
// Next writes content-hashed bundles under _next/static, so those can be cached
// forever. Everything else is a document (route HTML, icons): it must
// revalidate on every load, because a deploy replaces the hashed bundles and a
// cached document would then point at chunk names that no longer exist, which
// surfaces as a blank "This page couldn't load" instead of a stale page.
func applyWebuiCacheControl(header http.Header, name string) {
	if strings.HasPrefix(name, "_next/static/") {
		header.Set("Cache-Control", "public, max-age=31536000, immutable")
		return
	}
	header.Set("Cache-Control", "no-cache")
}
