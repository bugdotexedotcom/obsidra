package traffic

import (
	"strings"
	"testing"
)

func TestExtractInlineScriptsFromHTML(t *testing.T) {
	html := []byte(`<!doctype html>
<html>
<head>
  <link rel="modulepreload" href="/assets/admin-chunk-a1b2c3.js">
  <script src="/static/external.js"></script>
  <script type="application/ld+json">{"@type":"Organization","name":"Acme"}</script>
  <script id="__NEXT_DATA__" type="application/json">{"buildId":"b123","runtimeConfig":{"apiUrl":"https://api.acme.example"}}</script>
</head>
<body>
  <script>
    const ALLOWED_RETURN = ["/trade/account", "/trade/settlement"];
    function jump(next) { location.href = next; }
  </script>
</body>
</html>`)

	items := extractInlineScriptsFromHTML(html)
	if len(items) != 3 {
		t.Fatalf("expected 3 extracted inline artifacts (__NEXT_DATA__, inline script, modulepreload), got %d: %+v", len(items), items)
	}
	frags := map[string]string{}
	for _, it := range items {
		frags[it.fragment] = string(it.body)
	}
	if !strings.Contains(frags["__NEXT_DATA__"], `"buildId":"b123"`) {
		t.Errorf("missing __NEXT_DATA__ payload: %q", frags["__NEXT_DATA__"])
	}
	if !strings.Contains(frags["inline-script-1"], `ALLOWED_RETURN`) {
		t.Errorf("missing executable inline script: %q", frags["inline-script-1"])
	}
	if !strings.Contains(frags["modulepreload"], `/assets/admin-chunk-a1b2c3.js`) {
		t.Errorf("missing modulepreload import ref: %q", frags["modulepreload"])
	}
}
