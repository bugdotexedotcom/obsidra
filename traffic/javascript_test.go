package traffic

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func javascriptProtectedDir(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "data", "protected", "tasks", "42", "js")
}

func javascriptHash(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

func TestJavaScriptExportInlineAndMetadata(t *testing.T) {
	tr, _ := openTraffic(t)
	body := []byte("const token = \"inline-secret-canary\";\n")
	tr.record(newFlow("cdn.example.com", "GET", "/assets/app.js?v=1", nil, body,
		withRespType("application/javascript; charset=utf-8")))
	id := onlyExchangeID(t, tr)

	records, err := tr.JavaScript(context.Background(), 10)
	if err != nil {
		t.Fatalf("discover inline JavaScript: %v", err)
	}
	if len(records) != 1 {
		t.Fatalf("JavaScript returned %d records, want 1", len(records))
	}
	record := records[0]
	if record.ID != id || record.URL != "http://cdn.example.com/assets/app.js?v=1" {
		t.Fatalf("wrong source metadata: %+v", record)
	}
	if record.ContentType != "application/javascript; charset=utf-8" || record.Status != 200 {
		t.Fatalf("wrong response metadata: %+v", record)
	}
	if record.SHA256 != javascriptHash(body) || record.Bytes != int64(len(body)) || record.TS == 0 {
		t.Fatalf("wrong streamed metadata: %+v", record)
	}
	if record.Path != "" {
		t.Fatalf("discovery returned an unexpected filesystem path %q", record.Path)
	}

	dir := javascriptProtectedDir(t)
	exported, err := tr.ExportJavaScript(context.Background(), 10, dir)
	if err != nil {
		t.Fatalf("export inline JavaScript: %v", err)
	}
	if len(exported) != 1 {
		t.Fatalf("ExportJavaScript returned %d records, want 1", len(exported))
	}
	record = exported[0]
	wantPath := filepath.Join(dir, javascriptHash(body)+".js")
	if record.Path != wantPath || record.SHA256 != javascriptHash(body) {
		t.Fatalf("wrong protected pointer: %+v", record)
	}
	got, err := os.ReadFile(record.Path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, body) {
		t.Fatal("inline export is not byte-exact")
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(record.Path)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != 0o600 {
			t.Fatalf("protected file mode = %04o, want 0600", got)
		}
		for _, path := range []string{filepath.Dir(dir), dir} {
			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			if got := info.Mode().Perm(); got != 0o700 {
				t.Fatalf("protected directory %s mode = %04o, want 0700", path, got)
			}
		}
	}
}

func TestJavaScriptSelectsModulesAndExtensionlessMIME(t *testing.T) {
	tr, _ := openTraffic(t)
	fixtures := []struct {
		path string
		ct   string
		body string
	}{
		{"/assets/module.mjs", "text/plain", "export const moduleValue = 7;\n"},
		{"/assets/extensionless", "application/javascript", "globalThis.extensionless = true;\n"},
	}
	wantIDs := make(map[string]string)
	for _, fixture := range fixtures {
		body := []byte(fixture.body)
		tr.record(newFlow("cdn.example.com", "GET", fixture.path, nil, body, withRespType(fixture.ct)))
		var id string
		if err := tr.DB().QueryRow(`SELECT id FROM exchanges WHERE url=?`, "http://cdn.example.com"+fixture.path).Scan(&id); err != nil {
			t.Fatal(err)
		}
		wantIDs[id] = fixture.body
	}
	tr.record(newFlow("cdn.example.com", "GET", "/assets/error.js", nil,
		[]byte("<!doctype html><html><body>secret-error-canary</body></html>"),
		withRespType("application/javascript")))

	exported, err := tr.ExportJavaScript(context.Background(), 10, javascriptProtectedDir(t))
	if err != nil {
		t.Fatalf("export module and extensionless JavaScript: %v", err)
	}
	if len(exported) != len(fixtures) {
		t.Fatalf("exported %d records, want %d; HTML error must be skipped", len(exported), len(fixtures))
	}
	for _, record := range exported {
		want, ok := wantIDs[record.ID]
		if !ok {
			t.Fatalf("unexpected exchange exported: %+v", record)
		}
		body, err := os.ReadFile(record.Path)
		if err != nil {
			t.Fatal(err)
		}
		if string(body) != want {
			t.Fatalf("wrong body for %s", record.URL)
		}
	}
}

func TestJavaScriptExportBlobByteExact(t *testing.T) {
	tr, _ := openTraffic(t)
	body := []byte("const blobSecret = \"blob-secret-canary\";\n" + strings.Repeat("/* blob payload */\n", maxInlineBody/16))
	if len(body) <= maxInlineBody {
		t.Fatalf("fixture size %d does not spill to a blob", len(body))
	}
	tr.record(newFlow("cdn.example.com", "GET", "/assets/blob.js", nil, body, withRespType("text/javascript")))

	exported, err := tr.ExportJavaScript(context.Background(), 1, javascriptProtectedDir(t))
	if err != nil {
		t.Fatalf("export blob-backed JavaScript: %v", err)
	}
	if len(exported) != 1 || exported[0].SHA256 != javascriptHash(body) || exported[0].Bytes != int64(len(body)) {
		t.Fatalf("wrong blob export metadata: %+v", exported)
	}
	got, err := os.ReadFile(exported[0].Path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, body) {
		t.Fatal("blob-backed export is not byte-exact")
	}
}

func TestJavaScriptExportLegacyHTTP(t *testing.T) {
	tr, trafficDir := openTraffic(t)
	const id = "1700000000-0001"
	const host = "legacy.example.com"
	body := []byte("console.log(\"legacy-secret-canary\");\n")
	rel := filepath.Join(host, "GET", id)
	exchangeDir := filepath.Join(trafficDir, rel)
	if err := os.MkdirAll(exchangeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(exchangeDir, "request.http"), []byte("GET /old.js HTTP/1.1\nHost: legacy.example.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	response := append([]byte("HTTP 200\nContent-Type: application/javascript\n\n"), body...)
	if err := os.WriteFile(filepath.Join(exchangeDir, "response.http"), response, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,?,?,?,?,?,?,?,?,?,?)`, id, 1700000000, host, "GET", "/old.js", "http://legacy.example.com/old.js", 200,
		"application/javascript", 0, len(body), rel); err != nil {
		t.Fatal(err)
	}

	exported, err := tr.ExportJavaScript(context.Background(), 10, javascriptProtectedDir(t))
	if err != nil {
		t.Fatalf("export legacy JavaScript: %v", err)
	}
	if len(exported) != 1 {
		t.Fatalf("legacy export returned %d records, want 1", len(exported))
	}
	got, err := os.ReadFile(exported[0].Path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, body) {
		t.Fatal("legacy .http response head leaked into the export or the body changed")
	}
}

func TestJavaScriptExportBeyondFTSLimit(t *testing.T) {
	tr, _ := openTraffic(t)
	tr.fts = false
	body := make([]byte, maxIndexBody+64*1024)
	copy(body, "(()=>{const beyondFTS=\"")
	for i := len("(()=>{const beyondFTS=\""); i < len(body)-len("\";})();"); i++ {
		body[i] = 'a'
	}
	copy(body[len(body)-len("\";})();"):], "\";})();")
	tr.record(newFlow("cdn.example.com", "GET", "/assets/beyond-fts.js", nil, body, withRespType("application/javascript")))

	exported, err := tr.ExportJavaScript(context.Background(), 1, javascriptProtectedDir(t))
	if err != nil {
		t.Fatalf("export body beyond FTS limit: %v", err)
	}
	if len(exported) != 1 || exported[0].Bytes != int64(len(body)) || exported[0].SHA256 != javascriptHash(body) {
		t.Fatalf("wrong >4 MiB export metadata: %+v", exported)
	}
	got, err := os.ReadFile(exported[0].Path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, body) {
		t.Fatal("body beyond the FTS limit was truncated or changed")
	}
}

func TestJavaScriptExportDeduplicatesSHAAndPreservesAliases(t *testing.T) {
	tr, _ := openTraffic(t)
	body := []byte("export default \"duplicate-secret-canary\";\n" + strings.Repeat("/* shared */\n", maxInlineBody/12))
	for _, path := range []string{"/first.js", "/second.mjs"} {
		tr.record(newFlow("cdn.example.com", "GET", path, nil, body, withRespType("application/javascript")))
	}
	dir := javascriptProtectedDir(t)
	exported, err := tr.ExportJavaScript(context.Background(), 10, dir)
	if err != nil {
		t.Fatalf("export duplicate JavaScript: %v", err)
	}
	if len(exported) != 2 {
		t.Fatalf("export returned %d aliases, want 2", len(exported))
	}
	if exported[0].ID == exported[1].ID || exported[0].URL == exported[1].URL {
		t.Fatalf("source aliases were collapsed: %+v", exported)
	}
	if exported[0].SHA256 != javascriptHash(body) || exported[1].SHA256 != exported[0].SHA256 || exported[0].Path != exported[1].Path {
		t.Fatalf("duplicate bodies did not converge on one SHA pointer: %+v", exported)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != javascriptHash(body)+".js" {
		t.Fatalf("protected directory contains %d entries, want one SHA file", len(entries))
	}
}

func TestJavaScriptExportRejectsMissingBlobAndHashMismatch(t *testing.T) {
	const canary = "never-return-this-secret"
	tests := []struct {
		name    string
		corrupt func(t *testing.T, tr *Traffic, trafficDir string, body []byte)
	}{
		{
			name: "missing blob",
			corrupt: func(t *testing.T, tr *Traffic, trafficDir string, body []byte) {
				t.Helper()
				var hash string
				if err := tr.DB().QueryRow(`SELECT resp_blob FROM exchange_bodies`).Scan(&hash); err != nil {
					t.Fatal(err)
				}
				if err := os.Remove(filepath.Join(trafficDir, "_blobs", "sha256", hash[:2], hash+".bin")); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "streamed hash mismatch",
			corrupt: func(t *testing.T, tr *Traffic, trafficDir string, body []byte) {
				t.Helper()
				var hash string
				if err := tr.DB().QueryRow(`SELECT resp_blob FROM exchange_bodies`).Scan(&hash); err != nil {
					t.Fatal(err)
				}
				file, err := os.OpenFile(filepath.Join(trafficDir, "_blobs", "sha256", hash[:2], hash+".bin"), os.O_WRONLY, 0)
				if err != nil {
					t.Fatal(err)
				}
				_, writeErr := file.WriteAt([]byte("X"), 0)
				closeErr := file.Close()
				if err := errors.Join(writeErr, closeErr); err != nil {
					t.Fatal(err)
				}
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			tr, trafficDir := openTraffic(t)
			body := []byte(canary + strings.Repeat("/* protected */", maxInlineBody/8))
			tr.record(newFlow("cdn.example.com", "GET", "/private.js", nil, body, withRespType("application/javascript")))
			id := onlyExchangeID(t, tr)
			test.corrupt(t, tr, trafficDir, body)
			dir := javascriptProtectedDir(t)
			records, err := tr.ExportJavaScript(context.Background(), 1, dir)
			if err == nil {
				t.Fatal("corrupt or missing evidence must fail the export")
			}
			if records != nil {
				t.Fatalf("failed export returned record pointers: %+v", records)
			}
			// The failure must name what it was reading: replacing the cause with
			// one generic message is what made this look like "no JavaScript in
			// traffic" before.
			if !strings.Contains(err.Error(), id) || strings.Contains(err.Error(), "copy response evidence") {
				t.Fatalf("export failure does not name the exchange (or is masked): %v", err)
			}
			if strings.Contains(err.Error(), canary) || strings.Contains(err.Error(), string(body[:32])) {
				t.Fatalf("error contains raw JavaScript or a secret: %v", err)
			}
			entries, readErr := os.ReadDir(dir)
			if readErr != nil {
				t.Fatal(readErr)
			}
			if len(entries) != 0 {
				t.Fatalf("failed export left %d protected artifacts", len(entries))
			}
		})
	}
}

func TestJavaScriptExportRefusesUnsafeDestinations(t *testing.T) {
	tr, _ := openTraffic(t)
	body := []byte("const destinationSecret = \"destination-secret-canary\";\n")
	tr.record(newFlow("cdn.example.com", "GET", "/safe.js", nil, body, withRespType("application/javascript")))
	root := t.TempDir()
	valid := filepath.Join(root, "data", "protected", "tasks", "42", "js")
	tests := []struct {
		name string
		dir  string
	}{
		{"path traversal", valid + string(os.PathSeparator) + ".." + string(os.PathSeparator) + "js"},
		{"ordinary workspace", filepath.Join(root, "data", "workspaces", "42", "js")},
		{"absolute redirect outside protected root", t.TempDir()},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			records, err := tr.ExportJavaScript(context.Background(), 1, test.dir)
			if err == nil || records != nil {
				t.Fatalf("unsafe destination accepted: records=%+v err=%v", records, err)
			}
			if strings.Contains(err.Error(), string(body)) {
				t.Fatalf("destination error leaked JavaScript: %v", err)
			}
		})
	}

	t.Run("absolute symlink destination", func(t *testing.T) {
		if err := os.MkdirAll(filepath.Dir(valid), 0o700); err != nil {
			t.Fatal(err)
		}
		outside := t.TempDir()
		if err := os.Symlink(outside, valid); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}
		records, err := tr.ExportJavaScript(context.Background(), 1, valid)
		if err == nil || records != nil {
			t.Fatalf("symlink destination accepted: records=%+v err=%v", records, err)
		}
		if _, err := os.Stat(filepath.Join(outside, javascriptHash(body)+".js")); !os.IsNotExist(err) {
			t.Fatalf("export followed the destination symlink: %v", err)
		}
	})

	t.Run("symlink SHA target", func(t *testing.T) {
		targetDir := filepath.Join(t.TempDir(), "data", "protected", "tasks", "42", "js")
		if err := os.MkdirAll(targetDir, 0o700); err != nil {
			t.Fatal(err)
		}
		outside := filepath.Join(t.TempDir(), "outside.js")
		if err := os.WriteFile(outside, []byte("unchanged"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(targetDir, javascriptHash(body)+".js")); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}
		records, err := tr.ExportJavaScript(context.Background(), 1, targetDir)
		if err == nil || records != nil {
			t.Fatalf("symlink SHA target accepted: records=%+v err=%v", records, err)
		}
		got, readErr := os.ReadFile(outside)
		if readErr != nil {
			t.Fatal(readErr)
		}
		if string(got) != "unchanged" {
			t.Fatal("export overwrote the symlink target")
		}
	})
}

func TestJavaScriptExportReleasesWriterLockBeforeAnalyzer(t *testing.T) {
	tr, _ := openTraffic(t)
	body := []byte("globalThis.analyzerCopy = \"analyzer-secret-canary\";\n")
	tr.record(newFlow("cdn.example.com", "GET", "/analyzer.js", nil, body, withRespType("application/javascript")))
	exported, err := tr.ExportJavaScript(context.Background(), 1, javascriptProtectedDir(t))
	if err != nil {
		t.Fatalf("export analyzer fixture: %v", err)
	}
	if len(exported) != 1 {
		t.Fatalf("export returned %d records, want 1", len(exported))
	}
	if !tr.wmu.TryLock() {
		t.Fatal("traffic writer lock is still held when the analyzer receives the file")
	}
	analyzerBody, readErr := os.ReadFile(exported[0].Path)
	tr.wmu.Unlock()
	if readErr != nil {
		t.Fatal(readErr)
	}
	if !bytes.Equal(analyzerBody, body) {
		t.Fatal("analyzer did not receive an independent byte-exact copy")
	}
	if _, err := tr.DeleteHost("cdn.example.com"); err != nil {
		t.Fatalf("delete source after export: %v", err)
	}
	stored, err := os.ReadFile(exported[0].Path)
	if err != nil {
		t.Fatalf("protected copy depends on disposable traffic: %v", err)
	}
	if !bytes.Equal(stored, body) {
		t.Fatal("deleting source traffic changed the analyzer's protected copy")
	}
}
