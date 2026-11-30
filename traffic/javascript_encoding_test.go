package traffic

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"context"
	"encoding/base64"
	"math/rand"
	"os"
	"testing"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
)

// A real browser fetches JavaScript with Accept-Encoding: gzip, br, and the
// recorder stores the WIRE bytes. Before this fix every compressed bundle started
// with a NUL byte, was treated as binary and dropped - and the tool told the agent
// "No captured JavaScript was found", so a site's client code looked absent.

// encodeBody compresses a body with one encoding, the way a server would.
func encodeBody(t *testing.T, encoding string, body []byte) []byte {
	t.Helper()
	switch encoding {
	case "gzip":
		var buf bytes.Buffer
		writer := gzip.NewWriter(&buf)
		if _, err := writer.Write(body); err != nil {
			t.Fatal(err)
		}
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	case "deflate":
		var buf bytes.Buffer
		writer := zlib.NewWriter(&buf)
		if _, err := writer.Write(body); err != nil {
			t.Fatal(err)
		}
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	case "br":
		var buf bytes.Buffer
		writer := brotli.NewWriter(&buf)
		if _, err := writer.Write(body); err != nil {
			t.Fatal(err)
		}
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	case "zstd":
		var buf bytes.Buffer
		encoder, err := zstd.NewWriter(&buf)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := encoder.Write(body); err != nil {
			t.Fatal(err)
		}
		if err := encoder.Close(); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}
	t.Fatalf("unsupported test encoding %q", encoding)
	return nil
}

func TestJavaScriptExportDecodesContentEncoding(t *testing.T) {
	body := []byte("function load(){return fetch(\"/api/endpoint-inside-compressed-js\",{method:\"POST\"});}\n")
	for _, encoding := range []string{"gzip", "deflate", "br", "zstd"} {
		t.Run(encoding, func(t *testing.T) {
			tr, _ := openTraffic(t)
			wire := encodeBody(t, encoding, body)
			flow := newFlow("cdn.example.com", "GET", "/assets/app.js", nil, wire, withRespType("application/javascript"))
			flow.Response.Header.Set("Content-Encoding", encoding)
			tr.record(flow)

			dir := javascriptProtectedDir(t)
			records, err := tr.ExportJavaScript(context.Background(), 10, dir)
			if err != nil {
				t.Fatalf("export: %v", err)
			}
			if len(records) != 1 {
				t.Fatalf("a %s-encoded JavaScript response must be exported, got %d records (the body was skipped as binary)", encoding, len(records))
			}
			// The exported file must hold the DECODED body: analysis needs source,
			// not wire bytes.
			exported, err := os.ReadFile(records[0].Path)
			if err != nil {
				t.Fatalf("read exported file: %v", err)
			}
			if !bytes.Equal(exported, body) {
				t.Fatalf("exported %d bytes that are not the decoded source (want %d): %q", len(exported), len(body), exported[:min(len(exported), 40)])
			}
			if records[0].SHA256 != javascriptHash(body) {
				t.Fatalf("recorded hash is not the decoded body's hash")
			}
		})
	}
}

// An identity body keeps working exactly as before.
func TestJavaScriptExportKeepsIdentityBodies(t *testing.T) {
	tr, _ := openTraffic(t)
	body := []byte("const a = 1;\n")
	tr.record(newFlow("cdn.example.com", "GET", "/assets/plain.js", nil, body, withRespType("application/javascript")))
	records, err := tr.ExportJavaScript(context.Background(), 10, javascriptProtectedDir(t))
	if err != nil || len(records) != 1 {
		t.Fatalf("identity export = %d records, err=%v", len(records), err)
	}
	if records[0].SHA256 != javascriptHash(body) {
		t.Fatal("identity body hash changed")
	}
}

// The head parser must not be fooled by other headers.
func TestResponseContentEncoding(t *testing.T) {
	head := "HTTP 200\nContent-Type: application/javascript\nContent-Encoding: GZIP \nX-Other: gzip\n"
	if got := responseContentEncoding(head); got != "gzip" {
		t.Fatalf("encoding = %q, want gzip", got)
	}
	if got := responseContentEncoding("HTTP 200\nContent-Type: text/plain\n"); got != "" {
		t.Fatalf("encoding = %q, want empty", got)
	}
}

// A compressed body above the inline cutoff lives in the blob store, where its
// recorded hash names the WIRE bytes. The pipeline hashes the DECODED source, so
// comparing the two aborted the entire export at the first large compressed
// bundle - the masked "copy response evidence" that killed every js_pipeline
// call on a site whose recaptcha bundle was served gzipped.
func TestJavaScriptExportDecodesSpilledContentEncoding(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	raw := make([]byte, 400_000)
	if _, err := rng.Read(raw); err != nil {
		t.Fatal(err)
	}
	// Base64 of random bytes is text (so the binary sniff keeps it) yet barely
	// compressible, which is what forces the wire body over maxInlineBody.
	body := []byte(base64.StdEncoding.EncodeToString(raw))
	wire := encodeBody(t, "gzip", body)
	if len(wire) <= maxInlineBody {
		t.Fatalf("test setup: %d compressed bytes fit inline, the blob path is not exercised", len(wire))
	}
	tr, _ := openTraffic(t)
	flow := newFlow("cdn.example.com", "GET", "/assets/big-app.js", nil, wire, withRespType("application/javascript"))
	flow.Response.Header.Set("Content-Encoding", "gzip")
	tr.record(flow)

	dir := javascriptProtectedDir(t)
	records, err := tr.ExportJavaScript(context.Background(), 10, dir)
	if err != nil {
		t.Fatalf("a spilled gzip body must export like an inline one: %v", err)
	}
	if len(records) != 1 {
		t.Fatalf("export returned %d records, want 1", len(records))
	}
	exported, err := os.ReadFile(records[0].Path)
	if err != nil {
		t.Fatalf("read exported file: %v", err)
	}
	if !bytes.Equal(exported, body) {
		t.Fatalf("exported %d bytes that are not the decoded source (want %d)", len(exported), len(body))
	}
	if records[0].SHA256 != javascriptHash(body) {
		t.Fatalf("recorded hash is not the decoded body's hash")
	}
}
