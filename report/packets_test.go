package report

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"obsidra/db"
)

func findingNode(t *testing.T, payload string) *db.Node {
	t.Helper()
	if !json.Valid([]byte(payload)) {
		t.Fatalf("invalid finding payload: %s", payload)
	}
	return &db.Node{Kind: "finding", Payload: json.RawMessage(payload)}
}

const idorPayload = `{"vulnclass":"idor","name":"IDOR on user profile","severity":"high",
"summary":"A second user can read another user's profile.","evidence":{"poc":"GET /api/v1/users/2 as user two"}}`

// TestMarkdownRendersCapturedTrafficAsPackets: a finding with bound traffic must
// render that traffic as a request and response a triager can replay, not only
// the model's prose. The head blocks are what the capture store holds.
func TestMarkdownRendersCapturedTrafficAsPackets(t *testing.T) {
	node := findingNode(t, idorPayload)
	node.FindingID = 42
	exchanges := []CapturedExchange{{
		Role:     "proof",
		Note:     "user two reads user one's profile",
		Method:   "GET",
		URL:      "https://app.example.test/api/v1/users/2",
		Status:   200,
		ReqHead:  "GET /api/v1/users/2 HTTP/1.1\r\nHost: app.example.test\r\nCookie: session=user-two\r\n",
		RespHead: "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n",
		ReqLen:   96,
		RespLen:  210,
	}}
	out := Markdown(Input{
		Title:       "Example engagement",
		Goal:        "prove the bug",
		GeneratedAt: time.Unix(0, 0),
		Findings:    []*db.Node{node},
		Evidence:    func(*db.Node) []CapturedExchange { return exchanges },
	})
	for _, want := range []string{
		"GET /api/v1/users/2 HTTP/1.1",
		"Host: app.example.test",
		"Cookie: session=user-two",
		"HTTP/1.1 200 OK",
		"Content-Type: application/json",
		"Captured request",
		"proof",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("report does not contain %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "```text\r\n") {
		t.Fatalf("packet kept raw CRLF bytes inside a fence:\n%s", out)
	}
}

// TestMarkdownWithoutCapturedTrafficKeepsProseOnly: findings filed before
// evidence binding, or evidence-disabled runs, must still render; the report
// says the proof is model-authored rather than inventing a packet.
func TestMarkdownWithoutCapturedTrafficKeepsProseOnly(t *testing.T) {
	node := findingNode(t, idorPayload)
	out := Markdown(Input{
		Title:       "Example engagement",
		GeneratedAt: time.Unix(0, 0),
		Findings:    []*db.Node{node},
	})
	if strings.Contains(out, "HTTP/1.1") {
		t.Fatalf("report invented a packet without bound traffic:\n%s", out)
	}
	if !strings.Contains(out, "GET /api/v1/users/2 as user two") {
		t.Fatalf("model-authored PoC is missing:\n%s", out)
	}
}

// TestMarkdownSynthesizesRequestLineAndHost: a captured head block does not
// always start with the request line (some stores keep headers only), so the
// renderer must reconstruct it from method and URL instead of dropping the
// packet or emitting an unparseable one.
func TestMarkdownSynthesizesRequestLineAndHost(t *testing.T) {
	node := findingNode(t, idorPayload)
	out := Markdown(Input{
		Title:       "Example engagement",
		GeneratedAt: time.Unix(0, 0),
		Findings:    []*db.Node{node},
		Evidence: func(*db.Node) []CapturedExchange {
			return []CapturedExchange{{
				Role:     "verification",
				Method:   "POST",
				URL:      "https://app.example.test/api/v1/users/2/email?notify=1",
				Status:   403,
				ReqHead:  "Content-Type: application/json\r\n",
				RespHead: "HTTP 403 Forbidden\r\nContent-Type: text/plain\r\n",
			}}
		},
	})
	for _, want := range []string{
		"POST /api/v1/users/2/email?notify=1 HTTP/1.1",
		"Host: app.example.test",
		"Content-Type: application/json",
		"HTTP/1.1 403 Forbidden",
		"verification",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("report does not contain %q:\n%s", want, out)
		}
	}
}

// TestMarkdownKeepsExchangeOrder: the proof exchange must come first, in the
// order the finding recorded it, so a reader replays the bug before the
// supporting baseline.
func TestMarkdownKeepsExchangeOrder(t *testing.T) {
	node := findingNode(t, idorPayload)
	out := Markdown(Input{
		Title:       "Example engagement",
		GeneratedAt: time.Unix(0, 0),
		Findings:    []*db.Node{node},
		Evidence: func(*db.Node) []CapturedExchange {
			return []CapturedExchange{
				{Role: "proof", Method: "GET", URL: "https://app.example.test/secret", Status: 200,
					ReqHead:  "GET /secret HTTP/1.1\r\nHost: app.example.test\r\n",
					RespHead: "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"},
				{Role: "baseline", Method: "GET", URL: "https://app.example.test/secret", Status: 403,
					ReqHead:  "GET /secret HTTP/1.1\r\nHost: app.example.test\r\n",
					RespHead: "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\n"},
			}
		},
	})
	if i, j := strings.Index(out, "HTTP/1.1 200"), strings.Index(out, "HTTP/1.1 403"); i < 0 || j < 0 || i > j {
		t.Fatalf("exchanges rendered out of order (proof=%d baseline=%d):\n%s", i, j, out)
	}
}

// TestMarkdownEmbedsCapturedBodies: a packet whose body is missing is not
// replayable. Bound bodies must appear inside the fence exactly as captured.
func TestMarkdownEmbedsCapturedBodies(t *testing.T) {
	node := findingNode(t, idorPayload)
	out := Markdown(Input{
		Title:       "Example engagement",
		GeneratedAt: time.Unix(0, 0),
		Findings:    []*db.Node{node},
		Evidence: func(*db.Node) []CapturedExchange {
			return []CapturedExchange{{
				Role: "proof", Method: "POST", URL: "https://app.example.test/api/v1/users/1/email",
				Status:   200,
				ReqHead:  "POST /api/v1/users/1/email HTTP/1.1\r\nHost: app.example.test\r\nContent-Type: application/json\r\n",
				RespHead: "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n",
				ReqBody:  []byte(`{"email":"attacker@example.test"}`),
				RespBody: []byte(`{"ok":true,"owner":"user-one"}`),
			}}
		},
	})
	for _, want := range []string{`{"email":"attacker@example.test"}`, `{"ok":true,"owner":"user-one"}`} {
		if !strings.Contains(out, want) {
			t.Fatalf("report does not embed body %q:\n%s", want, out)
		}
	}
}

// TestMarkdownMarksBinaryAndTruncatedBodies: an image or a huge body must not
// dump raw bytes into the report, and a cap must be stated, not silent.
func TestMarkdownMarksBinaryAndTruncatedBodies(t *testing.T) {
	node := findingNode(t, idorPayload)
	binary := append([]byte{0x89, 'P', 'N', 'G', 0x00, 0x01}, []byte("rest")...)
	out := Markdown(Input{
		Title:       "Example engagement",
		GeneratedAt: time.Unix(0, 0),
		Findings:    []*db.Node{node},
		Evidence: func(*db.Node) []CapturedExchange {
			return []CapturedExchange{{
				Role: "proof", Method: "GET", URL: "https://app.example.test/avatar.png", Status: 200,
				ReqHead:  "GET /avatar.png HTTP/1.1\r\nHost: app.example.test\r\n",
				RespHead: "HTTP/1.1 200 OK\r\nContent-Type: image/png\r\n",
				RespBody: binary, RespBodyTruncated: true,
			}}
		},
	})
	if strings.Contains(out, "rest") {
		t.Fatalf("binary body leaked into the report:\n%s", out)
	}
	if !strings.Contains(out, "binary") || !strings.Contains(out, "truncated") {
		t.Fatalf("report does not explain the omitted body:\n%s", out)
	}
}
