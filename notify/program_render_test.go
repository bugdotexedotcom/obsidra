package notify

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"mime"
	"net/http"
	"net/http/httptest"
	"regexp"
	"sort"
	"strings"
	"testing"
	"unicode/utf8"
)

// This file covers how program alerts come out of every channel. Program items reuse the
// finding renderers, so the failure to guard against is a program alert that reads like a
// finding: an empty "Type" line, a "Summary" label over an asset list, a "finding" digest
// header, a bracketed empty severity badge.

const (
	testDetailURL  = "https://obsidra.example/function/programs/detail?id=12"
	testProgramURL = "https://hackenproof.com/programs/lachain"
)

func criticalAlert() Item {
	snap := lachain(3,
		ProgramAsset{Type: "Web", Identifier: "app.example.com", Severity: "critical", Bounty: true},
		ProgramAsset{Type: "Smart Contract", Identifier: "0xabc", Severity: "high"},
		ProgramAsset{Type: "Web", Identifier: "b.example.com"},
	)
	snap.Severity = "critical"
	return ProgramItem(snap, testDetailURL)
}

func unratedNewProgram(detailURL string) Item {
	return ProgramItem(Snapshot{
		Kind:        EventProgramNew,
		ProgramID:   40,
		Platform:    PlatformHackerOne,
		ProgramName: "Acme",
		ProgramURL:  "https://hackerone.com/acme",
		Bounty:      true,
	}, detailURL)
}

func reopenedAlert() Item {
	return ProgramItem(Snapshot{
		Kind:        EventProgramReopened,
		ProgramID:   41,
		Platform:    PlatformHackerOne,
		ProgramName: "Globex",
		Severity:    "high",
		AssetsAdded: 1,
		ProgramAssets: []ProgramAsset{
			{Type: "Web", Identifier: "g.example.com", Severity: "high", Bounty: true},
		},
	}, "https://obsidra.example/function/programs/detail?id=41")
}

func plainFinding() Item {
	return Item{FindingID: 9, Name: "SQL injection", VulnClass: "SQL injection", Severity: "high",
		Summary: "id is not filtered", Assets: []string{"shop.example.com"}}
}

// ---- digest header nouns ----

func TestDigestHeaderNounFollowsContent(t *testing.T) {
	programs := Message{Batch: true, WindowMinutes: 30, Items: []Item{criticalAlert(), unratedNewProgram(""), reopenedAlert()}}
	mixed := Message{Batch: true, WindowMinutes: 30, Items: []Item{criticalAlert(), plainFinding(), reopenedAlert()}}
	cases := []struct {
		name  string
		m     Message
		noun  string
		title string
	}{
		{"findings only", batchMsg(3), "findings", "Finding digest · 3 items"},
		{"program alerts only", programs, "program alerts", "Program alert digest · 3 items"},
		{"mixed", mixed, "alerts", "Alert digest · 3 items"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := markdownTitle(tc.m); got != tc.title {
				t.Errorf("digest title: want %q, got %q", tc.title, got)
			}
			want := fmt.Sprintf("3 new %s in the last 30 minutes", tc.noun)
			if got := markdownBatchIntro(tc.m, tc.m.Items, 3); !strings.HasPrefix(got, "**"+want+"**") {
				t.Errorf("markdown intro: want prefix %q, got %q", "**"+want+"**", got)
			}
			if got, _ := telegramHTML(tc.m); !strings.HasPrefix(got, "<b>"+want+"</b>") {
				t.Errorf("telegram header: want prefix %q, got %.120q", "<b>"+want+"</b>", got)
			}
			if got := htmlBatchIntro(tc.m); !strings.Contains(got, ">"+want+"</h2>") {
				t.Errorf("email header: want %q inside the h2, got %q", want, got)
			}

			noWindow := tc.m
			noWindow.WindowMinutes = 0
			want = fmt.Sprintf("3 new %s", tc.noun)
			if got := markdownBatchIntro(noWindow, noWindow.Items, 3); !strings.HasPrefix(got, "**"+want+"**") {
				t.Errorf("markdown intro without a window: want prefix %q, got %q", "**"+want+"**", got)
			}
			if got, _ := telegramHTML(noWindow); !strings.HasPrefix(got, "<b>"+want+"</b>") {
				t.Errorf("telegram header without a window: want prefix %q, got %.120q", "<b>"+want+"</b>", got)
			}
			if got := htmlBatchIntro(noWindow); !strings.Contains(got, ">"+want+"</h2>") {
				t.Errorf("email header without a window: want %q inside the h2, got %q", want, got)
			}
		})
	}
}

// The findings-only digest is what every deployed channel prints today; pin the exact bytes so
// the noun work cannot change it.
func TestDigestHeaderForFindingsIsByteIdentical(t *testing.T) {
	m := batchMsg(3)
	if got, want := markdownBatchIntro(m, m.Items, 3), "**3 new findings in the last 30 minutes**\n🟡 Medium 3\n\n"; got != want {
		t.Errorf("markdown intro changed:\nwant %q\ngot  %q", want, got)
	}
	if got, want := htmlBatchIntro(m),
		`<h2 style="font-size:16px;margin:0 0 4px;">3 new findings in the last 30 minutes</h2>`+
			`<p style="margin:0 0 12px;"><span style="color:#d4b106;font-weight:600;">🟡 Medium 3</span></p>`; got != want {
		t.Errorf("email intro changed:\nwant %q\ngot  %q", want, got)
	}
	if got, want := telegramBatchTitle(m, m.Items, 3), "3 new findings in the last 30 minutes"; got != want {
		t.Errorf("telegram title changed: want %q, got %q", want, got)
	}
	if got, want := markdownTitle(Message{Batch: true, Items: m.Items}), "Finding digest · 3 items"; got != want {
		t.Errorf("digest title changed: want %q, got %q", want, got)
	}
}

// ---- how each renderer lays out one program alert ----

func TestMarkdownProgramItemLayout(t *testing.T) {
	it := criticalAlert()
	it.ProgramURL = testProgramURL
	var b strings.Builder
	writeItem(&b, it, "", true)
	want := "**🔴 Critical · 3 new assets in Lachain \\(HackenProof\\)**\n" +
		"Web app.example.com critical, bounty eligible\n" +
		"Smart Contract 0xabc high\n" +
		"Web b.example.com\n" +
		"[View details](" + testDetailURL + ")\n" +
		"[View on HackenProof](" + testProgramURL + ")\n"
	if got := b.String(); got != want {
		t.Errorf("single layout\nwant:\n%s\ngot:\n%s", want, got)
	}

	// In a digest the alert is one headline line: the asset list would swamp the message
	// limits of the byte-limited channels.
	b.Reset()
	writeItem(&b, it, "2. ", false)
	if got, want := b.String(), "2. **🔴 Critical · 3 new assets in Lachain \\(HackenProof\\)**\n"; got != want {
		t.Errorf("digest line\nwant %q\ngot  %q", want, got)
	}

	// An unrated alert has no badge and no separator where the badge would be.
	b.Reset()
	writeItem(&b, unratedNewProgram(""), "", true)
	want = "**New program: Acme \\(HackerOne\\)**\n" +
		"Pays bounties\n" +
		"[View on HackerOne](https://hackerone.com/acme)\n"
	if got := b.String(); got != want {
		t.Errorf("unrated layout\nwant:\n%s\ngot:\n%s", want, got)
	}
}

func TestMarkdownProgramItemEscapesUntrustedText(t *testing.T) {
	snap := lachain(1, ProgramAsset{Type: "Web", Identifier: "*.evil_host.com", Severity: "high"})
	snap.ProgramName = "Acme [click](http://attacker.tld)"
	var b strings.Builder
	writeItem(&b, ProgramItem(snap, ""), "", true)
	got := b.String()
	if strings.Contains(got, "[click](http://attacker.tld)") {
		t.Errorf("a program name became a clickable link:\n%s", got)
	}
	if !strings.Contains(got, `\[click\]\(http://attacker.tld\)`) {
		t.Errorf("expected the escaped program name:\n%s", got)
	}
	if !strings.Contains(got, `\*.evil\_host.com`) {
		t.Errorf("expected the escaped asset identifier:\n%s", got)
	}
}

func TestFeishuProgramItemLayout(t *testing.T) {
	it := criticalAlert()
	it.ProgramURL = testProgramURL
	want := "**🔴 Critical · 3 new assets in Lachain \\(HackenProof\\)**\n" +
		"Web app.example.com critical, bounty eligible\n" +
		"Smart Contract 0xabc high\n" +
		"Web b.example.com\n" +
		"[View on HackenProof](" + testProgramURL + ")"
	if got := feishuItemLines(it); got != want {
		t.Errorf("feishu single\nwant:\n%s\ngot:\n%s", want, got)
	}
	if got, want := feishuBatchLine(it, 2), "**2. 🔴 Critical · 3 new assets in Lachain \\(HackenProof\\)**"; got != want {
		t.Errorf("feishu digest line\nwant %q\ngot  %q", want, got)
	}
	if got, want := feishuBatchLine(unratedNewProgram(""), 1), "**1. New program: Acme \\(HackerOne\\)**"; got != want {
		t.Errorf("feishu unrated digest line\nwant %q\ngot  %q", want, got)
	}
	card, kept := feishuCard(Message{Items: []Item{it}})
	if kept != 1 {
		t.Fatalf("kept=%d", kept)
	}
	header := card["header"].(map[string]any)
	if header["template"] != "red" {
		t.Errorf("a critical alert should use the red header, got %v", header["template"])
	}
	if card2, _ := feishuCard(Message{Items: []Item{unratedNewProgram("")}}); card2["header"].(map[string]any)["template"] != "grey" {
		t.Error("an unrated alert should use the neutral grey header")
	}
}

func TestTelegramProgramItemLayout(t *testing.T) {
	it := criticalAlert()
	it.ProgramURL = testProgramURL
	got, kept := telegramHTML(Message{Items: []Item{it}})
	want := "<b>[🔴 Critical] 3 new assets in Lachain (HackenProof)</b>\n" +
		"\nWeb app.example.com critical, bounty eligible" +
		"\nSmart Contract 0xabc high" +
		"\nWeb b.example.com" +
		"\n\n<a href=\"" + testDetailURL + "\">View details</a>" +
		"\n<a href=\"" + testProgramURL + "\">View on HackenProof</a>"
	if got != want || kept != 1 {
		t.Errorf("telegram single (kept=%d)\nwant:\n%s\ngot:\n%s", kept, want, got)
	}

	// Without a back-link the platform page leads the links.
	got, _ = telegramHTML(Message{Items: []Item{unratedNewProgram("")}})
	want = "<b>New program: Acme (HackerOne)</b>\n" +
		"\nPays bounties" +
		"\n\n<a href=\"https://hackerone.com/acme\">View on HackerOne</a>"
	if got != want {
		t.Errorf("telegram unrated\nwant:\n%s\ngot:\n%s", want, got)
	}

	if got, want := telegramBatchLine(it, 3), "3. 🔴 Critical · 3 new assets in Lachain (HackenProof)"; got != want {
		t.Errorf("telegram digest line\nwant %q\ngot  %q", want, got)
	}
	if got, want := telegramBatchLine(unratedNewProgram(""), 1), "1. New program: Acme (HackerOne)"; got != want {
		t.Errorf("telegram unrated digest line\nwant %q\ngot  %q", want, got)
	}
}

func TestHTMLProgramItemLayout(t *testing.T) {
	it := criticalAlert()
	it.ProgramURL = testProgramURL
	want := `<div style="border-left:4px solid #d32029;padding:8px 0 8px 12px;margin-bottom:12px;">` +
		`<div style="font-weight:600;">🔴 Critical &middot; 3 new assets in Lachain (HackenProof)</div>` +
		`<div>Web app.example.com critical, bounty eligible</div>` +
		`<div>Smart Contract 0xabc high</div>` +
		`<div>Web b.example.com</div>` +
		`<div style="margin-top:6px;"><a href="` + testDetailURL + `" style="color:#1677ff;">View details</a></div>` +
		`<div style="margin-top:6px;"><a href="` + testProgramURL + `" style="color:#1677ff;">View on HackenProof</a></div>` +
		`</div>`
	if got := htmlItem(it, true); got != want {
		t.Errorf("email single\nwant:\n%s\ngot:\n%s", want, got)
	}

	digest := `<div style="border-left:3px solid #d32029;padding:4px 0 4px 10px;margin-bottom:8px;">` +
		`<div style="font-weight:600;">🔴 Critical &middot; 3 new assets in Lachain (HackenProof)</div></div>`
	if got := htmlItem(it, false); got != digest {
		t.Errorf("email digest row\nwant:\n%s\ngot:\n%s", digest, got)
	}
	unrated := htmlItem(unratedNewProgram(""), false)
	if !strings.Contains(unrated, `<div style="font-weight:600;">New program: Acme (HackerOne)</div>`) || !strings.Contains(unrated, "#8c8c8c") {
		t.Errorf("an unrated alert should show no badge and the neutral bar: %s", unrated)
	}
}

func TestProgramItemEscapesUntrustedTextInHTMLChannels(t *testing.T) {
	snap := lachain(1, ProgramAsset{Type: "Web", Identifier: "<img src=x onerror=alert(1)>", Severity: "high"})
	snap.ProgramName = "Acme <script>alert(1)</script> & co"
	it := ProgramItem(snap, "")

	tg, _ := telegramHTML(Message{Items: []Item{it}})
	mail := htmlItem(it, true)
	for name, out := range map[string]string{"telegram": tg, "email": mail} {
		for _, raw := range []string{"<script>", "<img "} {
			if strings.Contains(out, raw) {
				t.Errorf("%s emitted unescaped %q:\n%s", name, raw, out)
			}
		}
		for _, want := range []string{"&lt;script&gt;", "&lt;img src=x onerror=alert(1)&gt;", "&amp; co"} {
			if !strings.Contains(out, want) {
				t.Errorf("%s is missing the escaped form %q:\n%s", name, want, out)
			}
		}
	}
}

func TestProgramPlatformLinkRejectsUnsafeURLs(t *testing.T) {
	for _, bad := range []string{
		"javascript:alert(1)",
		"ftp://hackerone.com/acme",
		"https://hackerone.com/acme)[click](http://attacker.tld",
		"https://hackerone.com/acme more",
		`https://hackerone.com/acme"onmouseover="x`,
		"https://hackerone.com/<b>",
		"https:///no-host",
		"//hackerone.com/acme",
		"not a url",
	} {
		it := unratedNewProgram("")
		it.ProgramURL = bad
		var b strings.Builder
		writeItem(&b, it, "", true)
		tg, _ := telegramHTML(Message{Items: []Item{it}})
		mail := htmlItem(it, true)
		for name, out := range map[string]string{"markdown": b.String(), "telegram": tg, "email": mail} {
			if strings.Contains(out, "View on") {
				t.Errorf("%s rendered a platform link for the unsafe URL %q:\n%s", name, bad, out)
			}
		}
	}
	it := unratedNewProgram("")
	it.ProgramURL = "https://hackerone.com/acme?a=1&b=2"
	if tg, _ := telegramHTML(Message{Items: []Item{it}}); !strings.Contains(tg, `href="https://hackerone.com/acme?a=1&amp;b=2"`) {
		t.Errorf("a normal URL must stay linked with its ampersand escaped: %s", tg)
	}
}

func TestProgramDigestPacksWithinChannelLimits(t *testing.T) {
	m := Message{Batch: true, WindowMinutes: 30, HomeURL: "https://obsidra.example"}
	for i := 0; i < 200; i++ {
		m.Items = append(m.Items, ProgramItem(Snapshot{
			Kind: EventProgramAssetsAdded, ProgramID: int64(i + 1), Platform: PlatformHackerOne,
			ProgramName: fmt.Sprintf("Program number %d", i+1), AssetsAdded: 4, Severity: "high",
		}, ""))
	}
	body, kept := markdownBody(m, weComMarkdownLimit)
	if len(body) > weComMarkdownLimit || kept <= 0 || kept >= len(m.Items) {
		t.Fatalf("wecom pack: %d bytes, kept %d of %d", len(body), kept, len(m.Items))
	}
	if !strings.Contains(body, "the remaining") || strings.Contains(strings.ToLower(body), "finding") {
		t.Errorf("wecom digest header is wrong:\n%.300s", body)
	}
	text, kept := telegramHTML(m)
	if n := utf8.RuneCountInString(text); n > telegramTextLimit || kept <= 0 || kept >= len(m.Items) {
		t.Fatalf("telegram pack: %d characters, kept %d of %d", n, kept, len(m.Items))
	}
}

// ---- webhook payloads ----

func TestWebhookDefaultTemplateProgramShape(t *testing.T) {
	it := criticalAlert()
	it.ProgramURL = testProgramURL
	received := make(chan []map[string]any, 1)
	srv := capturePost(t, `{"ok":true}`, func(t *testing.T, body map[string]any, _ *http.Request) {
		var got []map[string]any
		for _, raw := range body["items"].([]any) {
			got = append(got, raw.(map[string]any))
		}
		received <- got
	})
	m := Message{Items: []Item{it, plainFinding()}, Batch: true}
	if n, err := (webhookChannel{}).Send(context.Background(), map[string]any{"url": srv.URL}, m); err != nil || n != 2 {
		t.Fatalf("delivery: n=%d err=%v", n, err)
	}
	items := <-received
	if len(items) != 2 {
		t.Fatalf("want 2 items, got %d", len(items))
	}

	keys := func(m map[string]any) string {
		var ks []string
		for k := range m {
			ks = append(ks, k)
		}
		sort.Strings(ks)
		return strings.Join(ks, ",")
	}
	// A program alert has no finding id, class or asset list, so none of those keys appear.
	if got, want := keys(items[0]), "detail_url,kind,name,platform,program,program_url,severity,summary"; got != want {
		t.Errorf("program item keys: want %s, got %s", want, got)
	}
	if items[0]["kind"] != EventProgramAssetsAdded || items[0]["program"] != "Lachain" || items[0]["platform"] != PlatformHackenProof ||
		items[0]["program_url"] != testProgramURL || items[0]["detail_url"] != testDetailURL || items[0]["severity"] != "critical" {
		t.Errorf("program item values: %v", items[0])
	}
	if items[0]["name"] != "3 new assets in Lachain (HackenProof)" ||
		!strings.HasPrefix(items[0]["summary"].(string), "Web  app.example.com  critical, bounty eligible\n") {
		t.Errorf("program item text: %v", items[0])
	}
	// The finding object keeps exactly the shape consumers already parse.
	if got, want := keys(items[1]), "assets,detail_url,finding_id,name,severity,summary,vulnclass"; got != want {
		t.Errorf("finding item keys changed: want %s, got %s", want, got)
	}
}

func TestWebhookTemplateExposesProgramFields(t *testing.T) {
	m := Message{Items: []Item{criticalAlert()}}
	tpl := `{"k":{{json (index .Items 0).Kind}},"p":{{json (index .Items 0).Program}},"pl":{{json (index .Items 0).Platform}},"u":{{json (index .Items 0).ProgramURL}}}`
	out, err := renderWebhookBody(tpl, m)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]string
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("not json: %v\n%s", err, out)
	}
	if got["k"] != EventProgramAssetsAdded || got["p"] != "Lachain" || got["pl"] != PlatformHackenProof || got["u"] != "https://hackenproof.com/programs/lachain" {
		t.Errorf("template fields: %v", got)
	}
}

// ---- every channel ----

type receiver struct {
	raw  string // the request body as the channel sent it
	text string // every human-visible string in it, one per line
}

var tagRe = regexp.MustCompile(`<[^>]*>`)

func jsonStrings(t *testing.T, raw []byte) string {
	t.Helper()
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("request body is not JSON: %v\n%s", err, raw)
	}
	var out []string
	var walk func(any)
	walk = func(v any) {
		switch x := v.(type) {
		case string:
			out = append(out, x)
		case []any:
			for _, e := range x {
				walk(e)
			}
		case map[string]any:
			keys := make([]string, 0, len(x))
			for k := range x {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				walk(x[k])
			}
		}
	}
	walk(v)
	return strings.Join(out, "\n")
}

func decodeEmail(t *testing.T, data string) receiver {
	t.Helper()
	parts := strings.SplitN(data, "\r\n\r\n", 2)
	if len(parts) != 2 {
		t.Fatalf("email has no body:\n%s", data)
	}
	subject, err := new(mime.WordDecoder).DecodeHeader(mustExtractHeader(t, data, "Subject"))
	if err != nil {
		t.Fatal(err)
	}
	body, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(strings.TrimSpace(parts[1]), "\r\n", ""))
	if err != nil {
		t.Fatal(err)
	}
	visible := html.UnescapeString(tagRe.ReplaceAllString(strings.ReplaceAll(string(body), "</div>", "</div>\n"), ""))
	return receiver{raw: subject + "\n" + string(body), text: subject + "\n" + visible}
}

// deliver runs one message through the channel's real Send and returns what the receiving end
// saw. A channel kind without a receiver here fails the test, so a new channel cannot ship
// without being checked against program alerts.
func deliver(t *testing.T, kind string, m Message) receiver {
	t.Helper()
	ch, ok := Get(kind)
	if !ok {
		t.Fatalf("channel %q is not registered", kind)
	}
	if kind == KindEmail {
		smtp := newFakeSMTP(t)
		kept, err := ch.Send(context.Background(), emailCfg(t, smtp, nil), m)
		if err != nil || kept != len(m.Items) {
			t.Fatalf("email send: kept=%d err=%v", kept, err)
		}
		return decodeEmail(t, smtp.body())
	}
	got := make(chan []byte, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		got <- raw
		// One reply that every JSON channel reads as success.
		_, _ = io.WriteString(w, `{"errcode":0,"code":0,"ok":true}`)
	}))
	t.Cleanup(srv.Close)
	var cfg map[string]any
	switch kind {
	case KindDingTalk, KindFeishu, KindWeCom:
		cfg = map[string]any{"webhook": srv.URL}
	case KindWebhook:
		cfg = map[string]any{"url": srv.URL}
	case KindTelegram:
		cfg = map[string]any{"bot_token": "tok", "chat_id": "1", "base_url": srv.URL}
	default:
		t.Fatalf("channel %q has no receiver in the program alert test: add one so it is covered", kind)
	}
	kept, err := ch.Send(context.Background(), cfg, m)
	if err != nil || kept != len(m.Items) {
		t.Fatalf("%s send: kept=%d err=%v", kind, kept, err)
	}
	raw := <-got
	return receiver{raw: string(raw), text: jsonStrings(t, raw)}
}

func TestEveryChannelRendersProgramAlerts(t *testing.T) {
	labelRe := regexp.MustCompile(`(?i)(\*\*type\*\*|<b>type</b>|\btype:|\*\*summary\*\*|<b>summary</b>|\bsummary:|\*\*assets\*\*|<b>assets</b>|\bassets:)`)
	single := func(it Item) Message { return Message{Items: []Item{it}, HomeURL: "https://obsidra.example"} }
	cases := []struct {
		name    string
		m       Message
		once    []string // identifiers that must appear exactly once
		unrated bool     // single message with no severity: no badge anywhere
		links   []string // URLs that must appear
		noLinks []string // text that must not appear
	}{
		{
			name:  "single critical assets alert",
			m:     single(criticalAlert()),
			once:  []string{"app.example.com", "0xabc", "b.example.com"},
			links: []string{testDetailURL},
		},
		{
			name:    "single unrated new program without a back-link",
			m:       single(unratedNewProgram("")),
			unrated: true,
			links:   []string{"https://hackerone.com/acme"},
			noLinks: []string{"View details"},
		},
		{
			name:  "single reopened program",
			m:     single(reopenedAlert()),
			once:  []string{"g.example.com"},
			links: []string{"https://obsidra.example/function/programs/detail?id=41"},
		},
		{
			name: "digest of program alerts",
			m:    Message{Batch: true, WindowMinutes: 30, HomeURL: "https://obsidra.example", Items: []Item{criticalAlert(), unratedNewProgram(""), reopenedAlert()}},
		},
		{
			name: "digest mixing a finding with program alerts",
			m:    Message{Batch: true, WindowMinutes: 30, HomeURL: "https://obsidra.example", Items: []Item{plainFinding(), criticalAlert(), reopenedAlert()}},
		},
	}
	for _, kind := range Kinds() {
		for _, tc := range cases {
			t.Run(kind+"/"+tc.name, func(t *testing.T) {
				got := deliver(t, kind, tc.m)
				// Markdown channels escape punctuation; compare on the readable form.
				plain := strings.ReplaceAll(got.text, "\\", "")
				lower := strings.ToLower(plain + "\n" + got.raw)

				// The message must never talk about findings, nor fall back to the finding
				// placeholders, unless a real finding is part of it.
				if !strings.Contains(tc.name, "mixing a finding") {
					for _, banned := range []string{"finding", "(untitled", "vulnerab"} {
						if strings.Contains(lower, banned) {
							t.Errorf("program alert mentions %q:\n%s", banned, got.text)
						}
					}
				} else if strings.Contains(strings.ToLower(plain), "findings") {
					t.Errorf("a mixed digest must not call itself a list of findings:\n%s", got.text)
				}
				if labelRe.MatchString(got.text) {
					t.Errorf("program alert printed a finding-style label:\n%s", got.text)
				}
				if strings.Contains(plain, "[]") || strings.Contains(lower, "unknown") {
					t.Errorf("empty severity leaked into the message:\n%s", got.text)
				}
				if tc.unrated && strings.Contains(plain, " · ") {
					t.Errorf("an unrated alert printed a badge separator:\n%s", got.text)
				}

				for _, it := range tc.m.Items {
					if it.IsProgram() && !strings.Contains(plain, it.Name) {
						t.Errorf("headline %q is missing:\n%s", it.Name, got.text)
					}
				}
				for _, id := range tc.once {
					if n := strings.Count(plain, id); n != 1 {
						t.Errorf("%q appears %d times, want once (no duplicated asset lines):\n%s", id, n, got.text)
					}
				}
				for _, link := range tc.links {
					if !strings.Contains(got.raw, link) && !strings.Contains(plain, link) {
						t.Errorf("link %q is missing:\n%s", link, got.raw)
					}
				}
				for _, absent := range tc.noLinks {
					if strings.Contains(plain, absent) {
						t.Errorf("%q must not appear:\n%s", absent, got.text)
					}
				}
				if strings.Contains(got.raw, "/function/findings/detail") {
					t.Errorf("a finding link was built for a program alert:\n%s", got.raw)
				}
				if tc.m.Batch {
					wantNoun := "program alert"
					if strings.Contains(tc.name, "mixing a finding") {
						wantNoun = "alert"
					}
					if !strings.Contains(strings.ToLower(plain), wantNoun) {
						t.Errorf("the digest header should say %q:\n%s", wantNoun, got.text)
					}
				}
			})
		}
	}
}

// badgeArtefactRe matches what an empty severity badge leaves behind: empty brackets, or a
// separator dot opening a line.
var badgeArtefactRe = regexp.MustCompile(`(?m)\[\]|^(\d+\.\s+)?(\*\*)?\s*·`)

// Unrated alerts must also come out clean when they are the only thing in a digest.
func TestUnratedProgramDigestHasNoBadgeAnywhere(t *testing.T) {
	m := Message{Batch: true, WindowMinutes: 30, Items: []Item{unratedNewProgram(""), unratedNewProgram("")}}
	for _, kind := range Kinds() {
		got := deliver(t, kind, m)
		if loc := badgeArtefactRe.FindString(got.text); loc != "" {
			t.Errorf("%s: unrated digest shows a badge artefact %q:\n%s", kind, loc, got.text)
		}
	}
}
