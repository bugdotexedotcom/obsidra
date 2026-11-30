package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"obsidra/db"
	"obsidra/notify"
)

// These cases cover bounty program alerts in the delivery engine: rendering without a
// database or a finding, the program detail link, and the full path from event to chat
// message for a channel that opted in.

func lachainSnapshot() notify.Snapshot {
	return notify.Snapshot{
		Kind:          notify.EventProgramAssetsAdded,
		ProgramID:     12,
		Platform:      notify.PlatformHackenProof,
		ProgramName:   "Lachain",
		ProgramHandle: "lachain",
		ProgramURL:    "https://hackenproof.com/programs/lachain",
		Bounty:        true,
		Severity:      "critical",
		AssetsAdded:   2,
		ProgramAssets: []notify.ProgramAsset{
			{Type: "Web", Identifier: "app.example.com", Severity: "critical", Bounty: true},
			{Type: "Web", Identifier: "api.example.com", Severity: "high"},
		},
	}
}

func snapshotDelivery(t *testing.T, id int64, snap notify.Snapshot) *db.NotificationDelivery {
	t.Helper()
	raw, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	return &db.NotificationDelivery{ID: id, EventKind: snap.Kind, FindingID: snap.FindingID, Snapshot: raw}
}

func TestNotifierItemForProgramAlertNeedsNoLookup(t *testing.T) {
	// A Notifier with no database: resolving asset names for a program alert would panic.
	n := &Notifier{}
	item, err := n.itemFor(context.Background(), lachainSnapshot(), "https://obsidra.example")
	if err != nil {
		t.Fatal(err)
	}
	if !item.IsProgram() || item.Kind != notify.EventProgramAssetsAdded {
		t.Fatalf("not a program item: %+v", item)
	}
	if want := "https://obsidra.example/function/programs/detail?id=12"; item.DetailURL != want {
		t.Errorf("detail link: want %q, got %q", want, item.DetailURL)
	}
	if item.Name != "2 new assets in Lachain (HackenProof)" || item.Severity != "critical" {
		t.Errorf("headline/severity: %q %q", item.Name, item.Severity)
	}
	if item.FindingID != 0 || len(item.Assets) != 0 || item.VulnClass != "" {
		t.Errorf("a program item must carry no finding fields: %+v", item)
	}
	if !strings.Contains(item.Summary, "Web  app.example.com  critical, bounty eligible") {
		t.Errorf("summary: %q", item.Summary)
	}
}

func TestNotifierProgramLinkNeedsBaseURL(t *testing.T) {
	n := &Notifier{}
	item, err := n.itemFor(context.Background(), lachainSnapshot(), "")
	if err != nil || item.DetailURL != "" {
		t.Errorf("no public base url must mean no link: %q (%v)", item.DetailURL, err)
	}
	for _, kind := range []string{notify.EventProgramNew, notify.EventProgramReopened} {
		snap := lachainSnapshot()
		snap.Kind = kind
		item, err := n.itemFor(context.Background(), snap, "https://obsidra.example")
		if err != nil || item.DetailURL != "https://obsidra.example/function/programs/detail?id=12" {
			t.Errorf("%s: link %q (%v)", kind, item.DetailURL, err)
		}
	}
}

func TestNotifierRenderSingleProgramDelivery(t *testing.T) {
	n := &Notifier{}
	dl := snapshotDelivery(t, 5, lachainSnapshot())
	msg, err := n.renderSingle(context.Background(), dl, "https://obsidra.example")
	if err != nil {
		t.Fatal(err)
	}
	if len(msg.Items) != 1 || msg.Batch || msg.HomeURL != "https://obsidra.example" {
		t.Fatalf("message shape: %+v", msg)
	}
	if it := msg.Items[0]; !it.IsProgram() || it.DetailURL != "https://obsidra.example/function/programs/detail?id=12" {
		t.Errorf("item: %+v", it)
	}
}

func TestNotifierRenderBatchMixesFindingsAndProgramAlerts(t *testing.T) {
	// The finding has no anchored assets, so its name lookup returns before touching the
	// database and the whole batch renders without one.
	n := &Notifier{}
	finding := notify.Snapshot{Kind: notify.EventFindingCreated, FindingID: 9, Name: "SQL injection", Severity: "high"}
	broken := &db.NotificationDelivery{ID: 7, EventKind: notify.EventProgramNew, Snapshot: []byte("{not json")}
	deliveries := []*db.NotificationDelivery{
		snapshotDelivery(t, 6, finding),
		broken,
		snapshotDelivery(t, 8, lachainSnapshot()),
	}
	msg, included, err := n.renderBatch(context.Background(), deliveries, "https://obsidra.example", 30)
	if err != nil {
		t.Fatal(err)
	}
	if !msg.Batch || len(msg.Items) != 2 || len(included) != 2 {
		t.Fatalf("the unparseable snapshot must be skipped: items=%d included=%d", len(msg.Items), len(included))
	}
	// included[i] corresponds to msg.Items[i]; send relies on it to mark the right rows.
	if included[0].ID != 6 || included[1].ID != 8 {
		t.Errorf("included order: %d, %d", included[0].ID, included[1].ID)
	}
	if got := msg.Items[0].DetailURL; got != "https://obsidra.example/function/findings/detail?id=9" {
		t.Errorf("finding link: %q", got)
	}
	if got := msg.Items[1].DetailURL; got != "https://obsidra.example/function/programs/detail?id=12" {
		t.Errorf("program link: %q", got)
	}
	if msg.Items[0].IsProgram() || !msg.Items[1].IsProgram() {
		t.Error("kind was lost when mixing findings and program alerts")
	}
}

func TestNotifyDeliveryDTOForProgramEvents(t *testing.T) {
	asMap := func(dl *db.NotificationDelivery) map[string]any {
		raw, err := json.Marshal(toNotifyDeliveryDTO(dl))
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatal(err)
		}
		return m
	}

	got := asMap(snapshotDelivery(t, 1, lachainSnapshot()))
	if got["title"] != "2 new assets in Lachain (HackenProof)" {
		t.Errorf("a program event must show its headline, got title %q", got["title"])
	}
	if got["program_id"] != float64(12) || got["platform"] != notify.PlatformHackenProof {
		t.Errorf("program link data: program_id=%v platform=%v", got["program_id"], got["platform"])
	}
	if got["severity"] != "critical" || got["event_kind"] != notify.EventProgramAssetsAdded || got["finding_id"] != "0" {
		t.Errorf("row: %v", got)
	}

	// The event row, not the snapshot copy, decides the kind: a snapshot written without one
	// still gets its headline.
	bare := lachainSnapshot()
	bare.Kind = ""
	dl := snapshotDelivery(t, 2, bare)
	dl.EventKind = notify.EventProgramNew
	if got := asMap(dl); got["title"] != "New program: Lachain (HackenProof)" {
		t.Errorf("title from the event kind: %q", got["title"])
	}

	// A snapshot that cannot be parsed still lists, with the headline the kind implies.
	broken := &db.NotificationDelivery{ID: 3, EventKind: notify.EventProgramReopened, Snapshot: []byte("{not json")}
	if got := asMap(broken); got["title"] != "Program reopened: unnamed program" {
		t.Errorf("unparseable snapshot title: %q", got["title"])
	}

	// Findings keep their shape and gain no program keys.
	finding := asMap(snapshotDelivery(t, 4, notify.Snapshot{Kind: notify.EventFindingCreated, FindingID: 9, Name: "SQL injection", Severity: "high"}))
	if finding["title"] != "SQL injection" || finding["finding_id"] != "9" {
		t.Errorf("finding row changed: %v", finding)
	}
	for _, key := range []string{"program_id", "platform"} {
		if _, ok := finding[key]; ok {
			t.Errorf("a finding row must not carry %q", key)
		}
	}
	byClass := asMap(snapshotDelivery(t, 5, notify.Snapshot{Kind: notify.EventFindingCreated, FindingID: 10, VulnClass: "XSS"}))
	if byClass["title"] != "XSS" {
		t.Errorf("the vulnerability class is still the fallback title, got %q", byClass["title"])
	}
}

func TestNotifyChannelAPIValidatesProgramFilter(t *testing.T) {
	f := newNotifyFixture(t)
	hook := newFakeWebhook(t)
	body := func(filter map[string]any) string {
		raw, _ := json.Marshal(map[string]any{
			"name": "program filter", "kind": notify.KindDingTalk,
			"config": map[string]any{"webhook": hook.URL}, "filter": filter,
		})
		return string(raw)
	}

	r := f.request("POST", "/api/notify/channels", body(map[string]any{"on_program_events": true, "program_platforms": []string{"hackerone", "intigriti"}}))
	if r.Code != 400 || !strings.Contains(r.Body.String(), "intigriti") {
		t.Fatalf("an unknown platform must be rejected naming the value, got %d: %s", r.Code, r.Body)
	}

	id := f.createChannel(t, map[string]any{
		"name": "program alerts", "kind": notify.KindDingTalk, "config": map[string]any{"webhook": hook.URL},
		"filter": map[string]any{"on_program_events": true, "program_platforms": []string{"hackenproof"}, "program_bounty_only": true},
	})
	// The same validation guards the update path.
	r = f.request("PATCH", fmt.Sprintf("/api/notify/channels/%d", id), `{"filter":{"program_platforms":["nope"]}}`)
	if r.Code != 400 || !strings.Contains(r.Body.String(), "nope") {
		t.Fatalf("update with an unknown platform: %d %s", r.Code, r.Body)
	}

	r = f.request("GET", "/api/notify/channels", "")
	var list struct {
		Channels []struct {
			ID     int64         `json:"id"`
			Filter notify.Filter `json:"filter"`
		} `json:"channels"`
	}
	if err := json.Unmarshal(r.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	for _, ch := range list.Channels {
		if ch.ID != id {
			continue
		}
		if !ch.Filter.OnProgramEvents || !ch.Filter.ProgramBountyOnly || len(ch.Filter.ProgramPlatforms) != 1 || ch.Filter.ProgramPlatforms[0] != "hackenproof" {
			t.Fatalf("the program filter did not round-trip: %+v", ch.Filter)
		}
		return
	}
	t.Fatal("the created channel is missing from the list")
}

func TestNotifyProgramAlertEndToEnd(t *testing.T) {
	f := newNotifyFixture(t)
	ctx := context.Background()
	optedIn, findingsOnly := newFakeWebhook(t), newFakeWebhook(t)
	inID := f.createChannel(t, map[string]any{
		"name": "program alerts", "kind": notify.KindDingTalk, "config": map[string]any{"webhook": optedIn.URL},
		"filter": map[string]any{"on_program_events": true},
	})
	plainID := f.createChannel(t, map[string]any{
		"name": "findings only", "kind": notify.KindDingTalk, "config": map[string]any{"webhook": findingsOnly.URL},
	})

	key := fmt.Sprintf("e2e/%d", time.Now().UnixNano())
	id, created, err := f.pg.AddProgramNotificationEvent(ctx, notify.EventProgramAssetsAdded, lachainSnapshot(), key)
	if err != nil || !created {
		t.Fatalf("queueing the alert: id=%d created=%v err=%v", id, created, err)
	}
	const base = "https://obsidra.example"
	f.deliver(t, inID, base)
	f.deliver(t, plainID, base)

	if findingsOnly.count() != 0 {
		t.Fatalf("a channel that never opted in received %d program alerts", findingsOnly.count())
	}
	if optedIn.count() != 1 {
		t.Fatalf("the opted-in channel should receive exactly one alert, got %d", optedIn.count())
	}
	msg := optedIn.last(t)
	text := markdownText(t, msg)
	for _, want := range []string{"2 new assets in Lachain", "Critical", "app.example.com", "api.example.com"} {
		if !strings.Contains(text, want) {
			t.Errorf("message is missing %q:\n%s", want, text)
		}
	}
	for _, banned := range []string{"finding", "Finding", "/function/findings/"} {
		if strings.Contains(text, banned) {
			t.Errorf("a program alert mentions %q:\n%s", banned, text)
		}
	}
	// The back-link button points at the program, built from the public base URL.
	card, _ := msg["actionCard"].(map[string]any)
	if card["singleURL"] != base+"/function/programs/detail?id=12" {
		t.Errorf("link: %v", card["singleURL"])
	}

	// The poller retries with the same key: no second alert, even after delivery.
	again, created, err := f.pg.AddProgramNotificationEvent(ctx, notify.EventProgramAssetsAdded, lachainSnapshot(), key)
	if err != nil || created || again != id {
		t.Fatalf("retry: id=%d created=%v err=%v", again, created, err)
	}
	f.deliver(t, inID, base)
	if optedIn.count() != 1 {
		t.Fatalf("a retried poll notified again: %d messages", optedIn.count())
	}

	// History lists the row with its headline and the program to link to.
	r := f.request("GET", fmt.Sprintf("/api/notify/deliveries?channel_id=%d", inID), "")
	if r.Code != 200 {
		t.Fatalf("history: %d %s", r.Code, r.Body)
	}
	var hist struct {
		Deliveries []struct {
			ID        int64  `json:"id"`
			FindingID string `json:"finding_id"`
			EventKind string `json:"event_kind"`
			State     string `json:"state"`
			Title     string `json:"title"`
			Severity  string `json:"severity"`
			ProgramID int64  `json:"program_id"`
			Platform  string `json:"platform"`
		} `json:"deliveries"`
		Total int `json:"total"`
	}
	if err := json.Unmarshal(r.Body.Bytes(), &hist); err != nil {
		t.Fatal(err)
	}
	if hist.Total != 1 || len(hist.Deliveries) != 1 {
		t.Fatalf("history rows: total=%d len=%d", hist.Total, len(hist.Deliveries))
	}
	row := hist.Deliveries[0]
	if row.Title != "2 new assets in Lachain (HackenProof)" || row.EventKind != notify.EventProgramAssetsAdded ||
		row.ProgramID != 12 || row.Platform != notify.PlatformHackenProof || row.FindingID != "0" ||
		row.Severity != "critical" || row.State != db.NotifyStateSent {
		t.Errorf("history row: %+v", row)
	}
	// Filtering the history by the new kind finds it.
	r = f.request("GET", fmt.Sprintf("/api/notify/deliveries?channel_id=%d&event_kind=%s", inID, notify.EventProgramAssetsAdded), "")
	if r.Code != 200 || !strings.Contains(r.Body.String(), `"program_id":12`) {
		t.Errorf("filter by event kind: %d %s", r.Code, r.Body)
	}
}

func TestNotifyProgramAlertsInDigest(t *testing.T) {
	f := newNotifyFixture(t)
	ctx := context.Background()
	hook := newFakeWebhook(t)
	chID := f.createChannel(t, map[string]any{
		"name": "program digest", "kind": notify.KindDingTalk, "mode": db.NotifyModeDigest,
		"config": map[string]any{"webhook": hook.URL},
		"filter": map[string]any{"on_program_events": true},
	})
	stamp := time.Now().UnixNano()
	second := lachainSnapshot()
	second.ProgramID, second.ProgramName, second.Platform, second.Severity = 13, "Acme", notify.PlatformHackerOne, ""
	for i, snap := range []notify.Snapshot{lachainSnapshot(), second} {
		if _, created, err := f.pg.AddProgramNotificationEvent(ctx, notify.EventProgramAssetsAdded, snap, fmt.Sprintf("digest/%d/%d", stamp, i)); err != nil || !created {
			t.Fatalf("queueing alert %d: created=%v err=%v", i, created, err)
		}
	}
	if _, _, err := f.pg.FanOutPendingEvents(ctx, 500); err != nil {
		t.Fatal(err)
	}
	f.agePendingBatch(t, chID)
	f.n.stepDigest(ctx, f.channel(t, chID), 50, "https://obsidra.example")

	if hook.count() != 1 {
		t.Fatalf("two alerts should collapse into one message, got %d", hook.count())
	}
	text := markdownText(t, hook.last(t))
	for _, want := range []string{"2 new program alerts in the last", "Lachain", "Acme"} {
		if !strings.Contains(text, want) {
			t.Errorf("digest is missing %q:\n%s", want, text)
		}
	}
	if strings.Contains(strings.ToLower(text), "finding") {
		t.Errorf("a digest of program alerts talks about findings:\n%s", text)
	}
}
