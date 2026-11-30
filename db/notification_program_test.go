package db

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"obsidra/notify"
)

// These cases cover bounty program alerts in the notification tables: the idempotent insert
// a poller can safely retry, fan-out to opted-in channels only, and delivery history for
// events that have no finding (finding_id 0).

func programSnapshot(assets int) notify.Snapshot {
	snap := notify.Snapshot{
		ProgramID:     77,
		Platform:      notify.PlatformHackenProof,
		ProgramName:   "Lachain",
		ProgramHandle: "lachain",
		ProgramURL:    "https://hackenproof.com/programs/lachain",
		Bounty:        true,
		Severity:      "critical",
		AssetsAdded:   assets,
	}
	for i := 0; i < assets; i++ {
		snap.ProgramAssets = append(snap.ProgramAssets, notify.ProgramAsset{
			Type: "Web", Identifier: fmt.Sprintf("h%d.example.com", i), Severity: "critical", Bounty: true,
		})
	}
	return snap
}

// dedupeKey is unique per test run so a row left behind by an earlier run cannot collide.
func dedupeKey(t *testing.T, suffix string) string {
	return fmt.Sprintf("%s/%s/%d", t.Name(), suffix, time.Now().UnixNano())
}

// addProgramEvent writes a program event and deletes it when the test ends.
func addProgramEvent(t *testing.T, d *DB, kind string, snap notify.Snapshot, key string) (int64, bool) {
	t.Helper()
	id, created, err := d.AddProgramNotificationEvent(context.Background(), kind, snap, key)
	if err != nil {
		t.Fatalf("failed to write the program event: %v", err)
	}
	t.Cleanup(func() { d.Exec(`DELETE FROM notification_events WHERE id=$1`, id) })
	return id, created
}

func TestAddProgramNotificationEventStoresAProgramRow(t *testing.T) {
	d := notifyTestDB(t)
	ctx := context.Background()
	key := dedupeKey(t, "row")

	// The caller's snapshot carries stale finding fields; the stored one must not.
	snap := programSnapshot(2)
	snap.Kind, snap.FindingID = notify.EventFindingCreated, 99
	id, created := addProgramEvent(t, d, notify.EventProgramAssetsAdded, snap, key)
	if !created || id <= 0 {
		t.Fatalf("first insert: id=%d created=%v", id, created)
	}

	var (
		kind       string
		findingID  int64
		dedupe     string
		fannedOut  bool
		rawSnap    []byte
		stored     notify.Snapshot
		storedCopy map[string]any
	)
	if err := d.QueryRowContext(ctx, `SELECT kind, finding_id, dedupe_key, fanned_out, snapshot FROM notification_events WHERE id=$1`, id).
		Scan(&kind, &findingID, &dedupe, &fannedOut, &rawSnap); err != nil {
		t.Fatal(err)
	}
	if kind != notify.EventProgramAssetsAdded || findingID != 0 || dedupe != key || fannedOut {
		t.Fatalf("row: kind=%q finding_id=%d dedupe_key=%q fanned_out=%v", kind, findingID, dedupe, fannedOut)
	}
	if err := json.Unmarshal(rawSnap, &stored); err != nil {
		t.Fatal(err)
	}
	if stored.Kind != notify.EventProgramAssetsAdded || stored.FindingID != 0 {
		t.Errorf("stored snapshot must be a program snapshot: kind=%q finding_id=%d", stored.Kind, stored.FindingID)
	}
	if stored.ProgramID != 77 || stored.Platform != notify.PlatformHackenProof || stored.ProgramName != "Lachain" ||
		stored.AssetsAdded != 2 || len(stored.ProgramAssets) != 2 || stored.ProgramAssets[1].Identifier != "h1.example.com" {
		t.Errorf("program fields were not stored: %+v", stored)
	}
	_ = json.Unmarshal(rawSnap, &storedCopy)
	for _, finding := range []string{"vulnclass", "name", "summary"} {
		if v, ok := storedCopy[finding]; ok && v != "" {
			t.Errorf("a program snapshot must not carry %q, got %v", finding, v)
		}
	}
}

func TestAddProgramNotificationEventDedupes(t *testing.T) {
	d := notifyTestDB(t)
	ctx := context.Background()
	key := dedupeKey(t, "poll")

	first, created := addProgramEvent(t, d, notify.EventProgramAssetsAdded, programSnapshot(2), key)
	if !created {
		t.Fatal("the first insert must create the event")
	}
	// A retried poll derives the same event again.
	again, created := addProgramEvent(t, d, notify.EventProgramAssetsAdded, programSnapshot(2), key)
	if created || again != first {
		t.Fatalf("a repeated key must report the existing event: id=%d created=%v (want id %d, created=false)", again, created, first)
	}
	// The key identifies the alert, not its payload.
	other, created := addProgramEvent(t, d, notify.EventProgramNew, programSnapshot(5), key)
	if created || other != first {
		t.Fatalf("the same key with other content must still dedupe: id=%d created=%v", other, created)
	}
	// A different key is a different alert.
	next, created := addProgramEvent(t, d, notify.EventProgramAssetsAdded, programSnapshot(2), dedupeKey(t, "next-poll"))
	if !created || next == first {
		t.Fatalf("a new key must create a new event: id=%d created=%v", next, created)
	}

	var n int
	if err := d.QueryRowContext(ctx, `SELECT count(*) FROM notification_events WHERE id IN ($1,$2)`, first, next).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("want 2 stored events, got %d", n)
	}
}

// The retry that matters arrives after the dispatcher has already fanned the event out.
func TestAddProgramNotificationEventDedupeSurvivesFanOut(t *testing.T) {
	d := notifyTestDB(t)
	ctx := context.Background()
	ch := newTestChannel(t, d, notify.KindDingTalk, NotifyModeRealtime, `{"on_program_events":true}`)
	key := dedupeKey(t, "fanned")

	first, _ := addProgramEvent(t, d, notify.EventProgramNew, programSnapshot(0), key)
	if _, _, err := d.FanOutPendingEvents(ctx, 100); err != nil {
		t.Fatal(err)
	}
	again, created := addProgramEvent(t, d, notify.EventProgramNew, programSnapshot(0), key)
	if created || again != first {
		t.Fatalf("a retry after fan-out must not queue the alert again: id=%d created=%v", again, created)
	}
	if _, _, err := d.FanOutPendingEvents(ctx, 100); err != nil {
		t.Fatal(err)
	}

	// Counted per event: the fan-out is global, so other pending events may land on this channel.
	var events, deliveries int
	if err := d.QueryRowContext(ctx, `SELECT count(*) FROM notification_events WHERE dedupe_key=$1`, key).Scan(&events); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRowContext(ctx, `SELECT count(*) FROM notification_deliveries WHERE channel_id=$1 AND event_id=$2`, ch.ID, first).Scan(&deliveries); err != nil {
		t.Fatal(err)
	}
	if events != 1 || deliveries != 1 {
		t.Fatalf("one alert must mean one event and one delivery, got events=%d deliveries=%d", events, deliveries)
	}
}

func TestAddProgramNotificationEventBlankKeyIsNotDeduped(t *testing.T) {
	d := notifyTestDB(t)
	ctx := context.Background()
	var ids []int64
	for _, key := range []string{"", "", "   "} {
		id, created := addProgramEvent(t, d, notify.EventProgramNew, programSnapshot(0), key)
		if !created {
			t.Fatalf("key %q: a blank key must never dedupe", key)
		}
		ids = append(ids, id)
	}
	var nulls int
	if err := d.QueryRowContext(ctx, `SELECT count(*) FROM notification_events WHERE id IN ($1,$2,$3) AND dedupe_key IS NULL`,
		ids[0], ids[1], ids[2]).Scan(&nulls); err != nil {
		t.Fatal(err)
	}
	if nulls != 3 {
		t.Fatalf("a blank key must be stored as NULL, got %d NULL rows of 3", nulls)
	}
}

func TestAddProgramNotificationEventConcurrentRetries(t *testing.T) {
	d := notifyTestDB(t)
	key := dedupeKey(t, "race")
	const workers = 8

	type result struct {
		id      int64
		created bool
		err     error
	}
	results := make(chan result, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			id, created, err := d.AddProgramNotificationEvent(context.Background(), notify.EventProgramAssetsAdded, programSnapshot(1), key)
			results <- result{id, created, err}
		}()
	}
	wg.Wait()
	close(results)

	var winners int
	var id int64
	for r := range results {
		if r.err != nil {
			t.Fatalf("a concurrent insert failed: %v", r.err)
		}
		if r.created {
			winners++
		}
		if id == 0 {
			id = r.id
		} else if r.id != id {
			t.Errorf("every caller must see the same event id, got %d and %d", id, r.id)
		}
	}
	t.Cleanup(func() { d.Exec(`DELETE FROM notification_events WHERE id=$1`, id) })
	if winners != 1 {
		t.Fatalf("exactly one concurrent insert may create the event, %d did", winners)
	}
}

func TestAddProgramNotificationEventRejectsOtherKinds(t *testing.T) {
	d := notifyTestDB(t)
	key := dedupeKey(t, "kind")
	for _, kind := range []string{notify.EventFindingCreated, notify.EventFindingStatusChanged, "", "program_typo"} {
		id, created, err := d.AddProgramNotificationEvent(context.Background(), kind, programSnapshot(1), key)
		if err == nil || created {
			d.Exec(`DELETE FROM notification_events WHERE id=$1`, id)
			t.Errorf("kind %q must be rejected: id=%d created=%v err=%v", kind, id, created, err)
		}
	}
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM notification_events WHERE dedupe_key=$1`, key).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Errorf("a rejected kind must not leave a row behind, found %d", n)
	}
}

func TestAddProgramNotificationEventCapsListedAssets(t *testing.T) {
	d := notifyTestDB(t)
	snap := programSnapshot(40)
	if len(snap.ProgramAssets) != 40 {
		t.Fatal("precondition")
	}
	id, _ := addProgramEvent(t, d, notify.EventProgramAssetsAdded, snap, dedupeKey(t, "cap"))

	var raw []byte
	if err := d.QueryRow(`SELECT snapshot FROM notification_events WHERE id=$1`, id).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var stored notify.Snapshot
	if err := json.Unmarshal(raw, &stored); err != nil {
		t.Fatal(err)
	}
	if len(stored.ProgramAssets) != notify.MaxProgramAssets {
		t.Errorf("stored %d assets, want the cap of %d", len(stored.ProgramAssets), notify.MaxProgramAssets)
	}
	// The count is the total and survives the cap; the caller's slice is untouched.
	if stored.AssetsAdded != 40 || len(snap.ProgramAssets) != 40 {
		t.Errorf("assets_added=%d, caller list=%d", stored.AssetsAdded, len(snap.ProgramAssets))
	}
}

func TestProgramEventFansOutOnlyToOptedInChannels(t *testing.T) {
	d := notifyTestDB(t)
	ctx := context.Background()
	mk := func(filter string) *NotificationChannel {
		return newTestChannel(t, d, notify.KindDingTalk, NotifyModeRealtime, filter)
	}
	channels := map[string]*NotificationChannel{
		"default filter":      mk(`{}`),
		"status changes only": mk(`{"on_status_change":true,"min_severity":"low"}`),
		"opted in":            mk(`{"on_program_events":true}`),
		"hackerone only":      mk(`{"on_program_events":true,"program_platforms":["hackerone"]}`),
		"bounty only":         mk(`{"on_program_events":true,"program_bounty_only":true}`),
		"high and up":         mk(`{"on_program_events":true,"min_severity":"high"}`),
		"finding scope set":   mk(`{"on_program_events":true,"task_ids":[9],"asset_ids":[5],"vulnclass_include":["SQL"]}`),
	}

	critical := programSnapshot(2) // hackenproof, pays, critical
	unrated := notify.Snapshot{ProgramID: 78, Platform: notify.PlatformHackerOne, ProgramName: "Acme"}
	evCritical, _ := addProgramEvent(t, d, notify.EventProgramAssetsAdded, critical, dedupeKey(t, "critical"))
	evUnrated, _ := addProgramEvent(t, d, notify.EventProgramNew, unrated, dedupeKey(t, "unrated"))
	if _, _, err := d.FanOutPendingEvents(ctx, 500); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		channel string
		event   int64
		want    bool
	}{
		{"default filter", evCritical, false},
		{"default filter", evUnrated, false},
		{"status changes only", evCritical, false},
		{"opted in", evCritical, true},
		{"opted in", evUnrated, true},
		{"hackerone only", evCritical, false},
		{"hackerone only", evUnrated, true},
		{"bounty only", evCritical, true},
		{"bounty only", evUnrated, false},
		{"high and up", evCritical, true},
		// An unrated alert passes the severity gate: unknown is not low.
		{"high and up", evUnrated, true},
		{"finding scope set", evCritical, true},
		{"finding scope set", evUnrated, true},
	}
	for _, tc := range cases {
		var exists bool
		if err := d.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM notification_deliveries WHERE event_id=$1 AND channel_id=$2)`,
			tc.event, channels[tc.channel].ID).Scan(&exists); err != nil {
			t.Fatal(err)
		}
		if exists != tc.want {
			t.Errorf("%s / event %d: delivery exists=%v, want %v", tc.channel, tc.event, exists, tc.want)
		}
	}
}

// deliveryForEvent returns the delivery of one event, or nil: history, claims and fan-out are
// global, so these cases look their own rows up instead of counting a channel's rows.
func deliveryForEvent(rows []*NotificationDelivery, eventID int64) *NotificationDelivery {
	for _, row := range rows {
		if row.EventID == eventID {
			return row
		}
	}
	return nil
}

// Program events have finding_id 0. Everything that reads delivery history, stats or the claim
// queues must list them like any other event instead of dropping the row.
func TestProgramEventsAppearInDeliveryHistory(t *testing.T) {
	d := notifyTestDB(t)
	ctx := context.Background()
	realtime := newTestChannel(t, d, notify.KindDingTalk, NotifyModeRealtime, `{"on_program_events":true}`)
	digest := newTestChannel(t, d, notify.KindDingTalk, NotifyModeDigest, `{"on_program_events":true}`)

	before, err := d.NotificationStatsSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	ev, _ := addProgramEvent(t, d, notify.EventProgramAssetsAdded, programSnapshot(3), dedupeKey(t, "history"))
	if _, _, err := d.FanOutPendingEvents(ctx, 100); err != nil {
		t.Fatal(err)
	}

	rows, total, err := d.ListNotificationDeliveries(ctx, NotificationDeliveryFilter{ChannelID: realtime.ID}, 1, 200)
	if err != nil {
		t.Fatalf("listing failed: %v", err)
	}
	row := deliveryForEvent(rows, ev)
	if row == nil || total < 1 {
		t.Fatalf("the program delivery must be listed: total=%d rows=%d", total, len(rows))
	}
	if row.FindingID != 0 || row.EventKind != notify.EventProgramAssetsAdded {
		t.Errorf("row: finding_id=%d kind=%q", row.FindingID, row.EventKind)
	}
	var snap notify.Snapshot
	if err := json.Unmarshal(row.Snapshot, &snap); err != nil || snap.ProgramID != 77 || snap.ProgramName != "Lachain" || snap.AssetsAdded != 3 {
		t.Errorf("the listed snapshot lost its program fields: %+v (%v)", snap, err)
	}
	if row.ChannelName == "" {
		t.Error("the channel columns must come back with the row")
	}

	byKind, _, err := d.ListNotificationDeliveries(ctx, NotificationDeliveryFilter{ChannelID: realtime.ID, EventKind: notify.EventProgramAssetsAdded}, 1, 200)
	if err != nil || deliveryForEvent(byKind, ev) == nil {
		t.Errorf("filtering by the program kind lost the row: rows=%d err=%v", len(byKind), err)
	}
	byOtherKind, _, err := d.ListNotificationDeliveries(ctx, NotificationDeliveryFilter{ChannelID: realtime.ID, EventKind: notify.EventFindingCreated}, 1, 200)
	if err != nil || deliveryForEvent(byOtherKind, ev) != nil {
		t.Errorf("the finding kind filter must not list the program event: err=%v", err)
	}

	// Stats count it as pending work for both channels.
	after, err := d.NotificationStatsSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if after.Pending < before.Pending+2 {
		t.Errorf("pending went from %d to %d, want at least +2", before.Pending, after.Pending)
	}

	// The claim paths join the same tables and must carry the snapshot through to rendering.
	claimed, err := d.ClaimRealtimeDeliveries(ctx, realtime.ID, 50, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	mine := deliveryForEvent(claimed, ev)
	if mine == nil || mine.FindingID != 0 || len(mine.Snapshot) == 0 {
		t.Fatalf("realtime claim lost the program delivery: %d rows", len(claimed))
	}
	if _, err := d.Exec(`UPDATE notification_deliveries SET created_at = now() - interval '2 hours' WHERE channel_id=$1`, digest.ID); err != nil {
		t.Fatal(err)
	}
	batch, err := d.ClaimDigestBatch(ctx, digest.ID, 50, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if inBatch := deliveryForEvent(batch, ev); inBatch == nil || inBatch.EventKind != notify.EventProgramAssetsAdded {
		t.Fatalf("digest claim lost the program delivery: %d rows", len(batch))
	}

	// A failed program delivery can be resent like any other.
	if err := d.FailDeliveries(ctx, []int64{mine.ID}, "boom"); err != nil {
		t.Fatal(err)
	}
	if err := d.RetryNotificationDelivery(ctx, mine.ID); err != nil {
		t.Errorf("resend of a program delivery failed: %v", err)
	}
}

func TestNotificationEventsDedupeIndexIsPartialUnique(t *testing.T) {
	d := notifyTestDB(t)
	var def string
	if err := d.QueryRow(`SELECT indexdef FROM pg_indexes WHERE tablename='notification_events' AND indexname='uq_notification_events_dedupe'`).Scan(&def); err != nil {
		t.Fatalf("the dedupe index is missing: %v", err)
	}
	for _, want := range []string{"UNIQUE", "dedupe_key", "IS NOT NULL"} {
		if !strings.Contains(def, want) {
			t.Errorf("index definition lacks %q: %s", want, def)
		}
	}
}
