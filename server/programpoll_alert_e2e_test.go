package server

import (
	"strings"
	"testing"

	"obsidra/notify"
	"obsidra/programs"
)

// The whole alert chain from a poll to a channel, with the alert produced by the real poller
// path: a baseline read is silent, a real new asset reaches an opted-in channel exactly once,
// a channel that never opted in hears nothing, a repeated read does not alert again, and a
// program that is not accepting submissions is recorded but never pushed.
func TestPollerAlertsReachAnOptedInChannelExactlyOnce(t *testing.T) {
	f := newNotifyFixture(t)
	pf := newPollFixture(t, programs.PlatformHackerOne, true)
	const base = "https://obsidra.example"

	optedIn, plain := newFakeWebhook(t), newFakeWebhook(t)
	inID := f.createChannel(t, map[string]any{
		"name": "program alerts", "kind": notify.KindDingTalk, "config": map[string]any{"webhook": optedIn.URL},
		"filter": map[string]any{"on_program_events": true, "program_bounty_only": true},
	})
	plainID := f.createChannel(t, map[string]any{
		"name": "findings only", "kind": notify.KindDingTalk, "config": map[string]any{"webhook": plain.URL},
	})
	deliverAll := func() {
		f.deliver(t, inID, base)
		f.deliver(t, plainID, base)
	}

	src := &scriptedSource{scopes: asScope("a.example.com", "b.example.com")}
	pf.round(src, openProgramSnap(), true)
	deliverAll()
	if optedIn.count() != 0 || plain.count() != 0 {
		t.Fatalf("a baseline read pushed %d and %d messages, want none", optedIn.count(), plain.count())
	}

	src.scopes = asScope("a.example.com", "b.example.com", "new1.example.com")
	pf.round(src, openProgramSnap(), true)
	deliverAll()
	if optedIn.count() != 1 {
		t.Fatalf("the opted-in channel received %d alerts for one real new asset, want 1", optedIn.count())
	}
	if plain.count() != 0 {
		t.Fatalf("a channel that never opted in received %d program alerts", plain.count())
	}
	text := markdownText(t, optedIn.last(t))
	for _, want := range []string{"Poll test", "new1.example.com"} {
		if !strings.Contains(text, want) {
			t.Errorf("the alert is missing %q:\n%s", want, text)
		}
	}
	for _, banned := range []string{"finding", "Finding", "/function/findings/"} {
		if strings.Contains(text, banned) {
			t.Errorf("a program alert mentions %q:\n%s", banned, text)
		}
	}

	// The same state read again is not news, so nothing more is pushed.
	pf.round(src, openProgramSnap(), true)
	deliverAll()
	if optedIn.count() != 1 {
		t.Fatalf("a repeated read alerted again: %d messages", optedIn.count())
	}

	// A paused program is tracked, but nobody can hunt it, so there is no push.
	paused := openProgramSnap()
	paused.SubmissionState = "paused"
	src.scopes = asScope("a.example.com", "b.example.com", "new1.example.com", "new2.example.com")
	pf.round(src, paused, true)
	deliverAll()
	if optedIn.count() != 1 {
		t.Fatalf("a paused program pushed an alert: %d messages", optedIn.count())
	}
	if _, ok := pf.activeScope()["new2.example.com"]; !ok {
		t.Fatal("the asset of a paused program must still be recorded")
	}
}
