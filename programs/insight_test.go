package programs

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestVerdictForPriorityFollowsTheBands(t *testing.T) {
	for priority, want := range map[int]string{
		-50: VerdictSkip, 0: VerdictSkip, 19: VerdictSkip,
		20: VerdictLow, 49: VerdictLow,
		50: VerdictWorthALook, 79: VerdictWorthALook,
		80: VerdictHuntNow, 100: VerdictHuntNow, 500: VerdictHuntNow,
	} {
		if got := VerdictForPriority(priority); got != want {
			t.Errorf("VerdictForPriority(%d) = %s, want %s", priority, got, want)
		}
	}
}

func TestInsightEnumPredicates(t *testing.T) {
	for _, v := range []string{VerdictHuntNow, VerdictWorthALook, VerdictLow, VerdictSkip} {
		if !IsVerdict(v) {
			t.Errorf("%s must be a verdict", v)
		}
	}
	for _, v := range []string{"", "Hunt_Now", "maybe", "hunt now"} {
		if IsVerdict(v) {
			t.Errorf("%q must not be a verdict", v)
		}
	}
	for _, v := range []string{InterestHigh, InterestMedium, InterestLow} {
		if !IsInterest(v) {
			t.Errorf("%s must be an interest", v)
		}
	}
	if IsInterest("critical") || IsInterest("") {
		t.Error("only high, medium and low are interests")
	}
}

func TestInsightStoredPayloadRoundTrip(t *testing.T) {
	at := time.Date(2026, 11, 19, 10, 0, 0, 0, time.UTC)
	original := Insight{
		ProgramID: 9, WindowDays: 7, Priority: 82, Verdict: VerdictHuntNow, Summary: "Worth it.",
		Reasons: []string{"r1"}, Angles: []string{"a1", "a2"}, Risks: nil,
		Assets: []InsightAsset{{Identifier: "api.acme.test", Interest: InterestHigh, Note: "n"}},
	}
	payload, err := original.StoredPayload()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(payload), "priority") || strings.Contains(string(payload), "verdict") {
		t.Fatalf("priority and verdict live in their own columns, payload = %s", payload)
	}
	if !strings.Contains(string(payload), `"risks":[]`) {
		t.Fatalf("a nil list must be stored as an empty array: %s", payload)
	}

	back, err := InsightFromStored(9, 7, 82, VerdictHuntNow, "model-x", at, payload)
	if err != nil {
		t.Fatal(err)
	}
	if back.Summary != "Worth it." || len(back.Reasons) != 1 || len(back.Angles) != 2 || len(back.Assets) != 1 {
		t.Fatalf("round trip lost content: %+v", back)
	}
	if back.Risks == nil || len(back.Risks) != 0 {
		t.Fatalf("risks = %#v, want an empty non-nil list", back.Risks)
	}
	if back.Model != "model-x" || !back.GeneratedAt.Equal(at) || back.Stale {
		t.Fatalf("metadata = %+v", back)
	}
	wire, _ := json.Marshal(back)
	if !strings.Contains(string(wire), `"stale":false`) || !strings.Contains(string(wire), `"generated_at":"2026-11-19T10:00:00Z"`) {
		t.Fatalf("wire shape = %s", wire)
	}
}

func TestInsightFromStoredRejectsBrokenPayload(t *testing.T) {
	if _, err := InsightFromStored(1, 7, 10, VerdictSkip, "m", time.Now(), []byte(`not json`)); err == nil {
		t.Fatal("a payload that is not JSON must be an error")
	}
	got, err := InsightFromStored(1, 7, 10, VerdictSkip, "m", time.Now(), []byte(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	if got.Reasons == nil || got.Angles == nil || got.Risks == nil || got.Assets == nil {
		t.Fatal("an empty payload must still decode to non-nil lists")
	}
}
