package db

import (
	"fmt"
	"testing"
	"time"
)

func TestProgramPollStateCredentialExpiryRoundTrip(t *testing.T) {
	d := openScratchDB(t, "_bugcrowd_it")
	exp := time.Now().Add(6 * time.Hour).UTC().Truncate(time.Second)
	st, err := d.GetProgramPollState("bugcrowd")
	if err != nil {
		t.Fatalf("GetProgramPollState: %v", err)
	}
	st.CredentialExpiresAt = &exp
	if err := d.SaveProgramPollState(st); err != nil {
		t.Fatalf("SaveProgramPollState: %v", err)
	}
	got, err := d.GetProgramPollState("bugcrowd")
	if err != nil {
		t.Fatalf("GetProgramPollState after save: %v", err)
	}
	if got.CredentialExpiresAt == nil || !got.CredentialExpiresAt.Equal(exp) {
		t.Fatalf("expiry round trip: %+v, want %v", got.CredentialExpiresAt, exp)
	}
}

func TestProgramsDueForScopeSyncSkipsInvited(t *testing.T) {
	d := openScratchDB(t, "_bugcrowd_it")
	handle := fmt.Sprintf("due-invited-%d", time.Now().UnixNano())
	id := seedProgram(t, d, "bugcrowd", handle, "open", true, false, nil)
	if _, err := d.Exec(`UPDATE bounty_programs SET invited = true WHERE id = $1`, id); err != nil {
		t.Fatal(err)
	}
	due, err := d.ProgramsDueForScopeSync("bugcrowd", time.Now(), time.Minute, time.Hour, time.Hour, 500)
	if err != nil {
		t.Fatalf("ProgramsDueForScopeSync: %v", err)
	}
	for _, p := range due {
		if p.ID == id {
			t.Fatal("an invited program must not be due for a scope read")
		}
	}
}

func TestProgramsDueForScopeSyncRespectsScopeErrorBackoff(t *testing.T) {
	d := openScratchDB(t, "_bugcrowd_it")
	handle := fmt.Sprintf("due-backoff-%d", time.Now().UnixNano())
	id := seedProgram(t, d, "bugcrowd", handle, "open", true, false, nil)
	if err := d.SetProgramScopeError(id, time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("SetProgramScopeError: %v", err)
	}
	due, err := d.ProgramsDueForScopeSync("bugcrowd", time.Now(), time.Minute, time.Hour, time.Hour, 500)
	if err != nil {
		t.Fatalf("ProgramsDueForScopeSync: %v", err)
	}
	for _, p := range due {
		if p.ID == id {
			t.Fatal("a backed-off program must not be due")
		}
	}
	if err := d.ClearProgramScopeError(id); err != nil {
		t.Fatalf("ClearProgramScopeError: %v", err)
	}
	due, err = d.ProgramsDueForScopeSync("bugcrowd", time.Now(), time.Minute, time.Hour, time.Hour, 500)
	if err != nil {
		t.Fatalf("ProgramsDueForScopeSync after clear: %v", err)
	}
	for _, p := range due {
		if p.ID == id {
			return
		}
	}
	t.Fatal("a program whose backoff was cleared must be due again")
}
