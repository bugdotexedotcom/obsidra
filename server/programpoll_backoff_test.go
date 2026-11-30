package server

import (
	"testing"
	"time"

	"obsidra/db"
)

// TestInterruptedRoundDoesNotStayParked: a round cut short by a restart must not keep the
// platform parked (a shutdown network error used to be classified as an egress block and
// parked it for 45 minutes, delaying the scope backlog after every deploy).
func TestInterruptedRoundDoesNotStayParked(t *testing.T) {
	f := newAPIFixture(t)
	started := time.Now().Add(-time.Minute)
	future := time.Now().Add(45 * time.Minute)
	if err := f.pg.SaveProgramPollState(db.ProgramPollState{
		Platform:      "hackerone",
		Enabled:       true,
		LastStartedAt: &started,
		NextPollAt:    &future,
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = f.pg.SaveProgramPollState(db.ProgramPollState{Platform: "hackerone", Enabled: true})
	})

	p := newProgramPoller(f.pg)
	p.clearInterruptedBackoff()

	st, err := f.pg.GetProgramPollState("hackerone")
	if err != nil {
		t.Fatal(err)
	}
	if st.NextPollAt != nil {
		t.Fatalf("interrupted round stayed parked until %v", st.NextPollAt)
	}
}
