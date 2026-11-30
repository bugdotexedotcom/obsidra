package server

import (
	"context"
	"os"
	"strings"
	"testing"

	"obsidra/db"
)

// TestUnconfiguredPlatformIsNotRecordedAsSuccess: a round that does nothing because
// the platform has no credentials used to be saved with last_ok=true (the deferred
// recorder treated "no error" as success), so the Programs page showed "ok" next to
// "no credentials configured for bugcrowd". It must record a failure with the reason.
func TestUnconfiguredPlatformIsNotRecordedAsSuccess(t *testing.T) {
	dsn := os.Getenv("OBSIDRA_PG_DSN")
	if dsn == "" {
		t.Skip("requires isolated OBSIDRA_PG_DSN")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pg.Close()

	// No credentials are stored for bugcrowd in a scratch database.
	p := &ProgramPoller{pg: pg}
	if err := p.pollOnce(context.Background(), "bugcrowd"); err != nil {
		t.Fatalf("an unconfigured platform must not surface as a round error: %v", err)
	}
	st, err := pg.GetProgramPollState("bugcrowd")
	if err != nil {
		t.Fatal(err)
	}
	if st.LastOK == nil || *st.LastOK {
		t.Fatalf("last_ok = %v, want false", st.LastOK)
	}
	if !strings.Contains(st.LastError, "no credentials configured") {
		t.Fatalf("last_error = %q, want the missing-credentials reason", st.LastError)
	}
}
