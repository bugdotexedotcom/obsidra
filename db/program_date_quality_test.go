package db

import (
	"testing"
	"time"
)

// TestProgramDateQualityCountsSources: the board's empty state must be able to say
// "we cannot tell" instead of "nothing new", which needs the provenance counts: how
// many scope rows are dated by the platform, by observation, by launch, or not at all.
func TestProgramDateQualityCountsSources(t *testing.T) {
	d := costDB(t)
	id, _, err := d.UpsertBountyProgram(&BountyProgram{Platform: "dq-test-platform", Handle: "dq-demo", Name: "DQ"})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	for i, row := range []struct {
		ident  string
		at     *time.Time
		source string
	}{
		{"a.example.com", &now, "platform"},
		{"b.example.com", &now, "observed"},
		{"c.example.com", &now, "launch"},
		{"d.example.com", nil, "baseline"},
	} {
		if _, err := d.Exec(`INSERT INTO program_scope
			(program_id, asset_type, identifier, added_at, added_source, first_seen_at, last_seen_at)
			VALUES ($1,'website',$2,$3,$4,$5,$5)`, id, row.ident, row.at, row.source, now); err != nil {
			t.Fatalf("insert %d: %v", i, err)
		}
	}

	quality, programs, err := d.ProgramDateQuality("dq-test-platform")
	if err != nil {
		t.Fatal(err)
	}
	if programs != 1 {
		t.Fatalf("tracked programs = %d, want 1", programs)
	}
	want := map[string]int{"platform": 1, "observed": 1, "launch": 1, "baseline": 1}
	for source, n := range want {
		if quality[source] != n {
			t.Fatalf("quality[%q] = %d, want %d (all: %v)", source, quality[source], n, quality)
		}
	}
}
