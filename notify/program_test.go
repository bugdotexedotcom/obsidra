package notify

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// This file pins the wording of bounty program alerts. ProgramItem is a pure function of the
// snapshot, so the exact text is asserted rather than loosely matched: a reader skims these
// headlines in a chat list, and a plural slip or a stray separator is visible there.

func lachain(assets int, found ...ProgramAsset) Snapshot {
	return Snapshot{
		Kind:          EventProgramAssetsAdded,
		ProgramID:     12,
		Platform:      PlatformHackenProof,
		ProgramName:   "Lachain",
		ProgramHandle: "lachain",
		ProgramURL:    "https://hackenproof.com/programs/lachain",
		Bounty:        true,
		AssetsAdded:   assets,
		ProgramAssets: found,
	}
}

func TestProgramHeadlineWording(t *testing.T) {
	acme := func(kind, platform string) Snapshot {
		return Snapshot{Kind: kind, Platform: platform, ProgramName: "Acme", ProgramHandle: "acme-corp"}
	}
	cases := []struct {
		name string
		snap Snapshot
		want string
	}{
		{"plural assets", lachain(3), "3 new assets in Lachain (HackenProof)"},
		{"singular asset", lachain(1), "1 new asset in Lachain (HackenProof)"},
		{"count falls back to the listed assets", lachain(0, ProgramAsset{Identifier: "a"}, ProgramAsset{Identifier: "b"}), "2 new assets in Lachain (HackenProof)"},
		{"the total wins over a shorter list", lachain(40, ProgramAsset{Identifier: "a"}), "40 new assets in Lachain (HackenProof)"},
		{"no count at all", lachain(0), "New assets in Lachain (HackenProof)"},
		{"new program", acme(EventProgramNew, PlatformHackerOne), "New program: Acme (HackerOne)"},
		{"reopened program", acme(EventProgramReopened, PlatformHackerOne), "Program reopened: Acme (HackerOne)"},
		{"no platform", acme(EventProgramNew, ""), "New program: Acme"},
		{"unknown platform is echoed, not invented", acme(EventProgramNew, "intigriti"), "New program: Acme (intigriti)"},
		{"bugcrowd is a known platform", acme(EventProgramNew, PlatformBugcrowd), "New program: Acme (Bugcrowd)"},
		{"handle stands in for a missing name", Snapshot{Kind: EventProgramNew, Platform: PlatformHackerOne, ProgramHandle: "acme-corp"}, "New program: acme-corp (HackerOne)"},
		{"nothing to name the program by", Snapshot{Kind: EventProgramNew}, "New program: unnamed program"},
		{"a multi-line name is flattened", Snapshot{Kind: EventProgramNew, Platform: PlatformHackerOne, ProgramName: "Acme\n  Corp\t"}, "New program: Acme Corp (HackerOne)"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ProgramHeadline(tc.snap); got != tc.want {
				t.Errorf("headline: want %q, got %q", tc.want, got)
			}
			if got := ProgramItem(tc.snap, "").Name; got != tc.want {
				t.Errorf("item name: want %q, got %q", tc.want, got)
			}
		})
	}
}

func TestProgramHeadlineCapsAnAbsurdName(t *testing.T) {
	got := ProgramHeadline(Snapshot{Kind: EventProgramNew, ProgramName: strings.Repeat("x", 500)})
	if n := len([]rune(got)); n > 120 {
		t.Fatalf("a hostile program name stretched the headline to %d characters", n)
	}
}

func TestProgramItemSummaryAssetLines(t *testing.T) {
	snap := lachain(3,
		ProgramAsset{Type: "Web", Identifier: "app.example.com", Severity: "critical", Bounty: true},
		ProgramAsset{Type: "Smart Contract", Identifier: "0xabc", Severity: "high"},
		ProgramAsset{Type: "Web", Identifier: "b.example.com"},
	)
	got := ProgramItem(snap, "").Summary
	want := strings.Join([]string{
		"Web  app.example.com  critical, bounty eligible",
		"Smart Contract  0xabc  high",
		"Web  b.example.com",
	}, "\n")
	if got != want {
		t.Fatalf("summary mismatch\nwant:\n%s\ngot:\n%s", want, got)
	}
}

func TestProgramItemSummaryOverflow(t *testing.T) {
	assets := func(n int) []ProgramAsset {
		var out []ProgramAsset
		for i := 1; i <= n; i++ {
			out = append(out, ProgramAsset{Type: "Web", Identifier: fmt.Sprintf("h%d.example.com", i)})
		}
		return out
	}
	cases := []struct {
		name      string
		total     int
		listed    int
		wantLines int
		wantLast  string
	}{
		{"exactly the line cap", 8, 8, 8, "Web  h8.example.com"},
		{"one over the cap", 9, 9, 9, "and 1 more"},
		{"total beyond the listed assets", 30, 25, 9, "and 22 more"},
		{"total larger than a short list", 10, 3, 4, "and 7 more"},
		{"everything shown", 3, 3, 3, "Web  h3.example.com"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			lines := strings.Split(ProgramItem(lachain(tc.total, assets(tc.listed)...), "").Summary, "\n")
			if len(lines) != tc.wantLines {
				t.Fatalf("want %d lines, got %d:\n%s", tc.wantLines, len(lines), strings.Join(lines, "\n"))
			}
			if last := lines[len(lines)-1]; last != tc.wantLast {
				t.Errorf("last line: want %q, got %q", tc.wantLast, last)
			}
		})
	}
	// A count with nothing to list says nothing in the body; the headline already has it.
	if got := ProgramItem(lachain(5), "").Summary; got != "" {
		t.Errorf("a count without listed assets should leave the body empty, got %q", got)
	}
}

func TestProgramItemEmptySeverity(t *testing.T) {
	snap := lachain(3,
		ProgramAsset{Type: "Web", Identifier: "a.example.com", Bounty: true},
		ProgramAsset{Type: "Web", Identifier: "b.example.com"},
		ProgramAsset{Type: "Web", Identifier: "c.example.com", Severity: "none"},
		ProgramAsset{Type: "Web", Identifier: "d.example.com", Severity: " HIGH "},
		ProgramAsset{Identifier: "e.example.com", Severity: "low"},
	)
	snap.Severity = ""
	it := ProgramItem(snap, "")
	want := strings.Join([]string{
		"Web  a.example.com  bounty eligible",
		"Web  b.example.com",
		// A severity the platform sent that is not one of the four ratings is not printed.
		"Web  c.example.com",
		"Web  d.example.com  high",
		"e.example.com  low",
	}, "\n")
	if it.Summary != want {
		t.Fatalf("summary mismatch\nwant:\n%s\ngot:\n%s", want, it.Summary)
	}
	if it.Severity != "" {
		t.Errorf("an unrated alert must stay unrated, got severity %q", it.Severity)
	}
}

func TestProgramItemNewAndReopenedBody(t *testing.T) {
	base := Snapshot{Platform: PlatformHackerOne, ProgramName: "Acme", Bounty: true}

	base.Kind = EventProgramNew
	if got := ProgramItem(base, "").Summary; got != "Pays bounties" {
		t.Errorf("new program with bounty: got %q", got)
	}
	base.Bounty = false
	if got := ProgramItem(base, "").Summary; got != "Does not pay bounties" {
		t.Errorf("new program without bounty: got %q", got)
	}

	base.Kind, base.Bounty = EventProgramReopened, true
	base.AssetsAdded = 10
	base.ProgramAssets = []ProgramAsset{{Type: "Web", Identifier: "app.example.com", Severity: "high", Bounty: true}}
	want := "Pays bounties\nWeb  app.example.com  high, bounty eligible\nand 9 more"
	if got := ProgramItem(base, "").Summary; got != want {
		t.Errorf("reopened program with scope\nwant %q\ngot  %q", want, got)
	}
}

// HackerOne sends asset types in upper snake case. A chat message should not shout them.
func TestProgramItemMakesPlatformAssetTypesReadable(t *testing.T) {
	cases := []struct{ typ, want string }{
		{"URL", "URL"},
		{"CIDR", "CIDR"},
		{"WILDCARD", "Wildcard"},
		{"SMART_CONTRACT", "Smart contract"},
		{"SOURCE_CODE", "Source code"},
		{"GOOGLE_PLAY_APP_ID", "Google play app ID"},
		{"OTHER_APK", "Other APK"},
		{"AI_MODEL", "AI model"},
		{"DOWNLOADABLE_EXECUTABLES", "Downloadable executables"},
		// A type that already reads well passes through untouched, whatever its case.
		{"Web", "Web"},
		{"Smart Contract", "Smart Contract"},
		{"mobile", "mobile"},
		{"", ""},
	}
	for _, tc := range cases {
		got := ProgramItem(lachain(1, ProgramAsset{Type: tc.typ, Identifier: "x.example.com"}), "").Summary
		want := tc.want + "  x.example.com"
		if tc.want == "" {
			want = "x.example.com"
		}
		if got != want {
			t.Errorf("type %q: want %q, got %q", tc.typ, want, got)
		}
	}
}

func TestProgramItemFlattensUntrustedAssetText(t *testing.T) {
	snap := lachain(2,
		ProgramAsset{Type: "Web\nSite", Identifier: "evil.example.com\n- injected line", Severity: "high"},
		ProgramAsset{Type: "Web", Identifier: strings.Repeat("a", 400) + ".example.com", Bounty: true},
	)
	lines := strings.Split(ProgramItem(snap, "").Summary, "\n")
	if len(lines) != 2 {
		t.Fatalf("each asset must stay on exactly one line, got %d lines: %q", len(lines), lines)
	}
	if lines[0] != "Web Site  evil.example.com - injected line  high" {
		t.Errorf("newlines in an asset must be flattened, got %q", lines[0])
	}
	if n := len([]rune(lines[1])); n > 200 {
		t.Errorf("a long identifier must be capped, got a line of %d characters", n)
	}
	if !strings.HasSuffix(lines[1], "bounty eligible") {
		t.Errorf("capping the identifier must keep the attributes: %q", lines[1])
	}
}

func TestProgramItemCarriesStructuredFields(t *testing.T) {
	snap := lachain(2, ProgramAsset{Type: "Web", Identifier: "a.example.com", Severity: "high"})
	snap.Severity = "high"
	it := ProgramItem(snap, "https://obsidra.example/function/programs/detail?id=12")

	if it.Kind != EventProgramAssetsAdded || !it.IsProgram() {
		t.Errorf("kind/IsProgram: %q %v", it.Kind, it.IsProgram())
	}
	if it.Program != "Lachain" || it.Platform != PlatformHackenProof || it.ProgramURL != "https://hackenproof.com/programs/lachain" {
		t.Errorf("program fields lost: %+v", it)
	}
	if it.Severity != "high" || it.DetailURL != "https://obsidra.example/function/programs/detail?id=12" {
		t.Errorf("severity/detail url lost: %+v", it)
	}
	// Nothing finding-shaped: these would print as empty "Type" lines, a "finding 0" link or
	// a second copy of the asset lines.
	if it.FindingID != 0 || it.VulnClass != "" || len(it.Assets) != 0 || it.IsStatusChange() {
		t.Errorf("a program item must carry no finding fields: %+v", it)
	}
	if it.Title() != "2 new assets in Lachain (HackenProof)" {
		t.Errorf("title: %q", it.Title())
	}
}

func TestProgramItemTitleNeverFallsBackToFindingWording(t *testing.T) {
	bare := Item{Kind: EventProgramNew}
	if got := bare.Title(); strings.Contains(strings.ToLower(got), "finding") {
		t.Errorf("an unnamed program alert titled itself %q", got)
	}
	if got := (Item{Kind: EventProgramNew, Program: "Acme"}).Title(); got != "Acme" {
		t.Errorf("the program name should stand in for a missing headline, got %q", got)
	}
	// Findings keep their placeholder.
	if got := (Item{}).Title(); got != "(untitled finding)" {
		t.Errorf("finding placeholder changed: %q", got)
	}
}

func TestSnapshotProgramFieldsOmitEmpty(t *testing.T) {
	raw, err := json.Marshal(Snapshot{Kind: EventFindingCreated, FindingID: 5, Severity: "high"})
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"program_id", "platform", "program_name", "program_handle", "program_url", "bounty", "assets_added", "program_assets"} {
		if strings.Contains(string(raw), `"`+key+`"`) {
			t.Errorf("a finding snapshot must not serialize %q: %s", key, raw)
		}
	}
	raw, err = json.Marshal(lachain(2, ProgramAsset{Type: "Web", Identifier: "a.example.com"}))
	if err != nil {
		t.Fatal(err)
	}
	var back Snapshot
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	if back.ProgramID != 12 || back.Platform != PlatformHackenProof || back.ProgramName != "Lachain" || back.AssetsAdded != 2 ||
		len(back.ProgramAssets) != 1 || back.ProgramAssets[0].Identifier != "a.example.com" || !back.Bounty {
		t.Errorf("program snapshot did not round-trip: %+v", back)
	}
	if !strings.Contains(string(raw), `"type":"Web"`) || !strings.Contains(string(raw), `"identifier":"a.example.com"`) {
		t.Errorf("asset json tags changed: %s", raw)
	}
}

func TestBugcrowdProgramPlatform(t *testing.T) {
	if !ValidProgramPlatform("bugcrowd") || !ValidProgramPlatform(" Bugcrowd ") {
		t.Fatal("bugcrowd must be a valid program platform")
	}
	if got := platformLabel("bugcrowd"); got != "Bugcrowd" {
		t.Fatalf("platformLabel = %q, want Bugcrowd", got)
	}
}
