package server

import (
	"strings"
	"testing"
)

// Regression (task 2518): the fill list rendered every program asset as a bare
// identifier, so the Android package "ai.x.grok.bot" was indistinguishable from a
// hostname and the planner derived grok.bot/www.grok.bot/api.grok.bot as targets.
// URL/wildcard assets must stay bare; artifact identifiers must name their type.
func TestScopeFillLineMarksArtifactIdentifiers(t *testing.T) {
	hosts := []string{"x.ai", "*.x.com", "console.x.ai", "grok.com"}
	for _, h := range hosts {
		for _, typ := range []string{"URL", "WILDCARD"} {
			if got := scopeFillLine(typ, h); got != h {
				t.Fatalf("host asset %q (%s) rendered as %q, want bare", h, typ, got)
			}
		}
	}
	artifact := scopeFillLine("GOOGLE_PLAY_APP_ID", "ai.x.grok.bot")
	if !strings.Contains(artifact, "ai.x.grok.bot") || !strings.Contains(artifact, "GOOGLE_PLAY_APP_ID") {
		t.Fatalf("artifact line lost its type: %q", artifact)
	}
	if !strings.Contains(artifact, "NOT a hostname") {
		t.Fatalf("artifact line does not warn against host derivation: %q", artifact)
	}
	exe := scopeFillLine("DOWNLOADABLE_EXECUTABLES", "Grok Bot Desktop")
	if !strings.Contains(exe, "DOWNLOADABLE_EXECUTABLES") {
		t.Fatalf("executable line lost its type: %q", exe)
	}
}
