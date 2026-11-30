package programs

import (
	"strings"
	"testing"
)

// The project style bans em and en dashes, and the typographic minus sign looks the same.
// These strings reach the UI (history rows, bounty diffs), so they must stay ASCII.
func TestUserFacingTextHasNoTypographicDashes(t *testing.T) {
	texts := []string{
		TextDiff{Added: 12, Removed: 4, Changed: true}.Summary(),
		BountyTable{UseRange: true, Rows: []BountyRow{{Severity: "critical", Range: true, Min: 1000, Max: 5000}}}.CanonicalText(),
	}
	for _, text := range texts {
		if strings.ContainsAny(text, "\u2013\u2014\u2212") {
			t.Errorf("%q contains a typographic dash", text)
		}
	}
}
