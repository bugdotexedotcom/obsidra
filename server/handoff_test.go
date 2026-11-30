package server

import (
	"strings"
	"testing"
)

func TestClipHandoff(t *testing.T) {
	if got := clipHandoff("  short note  "); got != "short note" {
		t.Fatalf("clipHandoff = %q", got)
	}
	long := strings.Repeat("x", 5000)
	got := clipHandoff(long)
	if len([]rune(got)) > 4000+len(" ... (truncated)") {
		t.Fatalf("clipHandoff did not truncate: %d runes", len([]rune(got)))
	}
}
