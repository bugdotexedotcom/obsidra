package programs

import "testing"

func TestBugcrowdPlatformLabel(t *testing.T) {
	if PlatformBugcrowd != "bugcrowd" {
		t.Fatalf("PlatformBugcrowd = %q, want the stable stored id", PlatformBugcrowd)
	}
	if got := PlatformLabel(PlatformBugcrowd); got != "Bugcrowd" {
		t.Fatalf("PlatformLabel = %q, want Bugcrowd", got)
	}
}
