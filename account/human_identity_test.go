package account

import (
	"strings"
	"testing"
)

func TestGenerateHumanEmailLocalLooksOrdinary(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 200; i++ {
		local := GenerateHumanEmailLocal()
		if local == "" || strings.ContainsAny(local, " +@\t") {
			t.Fatalf("invalid local: %q", local)
		}
		lower := strings.ToLower(local)
		for _, bad := range []string{"obsidra", "pentest", "test", "bot", "spam", "admin", "1337", "hacker"} {
			if strings.Contains(lower, bad) {
				t.Fatalf("local %q contains suspicious marker %q", local, bad)
			}
		}
		seen[local] = true
	}
	if len(seen) < 30 {
		t.Fatalf("generator produced only %d unique locals in 200 draws", len(seen))
	}
}
