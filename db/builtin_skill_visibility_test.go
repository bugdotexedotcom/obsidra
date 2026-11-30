package db

import (
	"os"
	"path/filepath"
	"testing"
)

// TestHuntPackIsDefaultVisible: the deepened class skills ship visible to the
// built-in agents, and every default entry names a real skill directory. Without
// this, the class library is invisible until an operator toggles each skill.
func TestHuntPackIsDefaultVisible(t *testing.T) {
	if len(builtinSkillVisibilityHuntPack) != 74 {
		t.Fatalf("hunt pack has %d skills, want 74", len(builtinSkillVisibilityHuntPack))
	}
	for _, name := range builtinSkillVisibilityHuntPack {
		keys, ok := builtinSkillVisibility[name]
		if !ok {
			t.Errorf("hunt pack skill %q is not in builtinSkillVisibility", name)
			continue
		}
		got := map[string]bool{}
		for _, k := range keys {
			got[k] = true
		}
		for _, want := range []string{"auto", "pentest", "worker"} {
			if !got[want] {
				t.Errorf("hunt pack skill %q is not default-visible to %q", name, want)
			}
		}
		if _, err := os.Stat(filepath.Join("..", "skills", name, "SKILL.md")); err != nil {
			t.Errorf("hunt pack skill %q has no SKILL.md on disk: %v", name, err)
		}
	}
}

// TestDefaultVisibilityEntriesExist catches typos in any builtin default entry.
func TestDefaultVisibilityEntriesExist(t *testing.T) {
	for name := range builtinSkillVisibility {
		if _, err := os.Stat(filepath.Join("..", "skills", name, "SKILL.md")); err != nil {
			t.Errorf("builtinSkillVisibility names %q, which has no SKILL.md: %v", name, err)
		}
	}
}
