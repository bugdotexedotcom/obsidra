package agent

import (
	"strings"
	"testing"
)

func TestSandboxIdentitySeparatesTasksAndSessions(t *testing.T) {
	a := SandboxIdentityForTask("/data", 412, "/data/tasks/412/i1")
	b := SandboxIdentityForTask("/data", 413, "/data/tasks/413/i1")
	if a.UID == b.UID {
		t.Fatalf("task uids collide: %d", a.UID)
	}
	if a.UID < sandboxTaskUIDBase || a.UID >= sandboxTaskUIDBase+sandboxTaskUIDSpan {
		t.Fatalf("task uid out of range: %d", a.UID)
	}
	if a.UID == 0 || a.GID == 0 {
		t.Fatal("sandbox must never be root")
	}
	s1 := SandboxIdentityForSession("/data", "conv-1", "/data/sessions/conv-1")
	s2 := SandboxIdentityForSession("/data", "conv-2", "/data/sessions/conv-2")
	if s1.UID == s2.UID {
		t.Fatalf("session uids collide: %d", s1.UID)
	}
	if s1.UID < sandboxSessionUIDBase || s1.UID >= sandboxSessionUIDBase+sandboxSessionUIDSpan {
		t.Fatalf("session uid out of range: %d", s1.UID)
	}
	env := strings.Join(a.Env(), "\n")
	for _, want := range []string{"__OBSIDRA_SBX_UID=", "__OBSIDRA_SBX_HOME=", "__OBSIDRA_SBX_ROOT="} {
		if !strings.Contains(env, want) {
			t.Fatalf("sandbox env missing %q: %s", want, env)
		}
	}
}
