package db

import "testing"

func TestParseTaskTargetsSingleVsWildcard(t *testing.T) {
	single := ParseTaskTargets("Test example.com for IDOR")
	if len(single) != 1 || single[0].Host != "example.com" || single[0].Wildcard {
		t.Fatalf("single target=%+v", single)
	}
	if taskTargetsAllow("example.com", single) != true || taskTargetsAllow("api.example.com", single) != false {
		t.Fatal("single target must not authorize subdomains")
	}
	wild := ParseTaskTargets("Scope: *.example.com and https://api.other.net/v1")
	if len(wild) != 2 {
		t.Fatalf("wildcard targets=%+v", wild)
	}
	if !taskTargetsAllow("api.example.com", wild) || taskTargetsAllow("evil.net", wild) {
		t.Fatal("wildcard must authorize exactly its subtree")
	}
}

func TestParseTaskTargetsIgnoresArtifactsAndPackages(t *testing.T) {
	for _, text := range []string{
		"Authorized lab APK: /app/data/uploads/AtomStore.apk",
		"package com.android.insecurebankv2 on emulator",
	} {
		if got := ParseTaskTargets(text); len(got) != 0 {
			t.Fatalf("%q produced targets %+v", text, got)
		}
	}
}
