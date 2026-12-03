package server

import (
	"strings"
	"testing"
)

func TestBuildMobileInputShellLineScrollLongpressAndGuards(t *testing.T) {
	// Scroll down (positive deltaY drags content up: y2 < y1)
	line, err := buildMobileInputShellLine(mobileInputRequest{Action: "scroll", X: 540, Y: 960, DeltaY: 420})
	if err != nil || line != "input swipe 540 960 540 540 180" {
		t.Fatalf("scroll line=%q err=%v", line, err)
	}
	// Zero scroll rejected
	if _, err := buildMobileInputShellLine(mobileInputRequest{Action: "scroll", X: 540, Y: 960}); err == nil {
		t.Fatal("expected zero-delta scroll to be rejected")
	}
	// Longpress holds at same coordinates for >=650ms
	lp, err := buildMobileInputShellLine(mobileInputRequest{Action: "longpress", X: 300, Y: 700})
	if err != nil || lp != "input swipe 300 700 300 700 650" {
		t.Fatalf("longpress line=%q err=%v", lp, err)
	}
	// Notifications & rotate
	if n, err := buildMobileInputShellLine(mobileInputRequest{Action: "notifications"}); err != nil || !strings.Contains(n, "expand-notifications") {
		t.Fatalf("notifications=%q err=%v", n, err)
	}
	if r, err := buildMobileInputShellLine(mobileInputRequest{Action: "rotate"}); err != nil || !strings.Contains(r, "user_rotation") {
		t.Fatalf("rotate=%q err=%v", r, err)
	}
	// Package name regex guards against shell injection
	if !mobilePackageRe.MatchString("com.paylite.uat") {
		t.Fatal("expected valid package name to match")
	}
	for _, bad := range []string{"com.a;id", "../etc", "com.a$(id)", "singleword"} {
		if mobilePackageRe.MatchString(bad) {
			t.Fatalf("expected invalid package %q to be rejected", bad)
		}
	}
}
