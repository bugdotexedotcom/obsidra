package server

import (
	"errors"
	"fmt"
	"testing"
	"time"
)

// TestNetworkBlockParksThePlatform: when a platform is unreachable at the dial level
// while everything else answers, retrying on the normal cadence deepens the block. The
// poller must park it for a while instead.
func TestNetworkBlockParksThePlatform(t *testing.T) {
	cases := []string{
		`listing programs: bugcrowd: /auth/session: Get "https://bugcrowd.com/auth/session": dial tcp 151.101.194.132:443: i/o timeout`,
		`hackerone: dial tcp: lookup api.hackerone.com: no route to host`,
		`bugcrowd: read tcp: connection refused`,
		`listing programs: hackenproof: fetching sitemap: Get "https://hackenproof.com/sitemap.xml": EOF`,
		`hackerone: GET https://api.hackerone.com/v1/hackers/programs: unexpected EOF`,
		`read tcp: connection reset by peer`,
	}
	for _, msg := range cases {
		delay, park := retryDelayForError(errors.New(msg))
		if !park {
			t.Fatalf("must park on %q", msg)
		}
		if delay < 30*time.Minute {
			t.Fatalf("delay for %q = %v, want a long park", msg, delay)
		}
	}
	// An ordinary platform error keeps the normal cadence.
	if _, park := retryDelayForError(fmt.Errorf("listing programs: bad status 500")); park {
		t.Fatal("a 500 must not park the platform")
	}
}
