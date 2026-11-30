package programs

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"
)

// TestBugcrowdLive is opt-in: it needs a real `_bugcrowd_session` cookie in
// BUGCROWD_SESSION. A unit suite must not talk to bugcrowd.com, so it is skipped
// everywhere the environment variable is unset, including CI.
func TestBugcrowdLive(t *testing.T) {
	session := strings.TrimSpace(os.Getenv("BUGCROWD_SESSION"))
	if session == "" {
		t.Skip("set BUGCROWD_SESSION to run the live bugcrowd test")
	}
	c := NewBugcrowdClient(session)
	c.MinInterval = 2 * time.Second

	programs, err := c.ListPrograms(context.Background())
	if err != nil {
		t.Fatalf("ListPrograms: %v", err)
	}
	if len(programs) == 0 {
		t.Fatal("live listing returned no programs")
	}
	if err := c.InviteError(); err != nil {
		t.Fatalf("pending invitations degraded on a live session: %v", err)
	}
	handle := programs[0].Handle
	items, detail, err := c.FetchScopesWithDetail(context.Background(), handle)
	if err != nil {
		t.Fatalf("FetchScopesWithDetail(%s): %v", handle, err)
	}
	if !detail.BountyFetched {
		t.Fatalf("document for %s did not report a bounty read", handle)
	}
	t.Logf("live: %d programs, %d scope entries for %s", len(programs), len(items), handle)
}
