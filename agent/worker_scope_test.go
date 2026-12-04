package agent

import (
	"errors"
	"testing"

	"obsidra/db"
)

func TestFilterAuthorizedIntentAssetsFailsClosedOnScopeError(t *testing.T) {
	assets := []*db.Asset{
		{ID: 1, Type: "subdomain", Domain: "in-scope.example.com"},
		{ID: 2, Type: "subdomain", Domain: "db-error.example.com"},
		{ID: 3, Type: "subdomain", Domain: "out-of-scope.example.com"},
	}
	usable := filterAuthorizedIntentAssets(assets, func(host string) (bool, error) {
		switch host {
		case "in-scope.example.com":
			return true, nil
		case "db-error.example.com":
			return false, errors.New("connection pool exhausted")
		default:
			return false, nil
		}
	})
	if len(usable) != 1 || usable[0].ID != 1 {
		t.Fatalf("filterAuthorizedIntentAssets = %+v, want only asset #1 (fail closed on scope error)", usable)
	}
}
