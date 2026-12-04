package db

import "testing"

func TestScoreWildcardHostBoostsNonStandardPortAndLegacyGemsOverFlagshipWWW(t *testing.T) {
	www := &WildcardHostScore{
		Authority:      "www.example.com",
		HasLiveService: true,
		HTTPStatus:     200,
		TotalRoutes:    45,
		AppRoutes:      45,
	}
	ScoreWildcardHost(www)

	gemPort := &WildcardHostScore{
		Authority:        "stg-b2b.example.com",
		HasLiveService:   true,
		HTTPStatus:       200,
		NonStandardPorts: []int{8443},
	}
	ScoreWildcardHost(gemPort)

	if gemPort.Score <= www.Score {
		t.Fatalf("expected non-standard-port staging gem (%d) to outrank flagship www (%d)", gemPort.Score, www.Score)
	}
	foundPortTag := false
	for _, tag := range gemPort.NoveltyTags {
		if tag == "non_standard_port" {
			foundPortTag = true
		}
	}
	if !foundPortTag {
		t.Fatalf("expected non_standard_port novelty tag, got %v", gemPort.NoveltyTags)
	}
}
