package server

import (
	"testing"

	"obsidra/account"
)

func TestMatchH1GatewayForTaskMatchesDomainsAndProgramHandles(t *testing.T) {
	list := make([]H1Gateway, len(defaultH1Gateways))
	for i, g := range defaultH1Gateways {
		hydrateGatewayComputedFields(&g)
		list[i] = g
	}

	cases := []struct {
		text   string
		wantID string
	}{
		{"Target - https://api.ebay.com/v1/orders", "ebay"},
		{"Scope: *.mtb.com and onlinebanking.mandtbank.com", "mtbank"},
		{"--- Program: Justworks, Inc. BBP (hackerone) ---", "justworks"},
		{"Hunt https://hackerone.com/care scope", "care"},
		{"https://portal.upgrade.com/login", "upgrade"},
		{"Target - https://plasma.to/ and *.plasma.org", ""},
	}
	for _, tc := range cases {
		got := MatchH1GatewayForTask(list, tc.text)
		gotID := ""
		if got != nil {
			gotID = got.ID
		}
		if gotID != tc.wantID {
			t.Fatalf("MatchH1GatewayForTask(%q) = %q, want %q", tc.text, gotID, tc.wantID)
		}
	}
}

func TestExtractCloudflarePINFromSubjectAndBody(t *testing.T) {
	pin1, err := extractCloudflarePIN(account.Message{
		From:    "noreply@notify.cloudflare.com",
		Subject: "Your one-time PIN is 482913",
		Text:    "Enter the code to sign in.",
	})
	if err != nil || pin1 != "482913" {
		t.Fatalf("subject PIN = (%q, %v), want 482913", pin1, err)
	}

	pin2, err := extractCloudflarePIN(account.Message{
		From:    "noreply@notify.cloudflare.com",
		Subject: "Cloudflare Access Login Code",
		Text:    "Use this one-time code to continue: 907341\nExpires in 10 minutes.",
	})
	if err != nil || pin2 != "907341" {
		t.Fatalf("body PIN = (%q, %v), want 907341", pin2, err)
	}
}

func TestHydrateGatewayComputedFields(t *testing.T) {
	gw := H1Gateway{Name: "M&T Bank", TeamName: "efe31939ac434102b36c"}
	hydrateGatewayComputedFields(&gw)
	if gw.ID != "m-t-bank" || gw.ContainerName != "obsidra-warp-m-t-bank" || gw.ProxyURL != "socks5://obsidra-warp-m-t-bank:1080" {
		t.Fatalf("unexpected hydrated gateway: %+v", gw)
	}
}
