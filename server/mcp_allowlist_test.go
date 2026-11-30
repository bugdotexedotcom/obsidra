package server

import "testing"

func TestMCPToolAllowlist(t *testing.T) {
	// 2captcha: the captcha group is admitted, the scraping/search/batch tools are not.
	for _, tool := range []string{
		"mcp__2captcha__solve_captcha",
		"mcp__2captcha__solve_captcha_on_page",
		"mcp__2captcha__detect_captcha",
		"mcp__2captcha__list_captcha_types",
		"mcp__2captcha__captcha_report",
		"mcp__2captcha__captcha_balance",
		"mcp__2captcha__get_job",
	} {
		if !mcpToolAllowed("2captcha", tool) {
			t.Fatalf("%s should be admitted", tool)
		}
	}
	for _, tool := range []string{
		"mcp__2captcha__scrape_page",
		"mcp__2captcha__scrape_pages",
		"mcp__2captcha__search_web",
		"mcp__2captcha__discover_urls",
		"mcp__2captcha__extract",
		"mcp__2captcha__parse_pages",
		"mcp__2captcha__create_dataset",
	} {
		if mcpToolAllowed("2captcha", tool) {
			t.Fatalf("%s should be blocked", tool)
		}
	}
	// grizzly: its SMS surface stays available.
	for _, tool := range []string{"mcp__grizzly-sms__get_balance", "mcp__grizzly-sms__request_number", "mcp__grizzly-sms__get_status", "mcp__grizzly-sms__set_status"} {
		if !mcpToolAllowed("grizzly-sms", tool) {
			t.Fatalf("%s should be admitted", tool)
		}
	}
	// Unrestricted servers are unaffected.
	if !mcpToolAllowed("other-server", "mcp__other-server__anything") {
		t.Fatal("non-restricted server lost a tool")
	}
}
