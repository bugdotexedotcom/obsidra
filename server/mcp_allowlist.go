package server

// mcpToolAllowed decides which tools an MCP server may expose to agents.
//
// Restricted servers are listed here; anything else passes through. 2captcha is
// captcha-only because its scraping/search tools were blocked from its egress on
// our targets (13 scrape_page calls: 0 content). grizzly-sms keeps its explicit
// SMS surface.
var mcpToolAllowlist = map[string]map[string]bool{
	"2captcha": {
		"mcp__2captcha__list_captcha_types":    true,
		"mcp__2captcha__solve_captcha":         true,
		"mcp__2captcha__detect_captcha":        true,
		"mcp__2captcha__solve_captcha_on_page": true,
		"mcp__2captcha__captcha_report":        true,
		"mcp__2captcha__captcha_balance":       true,
		"mcp__2captcha__get_job":               true,
	},
	"grizzly-sms": {
		"mcp__grizzly-sms__get_balance":    true,
		"mcp__grizzly-sms__get_countries":  true,
		"mcp__grizzly-sms__get_prices":     true,
		"mcp__grizzly-sms__get_services":   true,
		"mcp__grizzly-sms__get_status":     true,
		"mcp__grizzly-sms__set_status":     true,
		"mcp__grizzly-sms__request_number": true,
		"mcp__grizzly-sms__get_wallet":     true,
	},
}

func mcpToolAllowed(serverName, toolName string) bool {
	allow, restricted := mcpToolAllowlist[serverName]
	if !restricted {
		return true
	}
	return allow[toolName]
}

// mcpToolsDeferred reports whether a server's tool schemas are withheld from the
// prompt (deferred, discoverable via SearchExtraTools). SMS tooling is small and
// decision-critical for phone-gated signups, and withholding its schema meant
// workers only ever saw names and made zero calls; it stays directly visible.
// Captcha, browser and program APIs stay deferred to keep the prompt lean.
func mcpToolsDeferred(serverName string) bool {
	return serverName != "grizzly-sms"
}
