package browser

import (
	"encoding/json"
	"testing"
)

// The real Playwright MCP server (0.0.83) does not answer browser_evaluate with
// the bare value: it wraps it in a report. A live run against the real engine
// showed the agent receiving the whole markdown report instead of the JSON value,
// which broke every caller that unmarshals Evaluate's result. The captured text
// below is from that run.

const realPlaywrightEvaluateReport = "### Result\n{\n  \"userAgent\": \"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/155.0.0.0 Safari/537.36\",\n  \"webdriver\": false,\n  \"platform\": \"Linux x86_64\",\n  \"brands\": null,\n  \"hintsPlatform\": null,\n  \"hintsMobile\": null\n}\n### Ran Playwright code\n```js\nawait page.evaluate('() => (({\n\tuserAgent: navigator.userAgent,\n\twebdriver: navigator.webdriver === true,\n\tplatform: navigator.platform || \"\"\n}))');\n```"

func TestMCPEvaluateJSONExtractsTheResultFromARealPlaywrightReport(t *testing.T) {
	raw := mcpEvaluateJSON(realPlaywrightEvaluateReport)
	var probe map[string]any
	if err := json.Unmarshal(raw, &probe); err != nil {
		t.Fatalf("the result must be the JSON value, got %s: %v", raw, err)
	}
	if probe["platform"] != "Linux x86_64" {
		t.Fatalf("decoded probe = %v", probe)
	}
	if webdriver, ok := probe["webdriver"].(bool); !ok || webdriver {
		t.Fatalf("webdriver = %v, want false", probe["webdriver"])
	}
}

func TestMCPEvaluateJSONKeepsBareValuesWorking(t *testing.T) {
	// A server that answers with the bare value must keep working.
	for _, tc := range []struct{ in, want string }{
		{`{"a":1}`, `{"a":1}`},
		{`"text"`, `"text"`},
		{`[1,2]`, `[1,2]`},
		{`undefined`, `"undefined"`},
	} {
		if got := string(mcpEvaluateJSON(tc.in)); got != tc.want {
			t.Fatalf("mcpEvaluateJSON(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
