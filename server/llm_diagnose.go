package server

import "strings"

// Provider diagnostic codes. The UI switches on these instead of pattern-matching
// provider prose, so a new provider quirk becomes one table entry here rather than
// a guessing game in the browser.
const (
	DiagOK           = ""              // no failure
	DiagAuthMissing  = "auth_missing"  // the request carried no usable key
	DiagAuthInvalid  = "auth_invalid"  // the provider rejected the key
	DiagModelUnknown = "model_unknown" // the model id does not exist there
	DiagForbidden    = "forbidden"     // the key may not use this model/endpoint
	DiagRateLimited  = "rate_limited"  // quota/throttle
	DiagTimeout      = "timeout"       // no answer in time
	DiagUnreachable  = "base_url_unreachable"
	DiagEndpoint404  = "endpoint_not_found" // wrong base URL, or a format that host does not serve
	DiagUnknown      = "unknown"
)

// providerDiagnosis is one classified failure: a stable code plus the sentence the
// form should show next to the field that has to change.
type providerDiagnosis struct {
	Code string `json:"code"`
	Hint string `json:"hint"`
}

// diagnostics maps a provider's own error text to a code and an instruction. Every
// rule below is grounded in an error this deployment actually received; keep it that
// way — add a rule when a real failure shows up, not speculatively.
func diagnoseProviderError(err string) providerDiagnosis {
	e := strings.ToLower(err)
	switch {
	case e == "":
		return providerDiagnosis{Code: DiagUnknown, Hint: "The provider failed without a message."}
	// "Missing Authentication header" is OpenRouter/Cloudflare answering a bearer
	// token that is not a key at all; "Invalid API-key" is a key it recognises and
	// rejects. Both mean the same thing to the form: fix the key field.
	case strings.Contains(e, "missing authentication") || strings.Contains(e, "no auth"):
		return providerDiagnosis{Code: DiagAuthMissing,
			Hint: "This provider received no usable key. Paste the full API key (leave the field empty only to keep the stored one)."}
	case strings.Contains(e, "invalid api key") || strings.Contains(e, "invalid api-key") ||
		strings.Contains(e, "incorrect api key") || strings.Contains(e, "unauthorized"):
		return providerDiagnosis{Code: DiagAuthInvalid,
			Hint: "The provider rejected the key. Paste the full API key again."}
	case strings.Contains(e, "not a valid model") || strings.Contains(e, "model_not_found") ||
		strings.Contains(e, "does not exist") && strings.Contains(e, "model"):
		return providerDiagnosis{Code: DiagModelUnknown,
			Hint: "That model id does not exist on this provider. Pick one from the model list (refresh it next to the Model field)."}
	case strings.Contains(e, "403") || strings.Contains(e, "forbidden"):
		return providerDiagnosis{Code: DiagForbidden,
			Hint: "The key is accepted but may not use this model or endpoint."}
	case strings.Contains(e, "429") || strings.Contains(e, "rate limit") || strings.Contains(e, "quota"):
		return providerDiagnosis{Code: DiagRateLimited,
			Hint: "Rate limited or out of quota: lower this profile's rate limits or try later."}
	case strings.Contains(e, "deadline") || strings.Contains(e, "timeout") || strings.Contains(e, "timed out"):
		return providerDiagnosis{Code: DiagTimeout,
			Hint: "The provider did not answer in time. Check Base URL and proxy."}
	case strings.Contains(e, "connection refused") || strings.Contains(e, "no such host") ||
		strings.Contains(e, "dial ") || strings.Contains(e, "x509") || strings.Contains(e, "certificate"):
		return providerDiagnosis{Code: DiagUnreachable,
			Hint: "The endpoint could not be reached. Check Base URL, TLS and proxy."}
	case strings.Contains(e, "404") || strings.Contains(e, "not found"):
		return providerDiagnosis{Code: DiagEndpoint404,
			Hint: "The host answered 404: the Base URL or the Format does not match this provider. Use a preset."}
	case strings.Contains(e, "401"):
		return providerDiagnosis{Code: DiagAuthInvalid,
			Hint: "The provider rejected the credentials (401). Paste the full API key again."}
	case strings.Contains(e, "400"):
		return providerDiagnosis{Code: DiagUnknown,
			Hint: "The provider rejected the request (400). Check the model id and Base URL."}
	}
	return providerDiagnosis{Code: DiagUnknown, Hint: ""}
}
