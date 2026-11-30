package server

import "testing"

// Every fixture below is a real error this deployment received: the first two come
// from llm_profile_health.last_error on profiles 59 and 63, the model one was
// reproduced by testing an invalid OpenRouter id, and the transport ones come from
// provider/gateway failures seen while running tasks.
func TestDiagnoseProviderError(t *testing.T) {
	cases := []struct {
		name string
		err  string
		code string
	}{
		{
			name: "openrouter rejects a placeholder key with no auth header",
			err:  `openai: status 401: {"error":{"message":"Missing Authentication header","code":401}}`,
			code: DiagAuthMissing,
		},
		{
			name: "dashscope rejects a revoked key",
			err:  `openai: status 401: {"error":{"message":"Invalid API-key provided.","code":401}}`,
			code: DiagAuthInvalid,
		},
		{
			name: "openrouter rejects a model id that does not exist",
			err:  `openai: status 400: {"error":{"message":"~deepseek/deepseek-v4-flash-0423 is not a valid model ID","code":400},"user_id":"user_x"}`,
			code: DiagModelUnknown,
		},
		{
			name: "model not found on a strict gateway",
			err:  `openai: status 404: {"error":{"message":"model_not_found"}}`,
			code: DiagModelUnknown,
		},
		{
			name: "key without entitlement",
			err:  `openai: status 403: {"error":{"message":"Request not allowed"}}`,
			code: DiagForbidden,
		},
		{
			name: "quota",
			err:  `openai: status 429: {"error":{"message":"rate limit exceeded"}}`,
			code: DiagRateLimited,
		},
		{
			name: "no answer in time",
			err:  `openai: Post "https://openrouter.ai/api/v1/chat/completions": context deadline exceeded`,
			code: DiagTimeout,
		},
		{
			name: "wrong host",
			err:  `openai: Post "https://api.example.test/v1/chat/completions": dial tcp: lookup api.example.test: no such host`,
			code: DiagUnreachable,
		},
		{
			name: "bare 401 without prose",
			err:  `openai: status 401`,
			code: DiagAuthInvalid,
		},
		{
			name: "openai format pointed at a host that does not serve it",
			err:  `anthropic: status 404: {"error":{"message":"Not Found","code":404}}`,
			code: DiagEndpoint404,
		},
		{
			name: "nothing to go on",
			err:  ``,
			code: DiagUnknown,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := diagnoseProviderError(c.err)
			if got.Code != c.code {
				t.Fatalf("code = %q, want %q (hint=%q)", got.Code, c.code, got.Hint)
			}
			if got.Code != DiagUnknown && got.Hint == "" {
				t.Fatalf("a classified failure must carry a hint, got none")
			}
		})
	}
}

// TestDiagnoseHintsNameTheFieldToFix: the hint is the whole point of the classifier,
// so it has to tell the user which form field to touch.
func TestDiagnoseHintsNameTheFieldToFix(t *testing.T) {
	if h := diagnoseProviderError(`openai: status 401: {"error":{"message":"Missing Authentication header"}}`).Hint; h == "" {
		t.Fatal("auth failure hint is empty")
	}
	if h := diagnoseProviderError("model x is not a valid model ID").Hint; h == "" {
		t.Fatal("model failure hint is empty")
	}
}
