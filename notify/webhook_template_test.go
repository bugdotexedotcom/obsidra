package notify

import (
	"context"
	"reflect"
	"sort"
	"strings"
	"testing"
)

// This file pins the **capability boundary** of the generic webhook template.
//
// This is the only place in the package where a user-supplied string is evaluated as code, so
// what it can and cannot do has to be clear, and tests have to fix those properties -- otherwise
// someone later adds a method to the template context, or a readFile to the FuncMap, and the
// capability surface grows silently while the diff looks like a harmless little function.

// TestTemplateContextHasNoMethods is the most important one.
//
// text/template calls exported methods ({{.Foo}} fetches a field or calls a method). So as soon
// as the template context can reach **any** type with exported methods, those methods are
// exposed to the template author. This feature's context is deliberately pure data (exported
// fields only, zero methods).
//
// If this fails: someone added a method to webhookTemplateData / webhookItem. Before allowing it,
// think through whether the template could use that method to read something that should not be
// exposed.
func TestTemplateContextHasNoMethods(t *testing.T) {
	for _, v := range []any{webhookTemplateData{}, webhookItem{}} {
		typ := reflect.TypeOf(v)
		if n := typ.NumMethod(); n != 0 {
			var names []string
			for i := 0; i < n; i++ {
				names = append(names, typ.Method(i).Name)
			}
			t.Fatalf("%s exposes %d methods (%s): text/template can call them, "+
				"which hands their capabilities to the template author", typ.Name(), n, strings.Join(names, ", "))
		}
	}
}

// TestTemplateFuncsAreMinimal pins the set of functions exposed to templates.
//
// Every extra function in the FuncMap is one more capability. Currently only json / jsons, whose
// job is to serialise values into JSON fragments -- no file reads, no requests, no command
// execution.
func TestTemplateFuncsAreMinimal(t *testing.T) {
	var got []string
	for name := range webhookTemplateFuncs {
		got = append(got, name)
	}
	sort.Strings(got)
	want := []string{"json", "jsons"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("the template function set changed: got %v, expected %v. Before adding a function, confirm it "+
			"does not widen the capability surface (no file access, no network requests, no command execution)", got, want)
	}
}

// TestTemplateCannotReachUnknownData covers out-of-bounds access from a template: reaching for
// something that does not exist must fail rather than echo something, and the failure must not
// leak internal data.
func TestTemplateCannotReachUnknownData(t *testing.T) {
	_, err := renderWebhookBody(`{"x": {{.Environment}}, "y": {{.Env}}}`, singleMsg())
	if err == nil {
		t.Fatal("accessing a non-existent field should fail")
	}
	// The error must not contain real content from the template context (finding title/summary).
	for _, leak := range []string{"SQL injection", "parameter id"} {
		if strings.Contains(err.Error(), leak) {
			t.Errorf("the template error leaked message content %q: %v", leak, err)
		}
	}
}

// TestTemplateRenderFailsPermanently: a broken template is a configuration error and a retry
// will not heal it. If it were treated as retryable, one bad template would burn three backoff
// rounds on every delivery.
func TestTemplateRenderFailsPermanently(t *testing.T) {
	cfg := map[string]any{
		"url":           "https://example.com/hook",
		"body_template": `{{.Items.`,
	}
	if err := (webhookChannel{}).Validate(cfg); err == nil {
		t.Fatal("a template syntax error should be caught while saving")
	}
	// Even bypassing validation and sending directly, it must be classified permanent rather
	// than retried over and over.
	_, err := (webhookChannel{}).Send(context.Background(), cfg, singleMsg())
	if err == nil || !IsPermanent(err) {
		t.Fatalf("a bad template should be permanent, got %v", err)
	}
}

// TestTemplateCanOnlyProduceJSON covers the "the rendered result must be valid JSON" constraint.
// It also blocks the "use a template to generate plain text and drive some other protocol" kind
// of use.
func TestTemplateCanOnlyProduceJSON(t *testing.T) {
	// A legal template passes.
	ok := map[string]any{"url": "https://example.com/hook", "body_template": `{"t":{{json .Title}}}`}
	if err := (webhookChannel{}).Validate(ok); err != nil {
		t.Fatalf("a legal template should pass validation: %v", err)
	}
	// Rendering non-JSON must be refused (rather than sent verbatim).
	bad := map[string]any{"url": "http://127.0.0.1:1/hook", "body_template": `not json {{.Count}}`}
	_, err := (webhookChannel{}).Send(context.Background(), bad, singleMsg())
	if err == nil || !IsPermanent(err) {
		t.Fatalf("rendering non-JSON should be permanent, got %v", err)
	}
	if !strings.Contains(err.Error(), "valid JSON") {
		t.Errorf("the error message should say it is a JSON problem, got %v", err)
	}
}
