package jsroute

import (
	"testing"
)

func TestExtractLazyChunkAndMapURLsFindsDynamicImportsChunksAndSourceMap(t *testing.T) {
	js := []byte(`
		const loadAdmin = () => import("./chunks/admin-panel.9f8a12.js");
		const nextChunk = "/_next/static/chunks/pages/billing-deadbeef.js";
		const ignored = "https://cdn.example.com/app.css";
		//# sourceMappingURL=app.bundle.js.map
	`)
	got := ExtractLazyChunkAndMapURLs(js, "https://app.example.com/static/js/app.bundle.js")
	have := map[string]bool{}
	for _, u := range got {
		have[u] = true
	}
	for _, want := range []string{
		"https://app.example.com/static/js/chunks/admin-panel.9f8a12.js",
		"https://app.example.com/_next/static/chunks/pages/billing-deadbeef.js",
		"https://app.example.com/static/js/app.bundle.js.map",
	} {
		if !have[want] {
			t.Fatalf("missing lazy/map URL %q in %v", want, got)
		}
	}
}

func TestExtractRouteSpecsExtractsJSONBodyParamsFromFetchAndAxios(t *testing.T) {
	js := []byte(`
		fetch("/api/v2/org/invite", { method: "POST", body: JSON.stringify({ email: e, role: "member", org_id: oid }) });
		axios.patch("/api/v2/users/profile", { display_name: n, is_admin: false });
	`)
	specs := ExtractRouteSpecs(js, "api.example.com", "/app.js")
	byKey := map[string]RouteSpec{}
	for _, sp := range specs {
		byKey[sp.Method+" "+sp.Path] = sp
	}
	inv, ok := byKey["POST /api/v2/org/invite"]
	if !ok {
		t.Fatalf("missing POST /api/v2/org/invite in %+v", specs)
	}
	gotParams := map[string]string{}
	for _, p := range inv.Params {
		gotParams[p["name"].(string)] = p["location"].(string)
	}
	if gotParams["role"] != "json_path" || gotParams["org_id"] != "json_path" {
		t.Fatalf("POST /api/v2/org/invite params = %+v, want role & org_id as json_path", inv.Params)
	}

	prof, ok := byKey["PATCH /api/v2/users/profile"]
	if !ok {
		t.Fatalf("missing PATCH /api/v2/users/profile in %+v", specs)
	}
	pParams := map[string]string{}
	for _, p := range prof.Params {
		pParams[p["name"].(string)] = p["location"].(string)
	}
	if pParams["is_admin"] != "json_path" {
		t.Fatalf("PATCH /api/v2/users/profile params = %+v, want is_admin as json_path", prof.Params)
	}
}

func TestExtractOpenAPIRouteSpecsParsesVerbsParamsAndJSONSchemaBody(t *testing.T) {
	spec := []byte(`{
		"openapi": "3.0.3",
		"servers": [{"url": "https://api.example.com/v2"}],
		"paths": {
			"/invoices/{id}": {
				"get": {
					"parameters": [
						{"name": "id", "in": "path"},
						{"name": "X-Tenant-ID", "in": "header"}
					]
				},
				"patch": {
					"requestBody": {
						"content": {
							"application/json": {
								"schema": {
									"type": "object",
									"properties": {
										"status": {"type": "string"},
										"amount_cents": {"type": "integer"}
									}
								}
							}
						}
					}
				}
			}
		}
	}`)
	routes := ExtractOpenAPIRouteSpecs(spec, "fallback.example.com")
	if len(routes) != 2 {
		t.Fatalf("OpenAPI routes = %d (%+v), want 2", len(routes), routes)
	}
	byKey := map[string]RouteSpec{}
	for _, r := range routes {
		byKey[r.Method+" "+r.Host+r.Path] = r
	}
	getR, ok := byKey["GET api.example.com/v2/invoices/{id}"]
	if !ok {
		t.Fatalf("missing GET route in %+v", routes)
	}
	foundHeader := false
	for _, p := range getR.Params {
		if p["name"] == "X-Tenant-ID" && p["location"] == "header" {
			foundHeader = true
		}
	}
	if !foundHeader {
		t.Fatalf("GET route missing header param X-Tenant-ID: %+v", getR.Params)
	}
	patchR, ok := byKey["PATCH api.example.com/v2/invoices/{id}"]
	if !ok {
		t.Fatalf("missing PATCH route in %+v", routes)
	}
	foundBody := false
	for _, p := range patchR.Params {
		if p["name"] == "amount_cents" && p["location"] == "json_path" {
			foundBody = true
		}
	}
	if !foundBody {
		t.Fatalf("PATCH route missing json_path param amount_cents: %+v", patchR.Params)
	}
}

func TestExtractGraphQLIntrospectionRoutesExtractsOperationsAndArgs(t *testing.T) {
	body := []byte(`{
		"data": {
			"__schema": {
				"mutationType": {"name": "Mutation"},
				"types": [
					{
						"name": "Mutation",
						"fields": [
							{
								"name": "updateUserRole",
								"args": [{"name": "userId"}, {"name": "role"}]
							}
						]
					}
				]
			}
		}
	}`)
	routes := ExtractGraphQLIntrospectionRoutes(body, "https://api.example.com/graphql")
	if len(routes) != 1 {
		t.Fatalf("GraphQL routes = %+v, want 1", routes)
	}
	if routes[0].Method != "POST" || routes[0].Host != "api.example.com" || routes[0].Path != "/graphql" {
		t.Fatalf("unexpected GraphQL route: %+v", routes[0])
	}
	names := map[string]string{}
	for _, p := range routes[0].Params {
		names[p["name"].(string)] = p["location"].(string)
	}
	if names["updateUserRole.userId"] != "graphql" || names["updateUserRole.role"] != "graphql" {
		t.Fatalf("GraphQL params = %+v, want updateUserRole.userId & role as graphql", routes[0].Params)
	}
}
