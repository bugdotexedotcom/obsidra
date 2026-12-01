package jsroute

import (
	"reflect"
	"testing"
)

// Fixture shaped like the captured bundles: ExtJS url configs, fetch calls, template
// literals, webpack chunk references and static assets that must be ignored.
const bundle = `
Ext.define('App.view.Login', { config: { url: '/DCPAPI/v1/Invoice/OBRE9363' } });
fetch('/api/v1/merchants/login?x=1', {method:'POST'});
axios.get('/mfa/api/profile');
this.store.proxy.url = '/router/api/kiosks';
var chunk = __webpack_require__("./chunk-1a2b3c.js");
extend('x', './app/view/Login.js');
var css = '/static/app.7f3a.css';
var img = 'https://cdn.example.test/assets/logo.png';
var ext = 'https://apim-api-cert-eus2-001.azure-api.net/logs';
var svc = '/API/Service.asmx?WSDL';
var uuid = '/patronportal/onboarding/v1/profile/550e8400-e29b-41d4-a716-446655440000';
`

func TestExtractRoutes(t *testing.T) {
	got := ExtractRoutes([]byte(bundle), "/DCPAdmin/app.js")
	want := []string{
		"/API/Service.asmx",
		"/DCPAPI/v1/Invoice/OBRE9363",
		"/api/v1/merchants/login",
		"/logs",
		"/mfa/api/profile",
		"/patronportal/onboarding/v1/profile/{uuid}",
		"/router/api/kiosks",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("routes = %#v\nwant %#v", got, want)
	}
}

func TestExtractRoutesRelativeResolution(t *testing.T) {
	js := []byte(`fetch('../api/v1/patrons'); x='./signin'; y='/a/b/';`)
	got := ExtractRoutes(js, "/sdk/main.f6aaaf92.js")
	want := []string{"/a/b", "/api/v1/patrons", "/sdk/signin"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("relative routes = %#v, want %#v", got, want)
	}
}

func TestExtractRoutesRejectsCodeFragments(t *testing.T) {
	js := []byte(`x='/*'; y='/='; z='/>'; ok='/api/v1/real';`)
	got := ExtractRoutes(js, "/app.js")
	want := []string{"/api/v1/real"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("routes = %#v, want %#v", got, want)
	}
}

func TestExtractScriptURLsResolvesAndFilters(t *testing.T) {
	html := []byte(`<html><head>
<script src="/sdk/main.f6aaaf92.js"></script>
<script src="https://identity.5.azurestaticapps.net/app.js" defer></script>
<link rel="modulepreload" href="/sdk/chunk-1.js">
<link rel="stylesheet" href="/sdk/app.css">
<script src="data:text/javascript,void(0)"></script>
</head></html>`)
	got := ExtractScriptURLs(html, "https://cert-api.portal.example.test/sdk/index.html")
	want := []string{
		"https://cert-api.portal.example.test/sdk/main.f6aaaf92.js",
		"https://identity.5.azurestaticapps.net/app.js",
		"https://cert-api.portal.example.test/sdk/chunk-1.js",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("scripts = %#v, want %#v", got, want)
	}
}

func TestExtractRouteSpecsPreservesAuthorityMethodAndQueryParams(t *testing.T) {
	js := []byte(`
		fetch('/api/v1/merchants/login?redirect_uri=1&mode=sso', {method:'POST'});
		axios.patch('https://api.partner.example.test/v2/users/999?notify=true');
		axios.get('/mfa/api/profile');
	`)
	specs := ExtractRouteSpecs(js, "app.example.test", "/bundle.js")
	byKey := map[string]RouteSpec{}
	for _, s := range specs {
		byKey[s.Method+" "+s.Host+s.Path] = s
	}

	login, ok := byKey["POST app.example.test/api/v1/merchants/login"]
	if !ok {
		t.Fatalf("missing POST app.example.test/api/v1/merchants/login in %+v", specs)
	}
	if len(login.Params) != 2 {
		t.Fatalf("login params = %+v, want redirect_uri and mode", login.Params)
	}

	partner, ok := byKey["PATCH api.partner.example.test/v2/users/{id}"]
	if !ok {
		t.Fatalf("cross-origin authority or PATCH method lost: %+v", specs)
	}
	if len(partner.Params) != 1 || partner.Params[0]["name"] != "notify" {
		t.Fatalf("partner params = %+v, want notify", partner.Params)
	}
}
