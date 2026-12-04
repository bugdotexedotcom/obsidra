package mobileanalysis

import (
	"os"
	"path/filepath"
	"testing"
)

// Real CTF evidence (pay-lite-uat-v1.0.0.apk, React Native + Hermes):
//   - every non-vendor URL in the bundle was a Firebase RTDB host, but the greedy
//     host regex glued following bundle bytes onto the TLD:
//     https://paylite-sit.firebaseio.cominationBeforeClo
//     https://paylit-uat.firebaseio.com.android.voicemail.permission.WRITE
//     https://paylite-b182f.firebaseio.com.swmansion.reanimatedSupportErro…
//   - 451 developer.mozilla.org + w3.org + reactnavigation.org style doc URLs
//     dominated the endpoint list and hid those three real hosts.
func TestURLExtractionTrimsGluedBytesAndSeparatesVendorNoise(t *testing.T) {
	body := []byte(`var a="https://paylite-sit.firebaseio.cominationBeforeClo";` +
		`var b="https://paylit-uat.firebaseio.com.android.voicemail.permission.WRITE";` +
		`var c="https://paylite-b182f.firebaseio.com.swmansion.reanimatedSupportErro";` +
		`var d="https://developer.mozilla.org/en-US/docs/Web/API";` +
		`var e="https://reactnavigation.org/docs/getting-started";` +
		`var f="https://api.paylite.example/v1/auth/login";` +
		`var ip="http://136.228.160.228:8100/api/ebmb/service";` +
		`var proxy="http://10.0.2.2:8788/internal";` +
		`var g="https://notifee.app/react-native/docs/triggers#android-12-limitations";`)
	acc := newScanAccumulator()
	scanTextForMobileSignals(body, "assets/index.android.bundle", acc)
	rep := &MobileReport{}
	finalizeReport(rep, acc)

	got := map[string]bool{}
	for _, u := range rep.APIEndpoints {
		got[u] = true
	}
	for _, want := range []string{
		"https://paylite-sit.firebaseio.com",
		"https://paylit-uat.firebaseio.com",
		"https://paylite-b182f.firebaseio.com",
		"https://api.paylite.example/v1/auth/login",
		"http://136.228.160.228:8100/api/ebmb/service",
	} {
		if !got[want] {
			t.Errorf("missing cleaned endpoint %q; got %v", want, rep.APIEndpoints)
		}
	}
	if got["http://10.0.2.2:8788/internal"] {
		t.Errorf("emulator proxy IP 10.0.2.2 must never be reported as a backend endpoint")
	}
	for u := range got {
		if containsAny(u, "developer.mozilla.org", "reactnavigation.org", "notifee.app") {
			t.Errorf("vendor documentation URL must not be an endpoint: %q contains a vendor host", u)
		}
		if containsAny(u, ".comination", ".com.android", ".com.swmansion") {
			t.Errorf("endpoint kept glued bundle bytes: %q", u)
		}
	}

	// The three Firebase instances are the app's real backends: they must be offered
	// as scope candidates so the operator/planner can declare them.
	cands := map[string]bool{}
	for _, h := range rep.CandidateHosts {
		cands[h] = true
	}
	for _, want := range []string{"136.228.160.228", "paylite-sit.firebaseio.com", "paylit-uat.firebaseio.com", "paylite-b182f.firebaseio.com"} {
		if !cands[want] {
			t.Errorf("missing candidate backend host %q; got %v", want, rep.CandidateHosts)
		}
	}
	if cands["developer.mozilla.org"] {
		t.Errorf("vendor host leaked into candidate hosts: %v", rep.CandidateHosts)
	}
}

func TestIsVendorDocHostFiltersMobileAnalyticsAndAdSDKs(t *testing.T) {
	for _, noise := range []string{
		"privacy-sandbox.appsflyersdk.com",
		"inapps.appsflyer.com",
		"app.adjust.com",
		"api2.branch.io",
		"api.amplitude.com",
		"api.mixpanel.com",
		"o12345.ingest.sentry.io",
		"app-measurement.com",
		"googleads.g.doubleclick.net",
		"sdk.iad-01.braze.com",
		"appsflyer-skadnetwork.com",
		"js.stripe.com",
		"docs.privy.io",
		"docs.sentry.io",
		"maven.sumsub.com",
		"us-assets.i.posthog.com",
		"xmlpull.org",
		"api.moonpay.com",
	} {
		if !isVendorDocHost(noise) {
			t.Errorf("isVendorDocHost(%q) = false, want true", noise)
		}
	}
	for _, realBackend := range []string{"api.plasma.to", "pay-biz-bff.prod-use1.plasma.org", "ucrm.lguplus.co.kr"} {
		if isVendorDocHost(realBackend) {
			t.Errorf("isVendorDocHost(%q) = true, want false", realBackend)
		}
	}
}

// mobile_pipeline passes BOTH the apktool-decoded manifest path and the decoded
// directory; the directory walk re-parsed the same manifest, so every exported
// component was reported twice (18 rows for 9 components on the real APK).
func TestDecodedManifestIsNotParsedTwice(t *testing.T) {
	dir := t.TempDir()
	manifest := `<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.paylite.uat">
  <application android:usesCleartextTraffic="true">
    <activity android:name="com.paylite.MainActivity" android:exported="true">
      <intent-filter>
        <action android:name="android.intent.action.VIEW"/>
        <category android:name="android.intent.category.BROWSABLE"/>
        <data android:scheme="paylite"/>
      </intent-filter>
    </activity>
  </application>
</manifest>`
	path := filepath.Join(dir, "AndroidManifest.xml")
	if err := os.WriteFile(path, []byte(manifest), 0o600); err != nil {
		t.Fatal(err)
	}
	acc := newScanAccumulator()
	rep := &MobileReport{}
	parseAndroidManifestXML([]byte(manifest), path, rep, acc)
	scanDecodedDirectory(dir, rep, acc) // must not re-add the same manifest
	finalizeReport(rep, acc)

	if len(rep.ExportedComponents) != 1 {
		t.Fatalf("exported components = %d, want 1 (manifest parsed once): %+v", len(rep.ExportedComponents), rep.ExportedComponents)
	}
	if len(rep.DeepLinks) != 1 {
		t.Fatalf("deep links = %d, want 1: %+v", len(rep.DeepLinks), rep.DeepLinks)
	}
	n := 0
	for _, f := range rep.Findings {
		if f.Kind == "android_cleartext_traffic" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("cleartext-traffic finding reported %d times, want 1", n)
	}
}

func containsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		if len(sub) > 0 && len(s) >= len(sub) {
			for i := 0; i+len(sub) <= len(s); i++ {
				if s[i:i+len(sub)] == sub {
					return true
				}
			}
		}
	}
	return false
}
