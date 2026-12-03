package mobileanalysis

import (
	"archive/zip"
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func buildTestZip(t *testing.T, files map[string][]byte) string {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, content := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(content); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "app.apk")
	if err := os.WriteFile(p, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestAnalyzeXamarinXAPKAndRegionsLikeFindings(t *testing.T) {
	// Nested base.apk inside an XAPK bundle.
	var inner bytes.Buffer
	izw := zip.NewWriter(&inner)
	manifest := `<?xml version="1.0" encoding="utf-8"?>
<manifest package="com.regions.mobbanking" android:versionName="7.27.4.1">
  <uses-sdk android:minSdkVersion="29" android:targetSdkVersion="34"/>
  <uses-permission android:name="android.permission.INTERNET"/>
  <application android:allowBackup="true" android:debuggable="true">
    <activity android:name=".MainActivity" android:exported="true">
      <intent-filter>
        <action android:name="android.intent.action.VIEW"/>
        <category android:name="android.intent.category.BROWSABLE"/>
        <data android:scheme="regionsmobilebanking" android:host="oauth_complete"/>
      </intent-filter>
    </activity>
    <provider android:name=".LeakProvider" android:exported="true" android:authorities="com.regions.provider"/>
  </application>
</manifest>`
	nsc := `<network-security-config><base-config cleartextTrafficPermitted="true"><trust-anchors><certificates src="user"/></trust-anchors></base-config></network-security-config>`
	ilCode := `
		public static string MuleSoftClientSecret = "0cB9A21d1C724179805E48DB740FA20A";
		const api = "https://m3.regions.com/services/regions.account.api/v1/accounts/";
		const hdr = "X-Mobile-Ticket";
		AllowUniversalAccessFromFileURLs = true;
		BiometricPrompt.Authenticate(info);
	`
	for name, body := range map[string]string{
		"AndroidManifest.xml":             manifest,
		"res/xml/network_security_config.xml": nsc,
		"assemblies/assemblies.blob":      ilCode,
	} {
		w, _ := izw.Create(name)
		_, _ = w.Write([]byte(body))
	}
	_ = izw.Close()

	xapk := buildTestZip(t, map[string][]byte{
		"base.apk":          inner.Bytes(),
		"config.arm64.apk":  []byte("not-a-zip-split"),
	})

	rep, err := AnalyzeArchive(xapk, Options{})
	if err != nil {
		t.Fatalf("AnalyzeArchive failed: %v", err)
	}
	if rep.Platform != PlatformAndroid || rep.Framework != FrameworkXamarin {
		t.Fatalf("got platform=%q framework=%q, want android/xamarin", rep.Platform, rep.Framework)
	}
	if rep.PackageID != "com.regions.mobbanking" {
		t.Fatalf("PackageID = %q, want com.regions.mobbanking", rep.PackageID)
	}
	if len(rep.DeepLinks) == 0 || rep.DeepLinks[0].Scheme != "regionsmobilebanking" {
		t.Fatalf("expected regionsmobilebanking deep link, got %+v", rep.DeepLinks)
	}
	if len(rep.Secrets) == 0 {
		t.Fatalf("expected redacted client_secret_literal finding")
	}
	// Verify NO raw secret value leaks into findings or secrets output.
	for _, f := range rep.Findings {
		if strings.Contains(f.Snippet, "0cB9A21d1C724179805E48DB740FA20A") {
			t.Fatalf("raw secret leaked in finding snippet: %+v", f)
		}
	}
	hasAPI := false
	for _, u := range rep.APIEndpoints {
		if strings.Contains(u, "m3.regions.com/services/regions.account.api/v1/accounts/") {
			hasAPI = true
		}
	}
	if !hasAPI {
		t.Fatalf("expected m3.regions.com mobile API endpoint, got %+v", rep.APIEndpoints)
	}
	kinds := map[string]bool{}
	for _, f := range rep.Findings {
		kinds[f.Kind] = true
	}
	for _, want := range []string{
		"android_debuggable", "android_allow_backup", "android_trusts_user_ca",
		"android_nsc_cleartext", "exported_component_no_permission",
		"webview_dangerous_api", "biometric_without_keystore",
	} {
		if !kinds[want] {
			t.Errorf("missing expected finding kind %q; got %v", want, kinds)
		}
	}
}

func TestAnalyzeReactNativeExtractsJSBundleAndIOSIPA(t *testing.T) {
	rnAPK := buildTestZip(t, map[string][]byte{
		"classes.dex":               []byte("dex\n035\x00"),
		"assets/index.android.bundle": []byte(`const API = "https://mobile-api.acme.example/v2/wallet"; fetch(API + "/balance");`),
	})
	rep, err := AnalyzeArchive(rnAPK, Options{})
	if err != nil {
		t.Fatalf("RN AnalyzeArchive failed: %v", err)
	}
	if rep.Framework != FrameworkReactNative || len(rep.JSBundles) != 1 {
		t.Fatalf("expected react_native with 1 JS bundle, got framework=%q bundles=%d", rep.Framework, len(rep.JSBundles))
	}

	plist := `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>com.acme.wallet</string>
  <key>CFBundleShortVersionString</key><string>3.1.0</string>
  <key>NSAppTransportSecurity</key><dict><key>NSAllowsArbitraryLoads</key><true/></dict>
  <key>CFBundleURLTypes</key><array><dict><key>CFBundleURLSchemes</key><array><string>acmewallet</string></array></dict></array>
</dict></plist>`
	ent := `<plist><dict><key>get-task-allow</key><true/><key>com.apple.developer.associated-domains</key><array><string>applinks:wallet.acme.example</string></array></dict></plist>`
	ipa := buildTestZip(t, map[string][]byte{
		"Payload/Wallet.app/Info.plist":            []byte(plist),
		"Payload/Wallet.app/archived.entitlements": []byte(ent),
	})
	irep, err := AnalyzeArchive(ipa, Options{})
	if err != nil {
		t.Fatalf("iOS AnalyzeArchive failed: %v", err)
	}
	if irep.Platform != PlatformIOS || irep.PackageID != "com.acme.wallet" {
		t.Fatalf("unexpected iOS report: platform=%q pkg=%q", irep.Platform, irep.PackageID)
	}
	if len(irep.DeepLinks) < 2 {
		t.Fatalf("expected custom scheme + applinks deep links, got %+v", irep.DeepLinks)
	}
}
