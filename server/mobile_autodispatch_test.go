package server

import (
	"strings"
	"testing"
)

// TestMobileTargetFromText: the description contract — a package or APK/IPA is enough,
// while ordinary web targets and domains must never be mistaken for mobile.
func TestMobileTargetFromText(t *testing.T) {
	cases := []struct {
		text string
		want string
	}{
		{"Authorized lab: /app/data/lab/InsecureBankv2.apk on emulator-5554", "/app/data/lab/InsecureBankv2.apk"},
		{"Download https://example.com/builds/App-release.apk and test it", "https://example.com/builds/App-release.apk"},
		{"package: com.android.insecurebankv2", "com.android.insecurebankv2"},
		{"app id = com.example.paynow", "com.example.paynow"},
		{"Android app com.android.insecurebankv2 on our emulator", "com.android.insecurebankv2"},
		{"Mobile target owasp.mstg.uncrackable1 on the test device", "owasp.mstg.uncrackable1"},
		{"test https://portal.vipprefered.com and api.vipprefered.com for IDOR", ""},
		{"Find vulnerabilities in example.com web application", ""},
		{"scope: cert.portal.vipprefered.com and www-cert.playercashadvantage.com", ""},
		// K Health policy prose says "mobile application" while the table entry is a
		// hostname; patientgpt.pennmedicine.k must not become a package.
		{"| URL | patientgpt.pennmedicine.k-test.connect-visit.com | critical | yes | yes | Our mobile application is freely available", ""},
		// Live Task #4 regression (LG UPlus Bug Bounty): Korean .co.kr web domains and
		// URLs/wildcards next to "mobile applications" must never be mistaken for packages.
		{"LG UPlus mobile applications: uplus.co.kr, onsalemobile.uplus.co.kr, utvmobile.lguplus.co.kr, https://api.plasmascan.to/v1", ""},
		{"Mobile app program scope: *.portal.example.co.uk and app.shop.jp and api.company.tech", ""},
		{"", ""},
	}
	for _, c := range cases {
		if got := mobileTargetFromText(c.text); got != c.want {
			t.Errorf("mobileTargetFromText(%q) = %q, want %q", c.text, got, c.want)
		}
	}
}

// TestMaybeAutoDispatchMobileIdempotent: a task that names a mobile target gets the lane
// exactly once (marker setting), while a task without one is never dispatched.
func TestMaybeAutoDispatchMobileIdempotent(t *testing.T) {
	f := newAPIFixture(t)
	s := &Server{m: &Manager{pg: f.pg}}
	// The agent must exist: seeding also proves the earlier migrations still apply.
	s.seedMobilePentestAgent()
	cleanup := func(id string) {
		_, _ = f.pg.Exec(`DELETE FROM settings WHERE key=$1`, "mobile_auto_dispatch_task_"+id)
	}
	t.Cleanup(func() {
		cleanup("9901")
		cleanup("9902")
	})

	mobileTask := &Task{ID: "9901", Description: "Authorized lab: APK /app/data/lab/InsecureBankv2.apk on emulator-5554", Goal: ""}
	s.maybeAutoDispatchMobile(mobileTask)
	s.maybeAutoDispatchMobile(mobileTask) // a second creation path must not double-dispatch
	if v, _, _ := f.pg.GetSetting("mobile_auto_dispatch_task_9901"); v != "true" {
		t.Fatalf("auto-dispatch marker not set, got %q", v)
	}

	webTask := &Task{ID: "9902", Description: "Test https://portal.example.com for IDOR", Goal: ""}
	s.maybeAutoDispatchMobile(webTask)
	if v, _, _ := f.pg.GetSetting("mobile_auto_dispatch_task_9902"); v == "true" {
		t.Fatal("a non-mobile task was dispatched to the mobile lane")
	}

	explicit := &Task{ID: "9901", Description: "APK /app/data/lab/x.apk - call request_mobile_pentest yourself", Goal: ""}
	// even with the marker cleared, an explicit instruction must win
	if _, err := f.pg.Exec(`DELETE FROM settings WHERE key='mobile_auto_dispatch_task_9901'`); err != nil {
		t.Fatal(err)
	}
	s.maybeAutoDispatchMobile(explicit)
	if v, _, _ := f.pg.GetSetting("mobile_auto_dispatch_task_9901"); strings.TrimSpace(v) == "true" {
		t.Fatal("explicit request_mobile_pentest instruction was auto-dispatched anyway")
	}
}
