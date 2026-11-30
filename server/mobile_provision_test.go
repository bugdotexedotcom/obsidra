package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

// TestEnsureMobileDevicePackage: the platform asks the host agent for a device for a package
// name (no operator action), with the configured token.
func TestEnsureMobileDevicePackage(t *testing.T) {
	f := newAPIFixture(t)
	s := &Server{m: &Manager{pg: f.pg, dir: t.TempDir()}}
	var gotToken, gotBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/ensure" {
			http.NotFound(w, r)
			return
		}
		gotToken = r.Header.Get("X-Obsidra-Device-Token")
		var req mobileDeviceRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		gotBody = req.Package
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "serial": "emulator-5554", "package": "com.example.pay"})
	}))
	defer srv.Close()
	if err := f.pg.SetSetting(settingMobileDeviceAgentURL, srv.URL); err != nil {
		t.Fatal(err)
	}
	if err := f.pg.SetSetting(settingMobileDeviceAgentToken, "secret"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = f.pg.Exec(`DELETE FROM settings WHERE key IN ($1,$2)`, settingMobileDeviceAgentURL, settingMobileDeviceAgentToken)
	})

	dev, err := s.ensureMobileDevice(context.Background(), "com.example.pay", "9001")
	if err != nil {
		t.Fatal(err)
	}
	if dev == nil || dev.Serial != "emulator-5554" || dev.Package != "com.example.pay" {
		t.Fatalf("device = %+v", dev)
	}
	if gotToken != "secret" || gotBody != "com.example.pay" {
		t.Fatalf("agent saw token=%q package=%q", gotToken, gotBody)
	}
}

// TestEnsureMobileDeviceDownloadsAPK: an APK URL in the description is downloaded into the
// shared data dir and handed to the agent as a data-root-relative path.
func TestEnsureMobileDeviceDownloadsAPK(t *testing.T) {
	f := newAPIFixture(t)
	dir := t.TempDir()
	s := &Server{m: &Manager{pg: f.pg, dir: dir}}
	apkSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("PK-fake-apk"))
	}))
	defer apkSrv.Close()
	var gotAPK string
	agentSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req mobileDeviceRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		gotAPK = req.APK
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "serial": "emulator-5556"})
	}))
	defer agentSrv.Close()
	if err := f.pg.SetSetting(settingMobileDeviceAgentURL, agentSrv.URL); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = f.pg.Exec(`DELETE FROM settings WHERE key=$1`, settingMobileDeviceAgentURL) })

	dev, err := s.ensureMobileDevice(context.Background(), apkSrv.URL+"/app.apk", "9002")
	if err != nil {
		t.Fatal(err)
	}
	if dev == nil || dev.Serial != "emulator-5556" {
		t.Fatalf("device = %+v", dev)
	}
	if gotAPK != "mobile/task-9002.apk" {
		t.Fatalf("agent got apk path %q", gotAPK)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "mobile", "task-9002.apk"))
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != "PK-fake-apk" {
		t.Fatalf("downloaded apk = %q", raw)
	}
}

// TestEnsureMobileDeviceUnconfigured: without a host agent the platform keeps the old
// behaviour (use whatever device is reachable) instead of failing dispatch.
func TestEnsureMobileDeviceUnconfigured(t *testing.T) {
	f := newAPIFixture(t)
	s := &Server{m: &Manager{pg: f.pg}}
	_, _ = f.pg.Exec(`DELETE FROM settings WHERE key=$1`, settingMobileDeviceAgentURL)
	dev, err := s.ensureMobileDevice(context.Background(), "com.example.pay", "9003")
	if err != nil || dev != nil {
		t.Fatalf("dev=%v err=%v", dev, err)
	}
}
