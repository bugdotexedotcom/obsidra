package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	settingMobileDeviceAgentURL   = "mobile_device_agent_url"
	settingMobileDeviceAgentToken = "mobile_device_agent_token"
	mobileProvisionTimeout        = 7 * time.Minute
)

// provisionedMobileDevice is what the host device agent returns: a ready, booted adb
// serial (with the artifact installed when one was given).
type provisionedMobileDevice struct {
	Serial  string
	Package string
}

type mobileDeviceRequest struct {
	APK     string `json:"apk,omitempty"`
	Package string `json:"package,omitempty"`
	AVD     string `json:"avd,omitempty"`
}

type mobileDeviceResponse struct {
	OK      bool   `json:"ok"`
	Serial  string `json:"serial"`
	Package string `json:"package"`
	Error   string `json:"error"`
}

// mobileDeviceAgentConfig returns the configured host device agent (empty = not configured,
// in which case dispatch behaves as before: use whatever device is already reachable).
func (s *Server) mobileDeviceAgentConfig() (base, token string) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return "", ""
	}
	if v, _, _ := s.m.pg.GetSetting(settingMobileDeviceAgentURL); strings.TrimSpace(v) != "" {
		base = strings.TrimRight(strings.TrimSpace(v), "/")
	}
	if v, _, _ := s.m.pg.GetSetting(settingMobileDeviceAgentToken); v != "" {
		token = v
	}
	return base, token
}

// ensureMobileDevice asks the host device agent to boot/pool an emulator and install the
// artifact the description named. That is what removes the "open an emulator yourself"
// step from the operator's workflow: the platform owns device provisioning, the operator
// only names a package or an APK. It returns (nil, nil) when no device agent is configured.
func (s *Server) ensureMobileDevice(ctx context.Context, appRef, taskID string) (*provisionedMobileDevice, error) {
	base, token := s.mobileDeviceAgentConfig()
	if base == "" {
		return nil, nil
	}
	ref := strings.TrimSpace(appRef)
	if ref == "" {
		return nil, fmt.Errorf("no mobile target to provision")
	}
	var req mobileDeviceRequest
	lower := strings.ToLower(ref)
	switch {
	case strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://"):
		if !strings.HasSuffix(strings.TrimSuffix(lower, "/"), ".apk") {
			return nil, fmt.Errorf("only .apk URLs can be provisioned automatically, got %q", ref)
		}
		rel, err := s.downloadProvisionalAPK(ctx, ref, taskID)
		if err != nil {
			return nil, fmt.Errorf("downloading the APK for provisioning: %w", err)
		}
		req.APK = rel
	case strings.HasSuffix(lower, ".apk"):
		req.APK = s.dataRelativePath(ref)
	default:
		req.Package = ref
	}
	body, _ := json.Marshal(req)
	pctx, cancel := context.WithTimeout(ctx, mobileProvisionTimeout)
	defer cancel()
	httpReq, err := http.NewRequestWithContext(pctx, http.MethodPost, base+"/ensure", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if token != "" {
		httpReq.Header.Set("X-Obsidra-Device-Token", token)
	}
	client := &http.Client{Timeout: mobileProvisionTimeout}
	resp, err := client.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("host device agent unreachable at %s: %w", base, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var out mobileDeviceResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("device agent returned unreadable response (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	if resp.StatusCode != http.StatusOK || !out.OK || strings.TrimSpace(out.Serial) == "" {
		msg := strings.TrimSpace(out.Error)
		if msg == "" {
			msg = strings.TrimSpace(string(raw))
		}
		return nil, fmt.Errorf("device agent refused provisioning (HTTP %d): %s", resp.StatusCode, msg)
	}
	return &provisionedMobileDevice{Serial: out.Serial, Package: out.Package}, nil
}

// downloadProvisionalAPK fetches an APK URL into the shared data dir so the host-side
// device agent can install it. The returned path is relative to the data root.
func (s *Server) downloadProvisionalAPK(ctx context.Context, url, taskID string) (string, error) {
	data := s.m.DataDir()
	if data == "" {
		return "", fmt.Errorf("no platform data directory configured")
	}
	dir := filepath.Join(data, "mobile")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	name := "task-" + sanitizeTaskFileID(taskID) + ".apk"
	dest := filepath.Join(dir, name)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "ObsidraDeviceProvisioner/1.0")
	resp, err := (&http.Client{Timeout: 3 * time.Minute}).Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("HTTP %d from %s", resp.StatusCode, url)
	}
	f, err := os.Create(dest)
	if err != nil {
		return "", err
	}
	if _, err := io.Copy(f, io.LimitReader(resp.Body, 512<<20)); err != nil {
		f.Close()
		os.Remove(dest)
		return "", err
	}
	if err := f.Close(); err != nil {
		os.Remove(dest)
		return "", err
	}
	return filepath.ToSlash(filepath.Join("mobile", name)), nil
}

// dataRelativePath maps a container path under the data dir to the host-relative path the
// device agent understands; anything else is passed through unchanged.
func (s *Server) dataRelativePath(p string) string {
	data := s.m.DataDir()
	if data == "" {
		return p
	}
	if abs, err := filepath.Abs(p); err == nil {
		if dabs, derr := filepath.Abs(data); derr == nil {
			if rel, rerr := filepath.Rel(dabs, abs); rerr == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				return filepath.ToSlash(rel)
			}
		}
	}
	return p
}

func sanitizeTaskFileID(id string) string {
	var b strings.Builder
	for _, r := range id {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "unknown"
	}
	return b.String()
}
