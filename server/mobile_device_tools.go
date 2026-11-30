package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	actool "obsidra-sdk/tool"
)

// Device lifecycle tools. The operator does not open or close emulators, and the platform
// does not decide the device's lifetime for an agent: the workers do. mobile_ensure_device
// boots/reuses a device on demand; mobile_shutdown_device stops it when the work is done.
const settingMobileDeviceShutdownPath = "/release"

func (s *Server) toolMobileEnsureDevice() actool.CoreTool {
	return wrTool("mobile_ensure_device",
		"Get a ready Android device without any operator action: the platform boots a headless emulator (or reuses the pool), installs the artifact named in the task description, and returns the adb serial plus the recording-proxy/CA details. Call this when you need a device; never claim a device is impossible while this tool exists.",
		objSchema(map[string]any{
			"task_id": strParam("current task id (from the task context)"),
			"app":     strParam("optional: package name or APK/IPA path or URL; omit to use the mobile target named in this task's description"),
		}, "task_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				TaskID string `json:"task_id"`
				App    string `json:"app"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input"), nil
			}
			taskID := strings.TrimSpace(a.TaskID)
			if taskID == "" {
				return actool.Errorf("task_id is required"), nil
			}
			app := strings.TrimSpace(a.App)
			if app == "" {
				t, ok := s.m.Task(taskID)
				if !ok {
					return actool.Errorf("task not found: " + taskID), nil
				}
				app = mobileTargetFromText(t.Description + "\n" + t.Goal)
			}
			if app == "" {
				return actool.Errorf("no mobile target in this task; pass app=<package or APK path/URL>"), nil
			}
			dev, err := s.ensureMobileDevice(ctx, app, taskID)
			if err != nil {
				return actool.Errorf("device provisioning failed: " + err.Error()), nil
			}
			if dev == nil || dev.Serial == "" {
				return actool.Errorf("no host device agent is configured; the platform cannot provision a device right now"), nil
			}
			pkg := dev.Package
			if pkg == "" {
				pkg = app
			}
			return actool.Text(fmt.Sprintf("Device ready: %s (platform-provisioned, package %s).\nUse it via ADB_SERVER_SOCKET (adb -s %s ...) and the mobile_* tools with device=%s.\nRecording proxy for the API behind the app: device-side http_proxy 10.0.2.2:8788; CA /app/data/traffic/_ca/mitmproxy-ca-cert.cer (install + unpin before HTTPS capture).\nWhen your mobile work is finished, call mobile_shutdown_device(serial=%s) so the host stops it.", dev.Serial, pkg, dev.Serial, dev.Serial, dev.Serial)), nil
		})
}

func (s *Server) toolMobileShutdownDevice() actool.CoreTool {
	return wrTool("mobile_shutdown_device",
		"Stop the Android device the platform provisioned for this task. Use it when mobile work is finished (and no other worker needs it); the operator does not manage device lifecycle and the platform will boot a fresh one on the next mobile_ensure_device call.",
		objSchema(map[string]any{
			"task_id": strParam("current task id"),
			"serial":  strParam("adb serial returned by mobile_ensure_device"),
			"reason":  strParam("optional: why the device can be released"),
		}, "task_id", "serial"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				TaskID string `json:"task_id"`
				Serial string `json:"serial"`
				Reason string `json:"reason"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input"), nil
			}
			serial := strings.TrimSpace(a.Serial)
			if serial == "" {
				return actool.Errorf("serial is required"), nil
			}
			if err := s.releaseMobileDevice(ctx, serial); err != nil {
				return actool.Errorf("releasing the device: " + err.Error()), nil
			}
			return actool.Text("Device " + serial + " stopped; the next mobile_ensure_device call will boot or reuse another one."), nil
		})
}

// releaseMobileDevice asks the host device agent to shut down a provisioned serial.
func (s *Server) releaseMobileDevice(ctx context.Context, serial string) error {
	base, token := s.mobileDeviceAgentConfig()
	if base == "" {
		return fmt.Errorf("no host device agent configured")
	}
	body, _ := json.Marshal(map[string]any{"serial": serial, "shutdown": true})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+settingMobileDeviceShutdownPath, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("X-Obsidra-Device-Token", token)
	}
	resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("device agent refused release (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	return nil
}
