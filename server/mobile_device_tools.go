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

// Device lifecycle tools. The operator does not open or close emulators or SSH tunnels,
// and the platform does not decide the device's lifetime for an agent: the workers do.
// mobile_ensure_device provisions/reuses a cloud real device or local emulator on demand;
// mobile_shutdown_device cleanly releases it (closing cloud SSH tunnels without destroying
// the remote VM, or stopping a local emulator).
const settingMobileDeviceShutdownPath = "/release"

func (s *Server) toolMobileEnsureDevice() actool.CoreTool {
	return wrTool("mobile_ensure_device",
		"Get a ready Android device without any operator action: the platform connects a registered cloud real device (self-healing SSH->ADB tunnel with adb reverse proxy) or boots/reuses a local emulator, installs the artifact named in the task description, and returns the adb serial plus exact recording-proxy/CA details. Call this when you need a device; never claim a device is impossible while this tool exists.",
		objSchema(map[string]any{
			"task_id":   strParam("current task id (from the task context)"),
			"app":       strParam("optional: package name or APK/IPA path or URL; omit to use the mobile target named in this task's description"),
			"prefer":    strParam("optional: auto (default, prefers healthy cloud real device then local emulator), cloud (require cloud real device), or local (require local emulator/USB)"),
			"device_id": strParam("optional: explicit registered cloud device id to attach"),
		}, "task_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				TaskID   string `json:"task_id"`
				App      string `json:"app"`
				Prefer   string `json:"prefer"`
				DeviceID string `json:"device_id"`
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
			dev, err := s.ensureMobileDeviceWithOptions(ctx, app, taskID, a.Prefer, a.DeviceID)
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
			return actool.Text(formatProvisionedDeviceMessage(dev, pkg)), nil
		})
}

func formatProvisionedDeviceMessage(dev *provisionedMobileDevice, pkg string) string {
	var b strings.Builder
	kind := dev.DeviceType
	if kind == "" {
		kind = "local_emulator"
	}
	if kind == "cloud_real" {
		metaDesc := formatDeviceMetaSummary(dev.Meta)
		if dev.DeviceID != "" {
			fmt.Fprintf(&b, "Device ready: %s (cloud real device %s%s, package %s).\n", dev.Serial, dev.DeviceID, metaDesc, pkg)
		} else {
			fmt.Fprintf(&b, "Device ready: %s (cloud real device%s, package %s).\n", dev.Serial, metaDesc, pkg)
		}
		fmt.Fprintf(&b, "Use it via ADB_SERVER_SOCKET (adb -s %s ...) and the mobile_* tools with device=%s.\n", dev.Serial, dev.Serial)
		proxy := dev.DeviceProxy
		if proxy == "" {
			proxy = "127.0.0.1:8788"
		}
		fmt.Fprintf(&b, "Recording proxy for the API behind the app: ALREADY routed via adb reverse tcp:8788 -> device-side http_proxy %s (do NOT use 10.0.2.2 on cloud devices). CA: /app/data/traffic/_ca/mitmproxy-ca-cert.cer.\n", proxy)
		fmt.Fprintf(&b, "When your mobile work is finished, call mobile_shutdown_device(task_id=..., serial=%s) to clear proxy/reverse rules, release the lease, and close the SSH tunnel cleanly (the cloud VM is preserved).", dev.Serial)
		return b.String()
	}

	metaDesc := formatDeviceMetaSummary(dev.Meta)
	fmt.Fprintf(&b, "Device ready: %s (platform-provisioned %s%s, package %s).\n", dev.Serial, kind, metaDesc, pkg)
	fmt.Fprintf(&b, "Use it via ADB_SERVER_SOCKET (adb -s %s ...) and the mobile_* tools with device=%s.\n", dev.Serial, dev.Serial)
	proxy := dev.DeviceProxy
	if proxy == "" {
		proxy = "10.0.2.2:8788"
	}
	fmt.Fprintf(&b, "Recording proxy for the API behind the app: device-side http_proxy %s; CA /app/data/traffic/_ca/mitmproxy-ca-cert.cer (install + unpin before HTTPS capture).\n", proxy)
	if dev.CloudFallbackReason != "" {
		fmt.Fprintf(&b, "Note: cloud device fallback occurred (%s); running on local device.\n", dev.CloudFallbackReason)
	}
	fmt.Fprintf(&b, "When your mobile work is finished, call mobile_shutdown_device(serial=%s) so the host stops it.", dev.Serial)
	return b.String()
}

func formatDeviceMetaSummary(meta map[string]any) string {
	if len(meta) == 0 {
		return ""
	}
	var parts []string
	mfr, _ := meta["manufacturer"].(string)
	mdl, _ := meta["model"].(string)
	if mfr != "" || mdl != "" {
		parts = append(parts, strings.TrimSpace(mfr+" "+mdl))
	}
	if rel, _ := meta["android_version"].(string); rel != "" {
		parts = append(parts, "Android "+rel)
	}
	if abi, _ := meta["abi"].(string); abi != "" {
		parts = append(parts, abi)
	}
	if rooted, ok := meta["rooted"].(bool); ok {
		if rooted {
			parts = append(parts, "rooted=true")
		} else {
			parts = append(parts, "rooted=false")
		}
	}
	if len(parts) == 0 {
		return ""
	}
	return " [" + strings.Join(parts, ", ") + "]"
}

func (s *Server) toolMobileShutdownDevice() actool.CoreTool {
	return wrTool("mobile_shutdown_device",
		"Release the Android device the platform provisioned for this task. On cloud real devices this clears proxy/reverse rules, stops frida-server, releases the lease, and closes the SSH tunnel without destroying the remote VM. On local emulators it stops the emulator. Use it when mobile work is finished.",
		objSchema(map[string]any{
			"task_id":         strParam("current task id"),
			"serial":          strParam("adb serial returned by mobile_ensure_device"),
			"cleanup_package": strParam("optional: package name whose app data should be cleared on release"),
			"reason":          strParam("optional: why the device can be released"),
		}, "task_id", "serial"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				TaskID         string `json:"task_id"`
				Serial         string `json:"serial"`
				CleanupPackage string `json:"cleanup_package"`
				Reason         string `json:"reason"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input"), nil
			}
			serial := strings.TrimSpace(a.Serial)
			if serial == "" {
				return actool.Errorf("serial is required"), nil
			}
			relResp, err := s.releaseMobileDeviceWithDetails(ctx, serial, strings.TrimSpace(a.TaskID), strings.TrimSpace(a.CleanupPackage))
			if err != nil {
				return actool.Errorf("releasing the device: " + err.Error()), nil
			}
			if dt, _ := relResp["device_type"].(string); dt == "cloud_real" {
				return actool.Text("Cloud device " + serial + " cleaned (proxy/reverse/frida cleared) and released; SSH tunnel closed and pad remains registered for the next mobile_ensure_device call."), nil
			}
			return actool.Text("Device " + serial + " stopped; the next mobile_ensure_device call will boot or reuse another one."), nil
		})
}

// releaseMobileDevice asks the host device agent to release/shut down a provisioned serial.
func (s *Server) releaseMobileDevice(ctx context.Context, serial string) error {
	_, err := s.releaseMobileDeviceWithDetails(ctx, serial, "", "")
	return err
}

func (s *Server) releaseMobileDeviceWithDetails(ctx context.Context, serial, taskID, cleanupPkg string) (map[string]any, error) {
	base, token := s.mobileDeviceAgentConfig()
	if base == "" {
		return nil, fmt.Errorf("no host device agent configured")
	}
	payload := map[string]any{
		"serial":       serial,
		"shutdown":     true,
		"close_tunnel": true,
	}
	if taskID != "" {
		payload["task_id"] = taskID
	}
	if cleanupPkg != "" {
		payload["cleanup_package"] = cleanupPkg
	}
	body, _ := json.Marshal(payload)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+settingMobileDeviceShutdownPath, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("X-Obsidra-Device-Token", token)
	}
	resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("device agent refused release (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	return out, nil
}
