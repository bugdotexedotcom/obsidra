package server

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

var mobilePackageRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+$`)

// mobileInputPipe keeps a persistent `adb -s <serial> shell` stdin pipe open per active
// device so rapid taps, scrolls, and keystrokes do not fork a fresh adb process each time.
// Auto-closes after 90s of inactivity.
type mobileInputPipe struct {
	serial   string
	mu       sync.Mutex
	cmd      *exec.Cmd
	stdin    io.WriteCloser
	lastUsed time.Time
}

type mobileInputPipeHub struct {
	mu    sync.Mutex
	pipes map[string]*mobileInputPipe
}

var globalMobileInputPipes = &mobileInputPipeHub{pipes: map[string]*mobileInputPipe{}}

func (h *mobileInputPipeHub) get(serial string) *mobileInputPipe {
	h.mu.Lock()
	defer h.mu.Unlock()
	p := h.pipes[serial]
	if p == nil {
		p = &mobileInputPipe{serial: serial}
		h.pipes[serial] = p
	}
	return p
}

func (h *mobileInputPipeHub) closeSerial(serial string) {
	h.mu.Lock()
	p := h.pipes[serial]
	delete(h.pipes, serial)
	h.mu.Unlock()
	if p != nil {
		p.close()
	}
}

func (p *mobileInputPipe) close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.stdin != nil {
		_ = p.stdin.Close()
		p.stdin = nil
	}
	if p.cmd != nil && p.cmd.Process != nil {
		_ = p.cmd.Process.Kill()
		_ = p.cmd.Wait()
		p.cmd = nil
	}
}

func (p *mobileInputPipe) ensureOpenLocked(adbBin string) error {
	if p.stdin != nil && p.cmd != nil && p.cmd.Process != nil {
		if time.Since(p.lastUsed) < 90*time.Second {
			return nil
		}
		// Stale pipe: recycle cleanly.
		_ = p.stdin.Close()
		_ = p.cmd.Process.Kill()
		_ = p.cmd.Wait()
		p.stdin = nil
		p.cmd = nil
	}
	cmd := exec.Command(adbBin, "-s", p.serial, "shell")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		return err
	}
	p.cmd = cmd
	p.stdin = stdin
	p.lastUsed = time.Now()
	// Idle reaper goroutine closes the pipe cleanly after 95s of inactivity.
	go func(ref *exec.Cmd) {
		for {
			time.Sleep(30 * time.Second)
			p.mu.Lock()
			if p.cmd != ref {
				p.mu.Unlock()
				return
			}
			if time.Since(p.lastUsed) >= 95*time.Second {
				if p.stdin != nil {
					_ = p.stdin.Close()
					p.stdin = nil
				}
				if p.cmd.Process != nil {
					_ = p.cmd.Process.Kill()
					_ = p.cmd.Wait()
				}
				p.cmd = nil
				p.mu.Unlock()
				return
			}
			p.mu.Unlock()
		}
	}(cmd)
	return nil
}

func (p *mobileInputPipe) execLine(adbBin, shellLine string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.ensureOpenLocked(adbBin); err != nil {
		return err
	}
	if _, err := io.WriteString(p.stdin, shellLine+"\n"); err != nil {
		// One transparent reconnect if pipe broke mid-session.
		_ = p.stdin.Close()
		if p.cmd != nil && p.cmd.Process != nil {
			_ = p.cmd.Process.Kill()
			_ = p.cmd.Wait()
		}
		p.stdin = nil
		p.cmd = nil
		if err2 := p.ensureOpenLocked(adbBin); err2 != nil {
			return err2
		}
		if _, err3 := io.WriteString(p.stdin, shellLine+"\n"); err3 != nil {
			return err3
		}
	}
	p.lastUsed = time.Now()
	return nil
}

// buildMobileInputShellLine builds a safe, validated Android shell input command line for
// tap, longpress, swipe, scroll, text, key, notifications, collapse_notifications, and rotate.
func buildMobileInputShellLine(req mobileInputRequest) (string, error) {
	act := strings.ToLower(strings.TrimSpace(req.Action))
	switch act {
	case "tap":
		if req.X < 0 || req.Y < 0 || req.X > 10000 || req.Y > 10000 {
			return "", fmt.Errorf("tap coordinates out of bounds")
		}
		return fmt.Sprintf("input tap %d %d", req.X, req.Y), nil
	case "longpress":
		if req.X < 0 || req.Y < 0 || req.X > 10000 || req.Y > 10000 {
			return "", fmt.Errorf("longpress coordinates out of bounds")
		}
		dur := req.DurationMs
		if dur < 350 {
			dur = 650
		}
		if dur > 4000 {
			dur = 4000
		}
		return fmt.Sprintf("input swipe %d %d %d %d %d", req.X, req.Y, req.X, req.Y, dur), nil
	case "swipe":
		if req.X < 0 || req.Y < 0 || req.X2 < 0 || req.Y2 < 0 || req.X > 10000 || req.Y > 10000 || req.X2 > 10000 || req.Y2 > 10000 {
			return "", fmt.Errorf("swipe coordinates out of bounds")
		}
		dur := req.DurationMs
		if dur <= 0 {
			dur = 220
		}
		if dur > 3000 {
			dur = 3000
		}
		return fmt.Sprintf("input swipe %d %d %d %d %d", req.X, req.Y, req.X2, req.Y2, dur), nil
	case "scroll":
		if req.X < 0 || req.Y < 0 || req.X > 10000 || req.Y > 10000 {
			return "", fmt.Errorf("scroll anchor out of bounds")
		}
		dx := clampInt(req.DeltaX, -1200, 1200)
		dy := clampInt(req.DeltaY, -1600, 1600)
		if dx == 0 && dy == 0 {
			return "", fmt.Errorf("scroll requires non-zero delta_x or delta_y")
		}
		// Scrolling down (positive wheel deltaY) drags content UP (y2 < y1).
		x1 := max(10, req.X)
		y1 := max(10, req.Y)
		x2 := max(10, min(10000, x1-dx))
		y2 := max(10, min(10000, y1-dy))
		dur := req.DurationMs
		if dur <= 0 {
			dur = 180
		}
		if dur > 1000 {
			dur = 1000
		}
		return fmt.Sprintf("input swipe %d %d %d %d %d", x1, y1, x2, y2, dur), nil
	case "key":
		kc := strings.ToLower(strings.TrimSpace(req.Keycode))
		if kc == "wake" {
			return "input keyevent 224", nil
		}
		if kc == "menu" {
			return "input keyevent 82", nil
		}
		if mapped, ok := allowedKeycodes[kc]; ok {
			return "input keyevent " + mapped, nil
		}
		if n, err := strconv.Atoi(kc); err == nil && n >= 0 && n <= 350 {
			return "input keyevent " + strconv.Itoa(n), nil
		}
		return "", fmt.Errorf("unsupported keycode %q", req.Keycode)
	case "text":
		txt := req.Text
		if txt == "" || len(txt) > 512 {
			return "", fmt.Errorf("text must be 1..512 characters")
		}
		for _, r := range txt {
			if r < 32 || r > 126 {
				return "", fmt.Errorf("text must be printable ASCII")
			}
		}
		return "input text " + escapeADBInputText(txt), nil
	case "notifications":
		return "cmd statusbar expand-notifications", nil
	case "collapse_notifications":
		return "cmd statusbar collapse", nil
	case "rotate":
		return "settings put system accelerometer_rotation 0; r=$(settings get system user_rotation); if [ \"$r\" = \"1\" ]; then settings put system user_rotation 0; else settings put system user_rotation 1; fi", nil
	default:
		return "", fmt.Errorf("unsupported action %q", req.Action)
	}
}

func clampInt(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func (s *Server) registerMobileControlRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/mobile/device/apps", s.mobileDeviceApps)
	mux.HandleFunc("POST /api/mobile/device/app-action", s.mobileDeviceAppAction)
	mux.HandleFunc("POST /api/mobile/device/install-apk", s.mobileDeviceInstallAPK)
}

func (s *Server) mobileDeviceApps(w http.ResponseWriter, r *http.Request) {
	serial, err := verifyActiveADBSerial(r.Context(), r.URL.Query().Get("serial"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	adbBin, err := exec.LookPath("adb")
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "adb binary not found")
		return
	}
	out, err := runADBQuick(r.Context(), adbBin, 15*time.Second, "-s", serial, "shell", "pm", "list", "packages", "-3")
	if err != nil {
		writeErr(w, http.StatusBadGateway, "failed listing apps: "+out)
		return
	}
	var pkgs []string
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "package:") {
			pkg := strings.TrimSpace(strings.TrimPrefix(line, "package:"))
			if pkg != "" {
				pkgs = append(pkgs, pkg)
			}
		}
	}
	sort.Strings(pkgs)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "serial": serial, "packages": pkgs})
}

func (s *Server) mobileDeviceAppAction(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Serial  string `json:"serial"`
		Package string `json:"package"`
		Action  string `json:"action"` // launch | stop | clear | uninstall
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json body")
		return
	}
	serial, err := verifyActiveADBSerial(r.Context(), req.Serial)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	pkg := strings.TrimSpace(req.Package)
	if !mobilePackageRe.MatchString(pkg) {
		writeErr(w, http.StatusBadRequest, "invalid Android package name")
		return
	}
	adbBin, err := exec.LookPath("adb")
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "adb binary not found")
		return
	}
	var out string
	switch strings.ToLower(strings.TrimSpace(req.Action)) {
	case "launch":
		out, err = runADBQuick(r.Context(), adbBin, 15*time.Second, "-s", serial, "shell", "monkey", "-p", pkg, "-c", "android.intent.category.LAUNCHER", "1")
	case "stop":
		out, err = runADBQuick(r.Context(), adbBin, 15*time.Second, "-s", serial, "shell", "am", "force-stop", pkg)
	case "clear":
		out, err = runADBQuick(r.Context(), adbBin, 20*time.Second, "-s", serial, "shell", "pm", "clear", pkg)
	case "uninstall":
		out, err = runADBQuick(r.Context(), adbBin, 30*time.Second, "-s", serial, "uninstall", pkg)
	default:
		writeErr(w, http.StatusBadRequest, "action must be launch, stop, clear, or uninstall")
		return
	}
	if err != nil {
		writeErr(w, http.StatusBadGateway, "app action failed: "+out)
		return
	}
	globalMobileStreams.notifyInput(serial)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "serial": serial, "package": pkg, "action": req.Action})
}

func (s *Server) mobileDeviceInstallAPK(w http.ResponseWriter, r *http.Request) {
	// Cap upload to 350 MB for large fintech/game APKs.
	r.Body = http.MaxBytesReader(w, r.Body, 350<<20)
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid multipart upload: "+err.Error())
		return
	}
	serial, err := verifyActiveADBSerial(r.Context(), r.FormValue("serial"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	file, hdr, err := r.FormFile("file")
	if err != nil {
		writeErr(w, http.StatusBadRequest, "missing APK file field")
		return
	}
	defer file.Close()
	ext := strings.ToLower(filepath.Ext(hdr.Filename))
	if ext != ".apk" && ext != ".xapk" && ext != ".apks" {
		writeErr(w, http.StatusBadRequest, "file must be .apk, .xapk, or .apks")
		return
	}
	tmpDir, err := os.MkdirTemp("", "obsidra-ui-apk-*")
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	defer os.RemoveAll(tmpDir)
	dst := filepath.Join(tmpDir, "upload"+ext)
	outF, err := os.Create(dst)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	n, cerr := io.Copy(outF, file)
	_ = outF.Close()
	if cerr != nil {
		writeErr(w, http.StatusInternalServerError, cerr.Error())
		return
	}
	if err := installMobileArtifactViaADB(r.Context(), serial, dst); err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	globalMobileStreams.notifyInput(serial)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"serial":   serial,
		"filename": hdr.Filename,
		"bytes":    n,
	})
}
