package server

import (
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

type mobileBootstrapResult struct {
	Rooted        bool     `json:"rooted"`
	CAInstalled   bool     `json:"ca_installed"`
	CAHash        string   `json:"ca_hash,omitempty"`
	CAStore       string   `json:"ca_store,omitempty"`
	FridaRunning  bool     `json:"frida_running"`
	FridaEndpoint string   `json:"frida_endpoint,omitempty"`
	FridaPort     int      `json:"frida_port,omitempty"`
	Notes         []string `json:"notes,omitempty"`
}

// bootstrapMobileMITMAndFrida enables adbd root (when supported by the cloud/local image),
// installs Obsidra's mitmproxy CA into the Android system trust store (both Android 10-13
// /system/etc/security/cacerts and Android 14+ Conscrypt APEX mount namespaces), and starts
// the cached frida-server binary matching the device ABI with an adb forward reachable from
// the container at host.docker.internal:<port>. Best-effort: never aborts provisioning if
// a device lacks root or cached frida-server.
func (s *Server) bootstrapMobileMITMAndFrida(ctx context.Context, serial string, abi string, wantCA, wantFrida bool, reverseProxyPort int) *mobileBootstrapResult {
	res := &mobileBootstrapResult{}
	if strings.TrimSpace(serial) == "" || (!wantCA && !wantFrida) {
		return res
	}
	adbBin, err := exec.LookPath("adb")
	if err != nil {
		res.Notes = append(res.Notes, "adb binary not found in container")
		return res
	}

	// 1. Ensure adbd root (idempotent; VSPhone cloud images support `adb root` with zero su/Magisk artifacts).
	res.Rooted = ensureADBRoot(ctx, adbBin, serial)
	// adbd restarting in root mode clears active `adb reverse` tunnels; re-establish immediately.
	if reverseProxyPort > 0 {
		spec := fmt.Sprintf("tcp:%d", reverseProxyPort)
		_, _ = runADBQuick(ctx, adbBin, 15*time.Second, "-s", serial, "reverse", spec, spec)
	}
	if !res.Rooted {
		res.Notes = append(res.Notes, "device adbd is non-root; skipped system CA and frida-server bootstrap")
		return res
	}

	// 2. Install Obsidra mitmproxy CA into Android system trust store (Android 10-17).
	if wantCA {
		caPEM := s.trafficCAPEMPath()
		if caPEM == "" {
			res.Notes = append(res.Notes, "Obsidra mitmproxy CA PEM not found under data/traffic/_ca")
		} else if hash, store, cerr := installSystemCAOverADB(ctx, adbBin, serial, caPEM); cerr != nil {
			res.Notes = append(res.Notes, "system CA install failed: "+cerr.Error())
		} else {
			res.CAInstalled = true
			res.CAHash = hash
			res.CAStore = store
		}
	}

	// 3. Push (gzip-compressed, cached, size-checked) & launch frida-server + adb forward.
	if wantFrida {
		fridaBin := s.findCachedFridaServer(abi)
		if fridaBin == "" {
			res.Notes = append(res.Notes, "no cached frida-server binary found for ABI "+abi+" under data/mobile/bin")
		} else if port, ferr := startFridaOverADB(ctx, adbBin, serial, fridaBin); ferr != nil {
			res.Notes = append(res.Notes, "frida-server bootstrap failed: "+ferr.Error())
		} else {
			res.FridaRunning = true
			res.FridaPort = port
			res.FridaEndpoint = fmt.Sprintf("host.docker.internal:%d", port)
		}
	}
	return res
}

func (s *Server) trafficCAPEMPath() string {
	if s == nil || s.m == nil || s.m.DataDir() == "" {
		return ""
	}
	for _, name := range []string{"mitmproxy-ca-cert.pem", "mitmproxy-ca-cert.cer"} {
		p := filepath.Join(s.m.DataDir(), "traffic", "_ca", name)
		if info, err := os.Stat(p); err == nil && !info.IsDir() && info.Size() > 0 {
			return p
		}
	}
	return ""
}

func (s *Server) findCachedFridaServer(abi string) string {
	if s == nil || s.m == nil || s.m.DataDir() == "" {
		return ""
	}
	arch := "arm64"
	low := strings.ToLower(strings.TrimSpace(abi))
	switch {
	case strings.Contains(low, "x86_64"):
		arch = "x86_64"
	case strings.Contains(low, "x86"):
		arch = "x86"
	case strings.Contains(low, "armeabi"):
		arch = "arm"
	}
	matches, _ := filepath.Glob(filepath.Join(s.m.DataDir(), "mobile", "bin", "frida-server*android-"+arch+"*"))
	for _, m := range matches {
		if strings.HasSuffix(strings.ToLower(m), ".gz") || strings.HasSuffix(strings.ToLower(m), ".xz") {
			continue
		}
		if info, err := os.Stat(m); err == nil && !info.IsDir() && info.Size() > 0 {
			return m
		}
	}
	return ""
}

func runADBQuick(ctx context.Context, adbBin string, timeout time.Duration, args ...string) (string, error) {
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	out, err := exec.CommandContext(cctx, adbBin, args...).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func ensureADBRoot(ctx context.Context, adbBin, serial string) bool {
	if uid, err := runADBQuick(ctx, adbBin, 10*time.Second, "-s", serial, "shell", "id", "-u"); err == nil && strings.TrimSpace(uid) == "0" {
		return true
	}
	out, err := runADBQuick(ctx, adbBin, 15*time.Second, "-s", serial, "root")
	if err != nil && !strings.Contains(strings.ToLower(out), "already running as root") && !strings.Contains(strings.ToLower(out), "restarting adbd as root") && !strings.Contains(strings.ToLower(out), "switching adbd to root") {
		return false
	}
	// TCP adb serials (localhost:<port>) need a short reconnect after adbd restarts in root mode.
	for i := 0; i < 6; i++ {
		time.Sleep(1 * time.Second)
		if strings.Contains(serial, ":") {
			_, _ = runADBQuick(ctx, adbBin, 10*time.Second, "connect", serial)
		}
		if uid, uerr := runADBQuick(ctx, adbBin, 10*time.Second, "-s", serial, "shell", "id", "-u"); uerr == nil && strings.TrimSpace(uid) == "0" {
			return true
		}
	}
	return false
}

func installSystemCAOverADB(ctx context.Context, adbBin, serial, caPEM string) (hash string, store string, err error) {
	opensslBin, oerr := exec.LookPath("openssl")
	if oerr != nil {
		return "", "", fmt.Errorf("openssl not found in container")
	}
	hctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	hout, herr := exec.CommandContext(hctx, opensslBin, "x509", "-inform", "PEM", "-subject_hash_old", "-noout", "-in", caPEM).CombinedOutput()
	if herr != nil {
		return "", "", fmt.Errorf("openssl subject_hash_old: %s", strings.TrimSpace(string(hout)))
	}
	hash = strings.TrimSpace(strings.Split(string(hout), "\n")[0])
	if len(hash) < 6 || len(hash) > 16 {
		return "", "", fmt.Errorf("unexpected CA subject hash %q", hash)
	}
	certName := hash + ".0"

	// Fast-path: already installed in active system trust store.
	if chk, cerr := runADBQuick(ctx, adbBin, 10*time.Second, "-s", serial, "shell",
		fmt.Sprintf("if [ -f /apex/com.android.conscrypt/cacerts/%s ]; then echo APEX; elif [ -f /system/etc/security/cacerts/%s ] && [ ! -d /apex/com.android.conscrypt/cacerts ]; then echo SYS; fi", certName, certName)); cerr == nil {
		switch strings.TrimSpace(chk) {
		case "APEX":
			return hash, "/apex/com.android.conscrypt/cacerts", nil
		case "SYS":
			return hash, "/system/etc/security/cacerts", nil
		}
	}

	tmpCert := filepath.Join(os.TempDir(), "obsidra-ca-"+certName)
	rawPEM, rerr := os.ReadFile(caPEM)
	if rerr != nil {
		return "", "", rerr
	}
	if werr := os.WriteFile(tmpCert, rawPEM, 0o644); werr != nil {
		return "", "", werr
	}
	defer os.Remove(tmpCert)

	remoteCert := "/data/local/tmp/" + certName
	if out, perr := runADBQuick(ctx, adbBin, 20*time.Second, "-s", serial, "push", tmpCert, remoteCert); perr != nil {
		return "", "", fmt.Errorf("adb push CA failed: %s", out)
	}

	// Supports both Android 14+ APEX Conscrypt (tmpfs overlay + nsenter into init/zygote)
	// and Android 10-13 (/system/etc/security/cacerts tmpfs overlay).
	script := fmt.Sprintf(`set -e
CERT=%s
if [ -d /apex/com.android.conscrypt/cacerts ]; then
  if ! mount | grep -q "/apex/com.android.conscrypt/cacerts"; then
    mkdir -p /data/local/tmp/obsidra_cacerts
    cp -a /apex/com.android.conscrypt/cacerts/* /data/local/tmp/obsidra_cacerts/
    cp "$CERT" /data/local/tmp/obsidra_cacerts/%s
    chmod 644 /data/local/tmp/obsidra_cacerts/%s
    mount -t tmpfs tmpfs /system/etc/security/cacerts
    cp -a /data/local/tmp/obsidra_cacerts/* /system/etc/security/cacerts/
    chown root:root /system/etc/security/cacerts/*
    chmod 644 /system/etc/security/cacerts/*
    chcon -R u:object_r:system_file:s0 /system/etc/security/cacerts 2>/dev/null || true
    for pid in 1 $(pidof zygote) $(pidof zygote64); do
      [ -n "$pid" ] && nsenter --mount=/proc/$pid/ns/mnt -- mount --bind /system/etc/security/cacerts /apex/com.android.conscrypt/cacerts 2>/dev/null || true
    done
    mount --bind /system/etc/security/cacerts /apex/com.android.conscrypt/cacerts 2>/dev/null || true
  else
    cp "$CERT" /apex/com.android.conscrypt/cacerts/%s
    chmod 644 /apex/com.android.conscrypt/cacerts/%s
  fi
  test -f /apex/com.android.conscrypt/cacerts/%s
  rm -rf /data/local/tmp/obsidra_cacerts "$CERT"
  echo APEX
else
  if ! mount | grep -q "tmpfs on /system/etc/security/cacerts"; then
    mkdir -p /data/local/tmp/obsidra_cacerts
    cp -a /system/etc/security/cacerts/* /data/local/tmp/obsidra_cacerts/
    cp "$CERT" /data/local/tmp/obsidra_cacerts/%s
    mount -t tmpfs tmpfs /system/etc/security/cacerts
    cp -a /data/local/tmp/obsidra_cacerts/* /system/etc/security/cacerts/
    chown root:root /system/etc/security/cacerts/*
    chmod 644 /system/etc/security/cacerts/*
    chcon -R u:object_r:system_file:s0 /system/etc/security/cacerts 2>/dev/null || true
  else
    cp "$CERT" /system/etc/security/cacerts/%s
    chmod 644 /system/etc/security/cacerts/%s
  fi
  test -f /system/etc/security/cacerts/%s
  rm -rf /data/local/tmp/obsidra_cacerts "$CERT"
  echo SYS
fi`, remoteCert, certName, certName, certName, certName, certName, certName, certName, certName, certName)

	out, serr := runADBQuick(ctx, adbBin, 30*time.Second, "-s", serial, "shell", "sh -c "+shellSingleQuote(script))
	if serr != nil {
		return "", "", fmt.Errorf("mount system CA failed: %s", out)
	}
	if strings.Contains(out, "APEX") {
		return hash, "/apex/com.android.conscrypt/cacerts", nil
	}
	return hash, "/system/etc/security/cacerts", nil
}

func startFridaOverADB(ctx context.Context, adbBin, serial, fridaBin string) (int, error) {
	info, err := os.Stat(fridaBin)
	if err != nil {
		return 0, err
	}
	wantSize := info.Size()

	// Skip 34MB push if matching binary is already on the device.
	needPush := true
	if szOut, serr := runADBQuick(ctx, adbBin, 10*time.Second, "-s", serial, "shell", "stat -c %s /data/local/tmp/frida-server 2>/dev/null || true"); serr == nil {
		if got, perr := strconv.ParseInt(strings.TrimSpace(szOut), 10, 64); perr == nil && got == wantSize {
			needPush = false
		}
	}

	if needPush {
		gzPath := filepath.Join(os.TempDir(), filepath.Base(fridaBin)+".gz")
		if _, gerr := os.Stat(gzPath); gerr != nil {
			if cerr := gzipFile(fridaBin, gzPath); cerr != nil {
				return 0, fmt.Errorf("compress frida-server: %w", cerr)
			}
		}
		if out, perr := runADBQuick(ctx, adbBin, 90*time.Second, "-s", serial, "push", gzPath, "/data/local/tmp/frida-server.gz"); perr != nil {
			return 0, fmt.Errorf("push frida-server.gz: %s", out)
		}
		if out, uerr := runADBQuick(ctx, adbBin, 30*time.Second, "-s", serial, "shell", "gzip -df /data/local/tmp/frida-server.gz && chmod 755 /data/local/tmp/frida-server"); uerr != nil {
			return 0, fmt.Errorf("extract frida-server: %s", out)
		}
	}

	// Only restart if not already running.
	pidOut, _ := runADBQuick(ctx, adbBin, 10*time.Second, "-s", serial, "shell", "pidof frida-server || true")
	if strings.TrimSpace(pidOut) == "" {
		// Always use `pkill -x` (exact name), NEVER `pkill -f` which kills its own shell.
		_, _ = runADBQuick(ctx, adbBin, 10*time.Second, "-s", serial, "shell", "pkill -x frida-server 2>/dev/null || true")
		if out, lerr := runADBQuick(ctx, adbBin, 15*time.Second, "-s", serial, "shell", "/data/local/tmp/frida-server -D -l 127.0.0.1:27042"); lerr != nil {
			return 0, fmt.Errorf("launch frida-server: %s", out)
		}
		time.Sleep(1 * time.Second)
		pidOut, _ = runADBQuick(ctx, adbBin, 10*time.Second, "-s", serial, "shell", "pidof frida-server || true")
		if strings.TrimSpace(pidOut) == "" {
			return 0, fmt.Errorf("frida-server exited immediately after daemonize")
		}
	}

	// Allocate or reuse a host-side adb forward port for this serial's 27042.
	port, err := ensureFridaForwardPort(ctx, adbBin, serial)
	if err != nil {
		return 0, err
	}
	return port, nil
}

func ensureFridaForwardPort(ctx context.Context, adbBin, serial string) (int, error) {
	usedPorts := map[int]bool{}
	if flist, err := runADBQuick(ctx, adbBin, 10*time.Second, "forward", "--list"); err == nil {
		for _, line := range strings.Split(flist, "\n") {
			fields := strings.Fields(line)
			if len(fields) < 3 {
				continue
			}
			devSer, loc, rem := fields[0], fields[1], fields[2]
			if !strings.HasPrefix(loc, "tcp:") {
				continue
			}
			p, perr := strconv.Atoi(strings.TrimPrefix(loc, "tcp:"))
			if perr != nil {
				continue
			}
			if devSer == serial && rem == "tcp:27042" {
				return p, nil
			}
			usedPorts[p] = true
		}
	}
	for port := 27042; port <= 27090; port++ {
		if usedPorts[port] {
			continue
		}
		if _, err := runADBQuick(ctx, adbBin, 10*time.Second, "-s", serial, "forward", fmt.Sprintf("tcp:%d", port), "tcp:27042"); err == nil {
			return port, nil
		}
	}
	return 0, fmt.Errorf("no free adb forward port in 27042..27090")
}

func gzipFile(srcPath, dstPath string) error {
	src, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer src.Close()
	tmp := dstPath + ".tmp"
	dst, err := os.Create(tmp)
	if err != nil {
		return err
	}
	gz := gzip.NewWriter(dst)
	if _, err := io.Copy(gz, src); err != nil {
		gz.Close()
		dst.Close()
		os.Remove(tmp)
		return err
	}
	if err := gz.Close(); err != nil {
		dst.Close()
		os.Remove(tmp)
		return err
	}
	if err := dst.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dstPath)
}

func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'"
}
