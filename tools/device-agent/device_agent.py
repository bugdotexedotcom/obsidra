#!/usr/bin/env python3
"""Host-side local Android/iOS device provisioner for Obsidra (zero cloud cost).

The Obsidra server runs in a container and reaches the host's adb server through
ADB_SERVER_SOCKET=tcp:host.docker.internal:5037 and this provisioner on :8799.
This agent runs on the host next to the Android SDK (and Xcode simctl on macOS)
and handles:
  - Starting adb with `-a` so containers can reach tcp:host.docker.internal:5037
  - Booting/reusing local Android AVDs (or iOS simulators via xcrun simctl)
  - Installing single .apk AND split .xapk/.apks bundles via `adb install-multiple`
  - Configuring/clearing the Android global HTTP proxy (10.0.2.2:8788)

Endpoints (token via X-Obsidra-Device-Token when --token is set):
  GET  /health            -> {"ok": true, "adb_devices": [...], "avd": "..."}
  POST /ensure            -> {"apk": "<rel path>", "package": "<pkg>", "avd": "<name>", "platform": "android|ios", "proxy": "10.0.2.2:8788"}
  POST /setup-proxy       -> {"serial": "<serial>", "proxy": "10.0.2.2:8788"} (empty proxy clears)
  POST /release           -> {"serial": "<serial>", "shutdown": true}
"""
import argparse
import glob
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def find_tool(name, env_var, optional=False):
    base = os.environ.get(env_var) or os.environ.get("ANDROID_HOME") or os.environ.get("ANDROID_SDK_ROOT")
    if not base and sys.platform == "darwin":
        mac_sdk = os.path.expanduser("~/Library/Android/sdk")
        if os.path.isdir(mac_sdk):
            base = mac_sdk
    if base:
        for cand in (
            os.path.join(base, "platform-tools", name),
            os.path.join(base, "emulator", name),
            os.path.join(base, name),
        ):
            if os.path.isfile(cand) and os.access(cand, os.X_OK):
                return cand
    found = shutil.which(name)
    if found:
        return found
    if optional:
        return ""
    raise SystemExit("device-agent: cannot find %s (set ANDROID_HOME)" % name)


class Provisioner:
    def __init__(self, data_root, avd, boot_timeout, logger):
        self.data_root = os.path.abspath(data_root)
        self.avd = avd
        self.boot_timeout = boot_timeout
        self.adb = find_tool("adb", "ANDROID_HOME")
        self.emulator = find_tool("emulator", "ANDROID_HOME")
        self.xcrun = find_tool("xcrun", "XCODE_HOME", optional=True)
        self.log = logger
        self.lock = threading.Lock()
        self._ensure_adb_all_interfaces()

    def _ensure_adb_all_interfaces(self):
        # Plain `adb start-server` binds 127.0.0.1:5037 only, causing Docker
        # ADB_SERVER_SOCKET=tcp:host.docker.internal:5037 to get Connection refused.
        # Launch with `-a` so containers reach host adb cleanly.
        subprocess.run([self.adb, "kill-server"], capture_output=True, text=True, timeout=15)
        subprocess.run([self.adb, "-a", "-P", "5037", "start-server"], capture_output=True, text=True, timeout=30)

    def _run(self, args, timeout=120, check=False):
        p = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
        if check and p.returncode != 0:
            raise RuntimeError("%s failed: %s" % (" ".join(args), (p.stderr or p.stdout).strip()))
        return p

    def _devices(self):
        out = self._run([self.adb, "devices"]).stdout
        rows = []
        for line in out.splitlines()[1:]:
            parts = line.split()
            if len(parts) >= 2 and parts[1] == "device":
                rows.append(parts[0])
        return rows

    def _booted(self, serial):
        p = self._run([self.adb, "-s", serial, "shell", "getprop", "sys.boot_completed"], timeout=15)
        return p.stdout.strip() == "1"

    def _wait_boot(self, serial):
        deadline = time.time() + self.boot_timeout
        while time.time() < deadline:
            if self._booted(serial):
                return True
            time.sleep(3)
        return False

    def _start_emulator(self, avd):
        logf = open(os.path.join(self.data_root, "mobile-device.log"), "a")
        cmd = [self.emulator, "-avd", avd, "-no-window", "-no-audio", "-no-boot-anim",
               "-gpu", "swiftshader_indirect", "-no-snapshot", "-no-metrics"]
        self.log("starting emulator: %s" % " ".join(cmd))
        proc = subprocess.Popen(cmd, stdout=logf, stderr=subprocess.STDOUT, start_new_session=True)
        return proc

    def _install_artifact(self, serial, artifact_path):
        low = artifact_path.lower()
        if low.endswith(".xapk") or low.endswith(".apks") or low.endswith(".zip"):
            # Unpack split APKs safely into a temp dir and install via install-multiple.
            tmp = tempfile.mkdtemp(prefix="obsidra-xapk-")
            try:
                apk_files = []
                with zipfile.ZipFile(artifact_path, "r") as zf:
                    for info in zf.infolist():
                        if info.is_dir() or not info.filename.lower().endswith(".apk"):
                            continue
                        base = os.path.basename(info.filename)
                        if not base:
                            continue
                        dst = os.path.join(tmp, base)
                        with zf.open(info) as src, open(dst, "wb") as out_f:
                            shutil.copyfileobj(src, out_f)
                        apk_files.append(dst)
                if not apk_files:
                    raise RuntimeError("no .apk files found inside split bundle %s" % artifact_path)
                # Put base.apk first if present.
                apk_files.sort(key=lambda p: (0 if os.path.basename(p).lower() == "base.apk" else 1, p))
                self.log("installing %d split APK(s) from %s on %s" % (len(apk_files), artifact_path, serial))
                p = self._run([self.adb, "-s", serial, "install-multiple", "-r", "-t"] + apk_files, timeout=300)
                if p.returncode != 0 and "DEPRECATED_SDK_VERSION" in (p.stdout + p.stderr):
                    p = self._run([self.adb, "-s", serial, "install-multiple", "-r", "-t", "--bypass-low-target-sdk-block"] + apk_files, timeout=300)
                if p.returncode != 0 or "Success" not in (p.stdout + p.stderr):
                    raise RuntimeError("adb install-multiple failed: %s" % ((p.stdout or "") + (p.stderr or "")).strip()[:400])
                return
            finally:
                shutil.rmtree(tmp, ignore_errors=True)

        self.log("installing %s on %s" % (artifact_path, serial))
        p = self._run([self.adb, "-s", serial, "install", "-r", "-t", artifact_path], timeout=240)
        if p.returncode != 0 and "DEPRECATED_SDK_VERSION" in (p.stdout + p.stderr):
            p = self._run([self.adb, "-s", serial, "install", "-r", "-t", "--bypass-low-target-sdk-block", artifact_path], timeout=240)
        if p.returncode != 0 or "Success" not in (p.stdout + p.stderr):
            raise RuntimeError("adb install failed: %s" % ((p.stdout or "") + (p.stderr or "")).strip()[:400])

    def setup_proxy(self, req):
        serial = (req.get("serial") or "").strip()
        proxy = (req.get("proxy") or "").strip()
        if not serial:
            devices = self._devices()
            if not devices:
                raise RuntimeError("no connected Android device")
            serial = devices[0]
        val = proxy if proxy else ":0"
        self._run([self.adb, "-s", serial, "shell", "settings", "put", "global", "http_proxy", val], timeout=20, check=True)
        return {"ok": True, "serial": serial, "http_proxy": val}

    def _ensure_ios(self, req):
        if not self.xcrun:
            raise RuntimeError("xcrun not available on this host")
        target = (req.get("avd") or "").strip() or "iPhone"
        p = self._run([self.xcrun, "simctl", "list", "devices", "available", "--json"], timeout=30, check=True)
        data = json.loads(p.stdout)
        chosen_udid = ""
        chosen_state = ""
        for _, devs in (data.get("devices") or {}).items():
            for d in devs:
                if not d.get("isAvailable"):
                    continue
                if d.get("state") == "Booted":
                    chosen_udid = d["udid"]
                    chosen_state = "Booted"
                    break
                if not chosen_udid and target.lower() in (d.get("name") or "").lower():
                    chosen_udid = d["udid"]
                    chosen_state = d.get("state") or ""
            if chosen_state == "Booted":
                break
        if not chosen_udid:
            raise RuntimeError("no available iOS Simulator matching %q" % target)
        if chosen_state != "Booted":
            self._run([self.xcrun, "simctl", "boot", chosen_udid], timeout=60, check=True)
        return {"ok": True, "serial": chosen_udid, "platform": "ios", "package": (req.get("package") or "")}

    def ensure(self, req):
        if (req.get("platform") or "").strip().lower() == "ios":
            with self.lock:
                return self._ensure_ios(req)
        apk_rel = (req.get("apk") or "").strip()
        package = (req.get("package") or "").strip()
        avd = (req.get("avd") or "").strip() or self.avd
        proxy = (req.get("proxy") or "").strip()
        with self.lock:
            devices = self._devices()
            serial = devices[0] if devices else ""
            if serial:
                self.log("reusing device %s" % serial)
            else:
                self._start_emulator(avd)
                deadline = time.time() + self.boot_timeout
                while time.time() < deadline:
                    time.sleep(3)
                    devices = self._devices()
                    if devices:
                        serial = devices[0]
                        break
                if not serial:
                    raise RuntimeError("emulator did not appear within %ds" % self.boot_timeout)
            if not self._wait_boot(serial):
                raise RuntimeError("device %s did not finish booting" % serial)
            if proxy:
                self._run([self.adb, "-s", serial, "shell", "settings", "put", "global", "http_proxy", proxy], timeout=20)
            if apk_rel:
                apk = os.path.abspath(os.path.join(self.data_root, apk_rel))
                if not os.path.isfile(apk):
                    raise RuntimeError("APK/XAPK not found under data root: %s" % apk)
                self._install_artifact(serial, apk)
            installed = True
            if package:
                p = self._run([self.adb, "-s", serial, "shell", "pm", "list", "packages", package], timeout=30)
                if package not in p.stdout:
                    if apk_rel:
                        raise RuntimeError("package %s is not installed on %s after apk install" % (package, serial))
                    # Caller asked to boot/reuse a device before installing the APK themselves;
                    # return the ready serial with installed=False instead of failing boot.
                    installed = False
            return {"ok": True, "serial": serial, "package": package or self._foreground_package(serial), "installed": installed}

    def health(self):
        return {
            "ok": True,
            "service": "obsidra-device-agent",
            "avd": self.avd,
            "adb_devices": self._devices(),
            "ios_simctl": bool(self.xcrun),
        }

    def _foreground_package(self, serial):
        p = self._run([self.adb, "-s", serial, "shell", "dumpsys", "window"], timeout=20)
        for line in p.stdout.splitlines():
            if "mCurrentFocus" in line and "/" in line:
                frag = line.split("Window{", 1)[-1]
                if " " in frag:
                    token = [x for x in frag.split() if "/" in x and "}" in x]
                    if token:
                        return token[0].rstrip("}")
        return ""

    def release(self, req):
        serial = (req.get("serial") or "").strip()
        if req.get("shutdown") and serial:
            self._run([self.adb, "-s", serial, "emu", "kill"], timeout=30)
            return {"ok": True, "stopped": serial}
        return {"ok": True, "kept": serial or "pool"}


TOKEN = None


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        sys.stderr.write("device-agent: " + (fmt % args) + "\n")

    def _send(self, status, payload):
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _allowed(self):
        if not TOKEN:
            return True
        return self.headers.get("X-Obsidra-Device-Token", "") == TOKEN

    def do_GET(self):
        if self.path == "/health":
            return self._send(200, PROVISIONER.health())
        return self._send(404, {"ok": False, "error": "not found"})

    def do_POST(self):
        if not self._allowed():
            return self._send(401, {"ok": False, "error": "unauthorized"})
        try:
            n = int(self.headers.get("Content-Length") or 0)
            req = json.loads(self.rfile.read(n) or b"{}")
        except Exception as exc:
            return self._send(400, {"ok": False, "error": "bad json: %s" % exc})
        try:
            if self.path == "/ensure":
                return self._send(200, PROVISIONER.ensure(req))
            if self.path == "/setup-proxy":
                return self._send(200, PROVISIONER.setup_proxy(req))
            if self.path == "/release":
                return self._send(200, PROVISIONER.release(req))
            return self._send(404, {"ok": False, "error": "not found"})
        except Exception as exc:
            return self._send(500, {"ok": False, "error": str(exc)[:800]})


PROVISIONER = None


def main():
    global TOKEN, PROVISIONER
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=8799)
    ap.add_argument("--data-root", required=True, help="shared Obsidra data dir (host path); APK paths are relative to it")
    ap.add_argument("--avd", default="mobile-mcp-pixel")
    ap.add_argument("--boot-timeout", type=int, default=300)
    ap.add_argument("--token", default=os.environ.get("OBSIDRA_DEVICE_TOKEN", ""))
    args = ap.parse_args()
    TOKEN = args.token or None
    os.makedirs(os.path.join(os.path.abspath(args.data_root), "mobile"), exist_ok=True)
    PROVISIONER = Provisioner(args.data_root, args.avd, args.boot_timeout,
                              lambda m: sys.stderr.write("device-agent: " + m + "\n"))
    srv = ThreadingHTTPServer((args.host, args.port), Handler)
    sys.stderr.write("device-agent: listening on %s:%d (avd=%s data=%s)\n" % (args.host, args.port, args.avd, args.data_root))
    srv.serve_forever()


if __name__ == "__main__":
    main()
