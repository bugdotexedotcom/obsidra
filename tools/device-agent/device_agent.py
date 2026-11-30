#!/usr/bin/env python3
"""Host-side Android device provisioner for Obsidra.

The Obsidra server runs in a container and reaches the host's adb server through
ADB_SERVER_SOCKET. This agent runs on the host next to the Android SDK and owns the
part the container cannot do reliably: booting an emulator, waiting for it, and
installing the APK named in a task description.

Endpoints (token via X-Obsidra-Device-Token when --token is set):
  GET  /health            -> {"ok": true, ...}
  POST /ensure            -> {"apk": "<path relative to --data-root>", "package": "<pkg>", "avd": "<name>"}
                             boots/reuses a device, installs the APK, verifies the package,
                             returns {"ok":true,"serial":"emulator-5554","package":"..."}
  POST /release           -> optional no-op by default (pool reuse); {"shutdown": true} stops the AVD.

Run it once per host (systemd/launchd/nohup). No operator action per task is needed after
that: the platform asks it for a device when a description names a mobile target.
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def find_tool(name, env_var):
    base = os.environ.get(env_var) or os.environ.get("ANDROID_HOME") or os.environ.get("ANDROID_SDK_ROOT")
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
    raise SystemExit("device-agent: cannot find %s (set ANDROID_HOME)" % name)


class Provisioner:
    def __init__(self, data_root, avd, boot_timeout, logger):
        self.data_root = os.path.abspath(data_root)
        self.avd = avd
        self.boot_timeout = boot_timeout
        self.adb = find_tool("adb", "ANDROID_HOME")
        self.emulator = find_tool("emulator", "ANDROID_HOME")
        self.log = logger
        self.lock = threading.Lock()
        subprocess.run([self.adb, "start-server"], capture_output=True, text=True, timeout=30)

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

    def ensure(self, req):
        apk_rel = (req.get("apk") or "").strip()
        package = (req.get("package") or "").strip()
        avd = (req.get("avd") or "").strip() or self.avd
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
            if apk_rel:
                apk = os.path.abspath(os.path.join(self.data_root, apk_rel))
                if not os.path.isfile(apk):
                    raise RuntimeError("APK not found under data root: %s" % apk)
                self.log("installing %s on %s" % (apk, serial))
                p = self._run([self.adb, "-s", serial, "install", "-r", "-t", apk], timeout=240)
                # Old-target apps (targetSdk < 24) are refused by recent Android unless the
                # caller opts in; real programs still ship such APKs, so retry with the flag.
                if p.returncode != 0 and "DEPRECATED_SDK_VERSION" in (p.stdout + p.stderr):
                    p = self._run([self.adb, "-s", serial, "install", "-r", "-t",
                                   "--bypass-low-target-sdk-block", apk], timeout=240)
                if p.returncode != 0 or "Success" not in (p.stdout + p.stderr):
                    raise RuntimeError("adb install failed: %s" % ((p.stdout or "") + (p.stderr or "")).strip()[:400])
            if package:
                p = self._run([self.adb, "-s", serial, "shell", "pm", "list", "packages", package], timeout=30)
                if package not in p.stdout:
                    raise RuntimeError("package %s is not installed on %s" % (package, serial))
            return {"ok": True, "serial": serial, "package": package or self._foreground_package(serial)}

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
            return self._send(200, {"ok": True, "service": "obsidra-device-agent"})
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
            if self.path == "/release":
                return self._send(200, PROVISIONER.release(req))
            return self._send(404, {"ok": False, "error": "not found"})
        except Exception as exc:
            return self._send(500, {"ok": False, "error": str(exc)[:800]})


PROVISIONER = None


def main():
    global TOKEN, PROVISIONER
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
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
