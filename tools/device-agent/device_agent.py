#!/usr/bin/env python3
"""Host-side unified Android/iOS & Cloud Device provisioner for Obsidra.

The Obsidra server runs in a container and reaches the host's adb server through
ADB_SERVER_SOCKET=tcp:host.docker.internal:5037 and this provisioner on :8799.
This agent runs on the host next to the Android SDK (and OpenSSH / Xcode simctl)
and handles:
  - Starting adb with `-a` so containers can reach tcp:host.docker.internal:5037
  - Managing self-healing SSH-to-ADB tunnels for cloud real Android devices (e.g. VSPhone)
    using SSH_ASKPASS (zero secret leakage in process argv or logs), keepalives,
    auto-reconnect, per-task lease locking, and non-destructive teardown
  - Booting/reusing local Android AVDs (or iOS simulators via xcrun simctl)
  - Installing single .apk AND split .xapk/.apks bundles via `adb install-multiple`
  - Configuring/clearing Android HTTP proxy cleanly:
      * Cloud devices: `adb reverse tcp:<port> tcp:<port>` + `http_proxy=127.0.0.1:<port>`
      * Local emulators: `http_proxy=10.0.2.2:<port>`

Endpoints (token via X-Obsidra-Device-Token when --token is set):
  GET  /health            -> {"ok": true, "adb_devices": [...], "cloud_devices": [...], ...}
  GET  /cloud/devices     -> {"ok": true, "devices": [...]}
  POST /cloud/register    -> register/update cloud SSH+ADB tunnel (raw command or fields), optionally connect
  POST /cloud/connect     -> establish/heal SSH tunnel + adb connect + probe device telemetry
  POST /cloud/disconnect  -> clean proxy/reverse teardown + adb disconnect + close SSH tunnel
  POST /cloud/remove      -> disconnect and delete a cloud device from registry
  POST /ensure            -> provision/reuse cloud or local device, wire proxy, install APK/package
  POST /setup-proxy       -> wire or clear proxy (auto-uses adb reverse for cloud devices)
  POST /release           -> release lease; cloud-safe cleanup + tunnel close (or local emu kill)
"""
import argparse
import json
import os
import re
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


_HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$")
_USER_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,80}$")
_REMOTE_RE = re.compile(r"^([A-Za-z0-9._-]+):(\d{1,5})$")


def find_tool(name, env_var=None, optional=False):
    base = (os.environ.get(env_var) if env_var else None) or os.environ.get("ANDROID_HOME") or os.environ.get("ANDROID_SDK_ROOT")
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


def parse_ssh_command(raw_cmd):
    """Extract validated (ssh_user, ssh_host, ssh_port, local_port, remote_target) from a VSPhone/SSH tunnel command."""
    if not raw_cmd or not isinstance(raw_cmd, str):
        raise ValueError("ssh_command must be a non-empty string")
    try:
        tokens = shlex.split(raw_cmd.strip())
    except ValueError as exc:
        raise ValueError("invalid ssh_command quoting: %s" % exc)
    ssh_user = ""
    ssh_host = ""
    ssh_port = 22
    local_port = 0
    remote_target = "localhost:1"

    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok == "ssh":
            i += 1
            continue
        if tok == "-p" and i + 1 < len(tokens):
            ssh_port = int(tokens[i + 1])
            i += 2
            continue
        if tok.startswith("-p") and len(tok) > 2 and tok[2:].isdigit():
            ssh_port = int(tok[2:])
            i += 1
            continue
        if tok == "-L" and i + 1 < len(tokens):
            spec = tokens[i + 1]
            local_port, remote_target = _parse_l_forward(spec)
            i += 2
            continue
        if tok.startswith("-L") and len(tok) > 2:
            local_port, remote_target = _parse_l_forward(tok[2:])
            i += 1
            continue
        if tok in ("-o", "-i", "-l", "-F", "-J", "-W") and i + 1 < len(tokens):
            if tok == "-l":
                ssh_user = tokens[i + 1]
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        if "@" in tok and not ssh_host:
            u, h = tok.split("@", 1)
            ssh_user = u
            ssh_host = h
        elif tok == "adb":
            # Caller pasted the entire VSPhone line including `adb connect localhost:NNNN`
            break
        i += 1

    return validate_cloud_tunnel_params(ssh_user, ssh_host, ssh_port, local_port, remote_target)


def _parse_l_forward(spec):
    parts = spec.split(":")
    if len(parts) == 3:
        lport_s, rhost, rport_s = parts
    elif len(parts) == 4:
        _, lport_s, rhost, rport_s = parts
    else:
        raise ValueError("unsupported -L forward spec %r" % (spec,))
    lport = int(lport_s)
    rport = int(rport_s)
    if not (1 <= rport <= 65535):
        raise ValueError("invalid remote forward port %d" % rport)
    return lport, "%s:%d" % (rhost, rport)


def validate_cloud_tunnel_params(ssh_user, ssh_host, ssh_port, local_port, remote_target):
    ssh_user = (ssh_user or "s").strip()
    ssh_host = (ssh_host or "").strip()
    remote_target = (remote_target or "localhost:1").strip()
    try:
        ssh_port = int(ssh_port or 22)
        local_port = int(local_port or 0)
    except (TypeError, ValueError):
        raise ValueError("ssh_port and local_port must be integers")
    if not _USER_RE.match(ssh_user):
        raise ValueError("invalid ssh_user %r" % (ssh_user,))
    if not _HOST_RE.match(ssh_host):
        raise ValueError("invalid ssh_host %r" % (ssh_host,))
    if not (1 <= ssh_port <= 65535):
        raise ValueError("ssh_port out of range: %d" % ssh_port)
    if not (1024 <= local_port <= 65535):
        raise ValueError("local_port must be in 1024..65535, got %d" % local_port)
    m = _REMOTE_RE.match(remote_target)
    if not m or not (1 <= int(m.group(2)) <= 65535):
        raise ValueError("invalid remote_target %r" % (remote_target,))
    return {
        "ssh_user": ssh_user,
        "ssh_host": ssh_host,
        "ssh_port": ssh_port,
        "local_port": local_port,
        "remote_target": remote_target,
    }


def parse_proxy_port(proxy_val, explicit_port=None):
    if explicit_port is not None:
        try:
            p = int(explicit_port)
            if 1 <= p <= 65535:
                return p
        except (TypeError, ValueError):
            pass
    s = (proxy_val or "").strip()
    if not s or s == ":0":
        return 0
    if ":" in s:
        try:
            p = int(s.rsplit(":", 1)[1])
            if 1 <= p <= 65535:
                return p
        except ValueError:
            return 0
    return 0


class Provisioner:
    def __init__(self, data_root, avd, boot_timeout, logger, start_adb=True):
        self.data_root = os.path.abspath(data_root)
        self.avd = avd
        self.boot_timeout = boot_timeout
        self.adb = find_tool("adb", "ANDROID_HOME")
        self.emulator = find_tool("emulator", "ANDROID_HOME", optional=True)
        self.ssh = find_tool("ssh", optional=True)
        self.xcrun = find_tool("xcrun", "XCODE_HOME", optional=True)
        self.log = logger
        self.lock = threading.Lock()

        self.cloud_state_path = os.path.join(self.data_root, "cloud_devices.json")
        self.known_hosts_path = os.path.join(self.data_root, "cloud_known_hosts")
        self.askpass_path = os.path.join(self.data_root, ".obsidra-ssh-askpass")
        self.cloud_devices = {}   # id -> dict (contains ssh_key internally; never returned over HTTP)
        self.cloud_procs = {}     # id -> subprocess.Popen
        self.leases = {}          # serial -> {"task_id": str, "leased_at": float, "device_id": str, "is_cloud": bool, "proxy_port": int}

        self._ensure_askpass_helper()
        self._load_cloud_devices()
        if start_adb:
            self._ensure_adb_all_interfaces()

    def _ensure_askpass_helper(self):
        os.makedirs(self.data_root, exist_ok=True)
        script = "#!/bin/sh\nprintf '%s\\n' \"$OBSIDRA_SSH_KEY\"\n"
        tmp = self.askpass_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(script)
        os.chmod(tmp, 0o700)
        os.replace(tmp, self.askpass_path)

    def _load_cloud_devices(self):
        if not os.path.isfile(self.cloud_state_path):
            return
        try:
            with open(self.cloud_state_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                self.cloud_devices = data
        except Exception as exc:
            self.log("warning: failed reading %s: %s" % (self.cloud_state_path, exc))

    def _save_cloud_devices(self):
        os.makedirs(self.data_root, exist_ok=True)
        tmp = self.cloud_state_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(self.cloud_devices, f, indent=2, sort_keys=True)
        os.chmod(tmp, 0o600)
        os.replace(tmp, self.cloud_state_path)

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

    def _wait_boot(self, serial, timeout_s=None):
        deadline = time.time() + (timeout_s if timeout_s is not None else self.boot_timeout)
        while time.time() < deadline:
            if self._booted(serial):
                return True
            time.sleep(2)
        return False

    def _cloud_serial(self, dev):
        return "localhost:%d" % int(dev["local_port"])

    def _find_cloud_by_serial(self, serial):
        for dev_id, dev in self.cloud_devices.items():
            if self._cloud_serial(dev) == serial:
                return dev_id, dev
        return None, None

    def _is_cloud_serial(self, serial):
        if not serial:
            return False
        dev_id, _ = self._find_cloud_by_serial(serial)
        if dev_id:
            return True
        return serial.startswith("localhost:") or serial.startswith("127.0.0.1:")

    def _tunnel_alive(self, dev_id):
        proc = self.cloud_procs.get(dev_id)
        if proc is None:
            return False
        return proc.poll() is None

    def _port_listening(self, port):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.4)
        try:
            s.connect(("127.0.0.1", int(port)))
            return True
        except Exception:
            return False
        finally:
            try:
                s.close()
            except Exception:
                pass

    def _stop_tunnel_locked(self, dev_id):
        proc = self.cloud_procs.pop(dev_id, None)
        if proc is not None and proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=5)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass

    def _probe_device_meta(self, serial):
        cmd = (
            "echo abi=$(getprop ro.product.cpu.abi); "
            "echo release=$(getprop ro.build.version.release); "
            "echo sdk=$(getprop ro.build.version.sdk); "
            "echo manufacturer=$(getprop ro.product.manufacturer); "
            "echo model=$(getprop ro.product.model); "
            "echo qemu=$(getprop ro.kernel.qemu); "
            "echo hardware=$(getprop ro.hardware); "
            "echo su=$(su -c id 2>/dev/null || su 0 id 2>/dev/null || true)"
        )
        p = self._run([self.adb, "-s", serial, "shell", cmd], timeout=15)
        kv = {}
        for line in (p.stdout or "").splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                kv[k.strip()] = v.strip()
        is_emu = bool(kv.get("qemu") == "1" or "ranchu" in kv.get("hardware", "").lower() or "goldfish" in kv.get("hardware", "").lower())
        rooted = "uid=0(" in kv.get("su", "")
        return {
            "abi": kv.get("abi", ""),
            "android_version": kv.get("release", ""),
            "sdk": kv.get("sdk", ""),
            "manufacturer": kv.get("manufacturer", ""),
            "model": kv.get("model", ""),
            "is_emulator": is_emu,
            "rooted": rooted,
        }

    def _connect_cloud_locked(self, dev_id):
        if dev_id not in self.cloud_devices:
            raise RuntimeError("unknown cloud device %r" % (dev_id,))
        dev = self.cloud_devices[dev_id]
        serial = self._cloud_serial(dev)

        # Fast-path: already connected and responsive.
        if self._tunnel_alive(dev_id) and self._port_listening(dev["local_port"]):
            if serial in self._devices() and self._booted(serial):
                return serial, dev.get("meta") or {}

        if not self.ssh:
            raise RuntimeError("ssh binary not found on host; cannot open cloud device tunnel")

        # Clean up any dead/stale tunnel + adb entry before reconnecting.
        self._stop_tunnel_locked(dev_id)
        self._run([self.adb, "disconnect", serial], timeout=10)
        if self._port_listening(dev["local_port"]):
            raise RuntimeError("local port %d is already in use by another process" % int(dev["local_port"]))

        self._ensure_askpass_helper()
        env = os.environ.copy()
        if dev.get("ssh_key"):
            env["OBSIDRA_SSH_KEY"] = dev["ssh_key"]
            env["SSH_ASKPASS"] = self.askpass_path
            env["SSH_ASKPASS_REQUIRE"] = "force"
            env["DISPLAY"] = ":0"

        cmd = [
            self.ssh,
            "-oStrictHostKeyChecking=accept-new",
            "-oUserKnownHostsFile=%s" % self.known_hosts_path,
            "-oBatchMode=%s" % ("no" if dev.get("ssh_key") else "yes"),
            "-oNumberOfPasswordPrompts=1",
            "-oConnectTimeout=15",
            "-oServerAliveInterval=30",
            "-oServerAliveCountMax=3",
            "-oExitOnForwardFailure=yes",
            "%s@%s" % (dev["ssh_user"], dev["ssh_host"]),
            "-p", str(int(dev["ssh_port"])),
            "-L", "127.0.0.1:%d:%s" % (int(dev["local_port"]), dev["remote_target"]),
            "-N",
        ]
        self.log("opening cloud SSH tunnel id=%s target=%s@%s:%s -> localhost:%s" % (
            dev_id, dev["ssh_user"], dev["ssh_host"], dev["ssh_port"], dev["local_port"]))
        proc = subprocess.Popen(
            cmd,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
        self.cloud_procs[dev_id] = proc

        listening = False
        deadline = time.time() + 18.0
        while time.time() < deadline:
            if proc.poll() is not None:
                break
            if self._port_listening(dev["local_port"]):
                listening = True
                break
            time.sleep(0.35)

        if not listening:
            self._stop_tunnel_locked(dev_id)
            err_txt = ""
            try:
                _, stderr_b = proc.communicate(timeout=2)
                err_txt = (stderr_b or b"").decode(errors="ignore").strip()
            except Exception:
                pass
            if dev.get("ssh_key") and dev["ssh_key"] in err_txt:
                err_txt = err_txt.replace(dev["ssh_key"], "[REDACTED]")
            raise RuntimeError("cloud SSH tunnel failed for %s (check 24h connection key / reachability): %s" % (dev_id, err_txt[:300]))

        # Connect ADB over the local forwarded port.
        c = self._run([self.adb, "connect", serial], timeout=20)
        if "connected" not in (c.stdout + c.stderr).lower():
            self._stop_tunnel_locked(dev_id)
            raise RuntimeError("adb connect %s failed: %s" % (serial, (c.stdout + c.stderr).strip()[:300]))

        # Give adbd a short window to settle to 'device' state.
        ready = False
        for _ in range(12):
            if serial in self._devices() and self._booted(serial):
                ready = True
                break
            time.sleep(1.0)
        if not ready:
            self._run([self.adb, "disconnect", serial], timeout=10)
            self._stop_tunnel_locked(dev_id)
            raise RuntimeError("cloud device %s connected TCP but did not reach ADB device state" % serial)

        meta = self._probe_device_meta(serial)
        dev["meta"] = meta
        dev["last_connected_at"] = int(time.time())
        self._save_cloud_devices()
        return serial, meta

    def _cleanup_cloud_device_locked(self, serial, cleanup_package=""):
        # Best-effort non-destructive cleanup: reset proxy, clear reverse forwards, stop frida-server.
        try:
            self._run([self.adb, "-s", serial, "shell", "settings", "put", "global", "http_proxy", ":0"], timeout=15)
        except Exception:
            pass
        try:
            self._run([self.adb, "-s", serial, "reverse", "--remove-all"], timeout=15)
        except Exception:
            pass
        try:
            self._run([self.adb, "-s", serial, "shell", "sh", "-c", "pkill -f frida-server 2>/dev/null || killall frida-server 2>/dev/null || true"], timeout=10)
        except Exception:
            pass
        if cleanup_package:
            try:
                self._run([self.adb, "-s", serial, "shell", "pm", "clear", cleanup_package], timeout=20)
            except Exception:
                pass

    def _sanitize_cloud_record(self, dev_id, dev, connected_serials=None):
        serial = self._cloud_serial(dev)
        alive = self._tunnel_alive(dev_id) and self._port_listening(dev["local_port"])
        adb_ready = bool(alive and (serial in connected_serials if connected_serials is not None else serial in self._devices()))
        lease = self.leases.get(serial)
        return {
            "id": dev_id,
            "provider": dev.get("provider", "vsphone"),
            "pad_code": dev.get("pad_code", ""),
            "label": dev.get("label", dev_id),
            "serial": serial,
            "ssh_host": dev.get("ssh_host", ""),
            "ssh_port": dev.get("ssh_port", 22),
            "ssh_user": dev.get("ssh_user", "s"),
            "local_port": dev.get("local_port", 0),
            "remote_target": dev.get("remote_target", "localhost:1"),
            "key_set": bool(dev.get("ssh_key")),
            "expire_at": dev.get("expire_at", ""),
            "tunnel_alive": alive,
            "connected": adb_ready,
            "leased_by": lease.get("task_id", "") if lease else "",
            "meta": dev.get("meta") or {},
            "last_connected_at": dev.get("last_connected_at", 0),
        }

    def list_cloud_devices(self):
        with self.lock:
            connected = set(self._devices())
            items = [self._sanitize_cloud_record(k, v, connected) for k, v in sorted(self.cloud_devices.items())]
            return {"ok": True, "devices": items}

    def register_cloud_device(self, req):
        raw_cmd = (req.get("ssh_command") or "").strip()
        if raw_cmd:
            parsed = parse_ssh_command(raw_cmd)
        else:
            parsed = validate_cloud_tunnel_params(
                req.get("ssh_user", "s"),
                req.get("ssh_host", ""),
                req.get("ssh_port", 22),
                req.get("local_port", 0),
                req.get("remote_target", "localhost:1"),
            )
        pad_code = (req.get("pad_code") or "").strip()
        dev_id = (req.get("id") or pad_code or ("cloud-%s-%d" % (parsed["ssh_host"].replace(".", "-"), parsed["local_port"]))).strip()
        if not _ID_RE.match(dev_id):
            raise ValueError("invalid cloud device id %r" % (dev_id,))
        ssh_key = (req.get("ssh_key") or "").strip()
        provider = (req.get("provider") or "vsphone").strip() or "vsphone"
        label = (req.get("label") or pad_code or dev_id).strip()
        expire_at = (req.get("expire_at") or "").strip()
        connect_now = bool(req.get("connect", False))

        with self.lock:
            prev = self.cloud_devices.get(dev_id) or {}
            # Preserve existing key if caller updates metadata without re-sending key.
            if not ssh_key and prev.get("ssh_key"):
                ssh_key = prev["ssh_key"]
            # If tunnel coordinates changed, stop old tunnel first.
            if prev and (prev.get("ssh_host") != parsed["ssh_host"] or prev.get("local_port") != parsed["local_port"] or prev.get("ssh_key") != ssh_key):
                old_serial = self._cloud_serial(prev)
                self._stop_tunnel_locked(dev_id)
                self._run([self.adb, "disconnect", old_serial], timeout=10)
                self.leases.pop(old_serial, None)
            self.cloud_devices[dev_id] = {
                "provider": provider,
                "pad_code": pad_code,
                "label": label,
                "ssh_user": parsed["ssh_user"],
                "ssh_host": parsed["ssh_host"],
                "ssh_port": parsed["ssh_port"],
                "local_port": parsed["local_port"],
                "remote_target": parsed["remote_target"],
                "ssh_key": ssh_key,
                "expire_at": expire_at,
                "meta": prev.get("meta") or {},
                "last_connected_at": prev.get("last_connected_at", 0),
            }
            self._save_cloud_devices()
            if connect_now:
                self._connect_cloud_locked(dev_id)
            rec = self._sanitize_cloud_record(dev_id, self.cloud_devices[dev_id])
            return {"ok": True, "device": rec}

    def connect_cloud_device(self, req):
        dev_id = (req.get("id") or req.get("device_id") or "").strip()
        with self.lock:
            if not dev_id:
                if not self.cloud_devices:
                    raise RuntimeError("no cloud devices registered")
                dev_id = sorted(self.cloud_devices.keys())[0]
            self._connect_cloud_locked(dev_id)
            rec = self._sanitize_cloud_record(dev_id, self.cloud_devices[dev_id])
            return {"ok": True, "device": rec}

    def disconnect_cloud_device(self, req):
        dev_id = (req.get("id") or req.get("device_id") or "").strip()
        serial = (req.get("serial") or "").strip()
        cleanup_pkg = (req.get("cleanup_package") or "").strip()
        with self.lock:
            if not dev_id and serial:
                dev_id, _ = self._find_cloud_by_serial(serial)
            if not dev_id or dev_id not in self.cloud_devices:
                raise RuntimeError("unknown cloud device %r" % (dev_id or serial,))
            dev = self.cloud_devices[dev_id]
            ser = self._cloud_serial(dev)
            if ser in self._devices():
                self._cleanup_cloud_device_locked(ser, cleanup_pkg)
            self._run([self.adb, "disconnect", ser], timeout=10)
            self._stop_tunnel_locked(dev_id)
            self.leases.pop(ser, None)
            rec = self._sanitize_cloud_record(dev_id, dev)
            return {"ok": True, "device": rec}

    def remove_cloud_device(self, req):
        dev_id = (req.get("id") or req.get("device_id") or "").strip()
        with self.lock:
            if dev_id not in self.cloud_devices:
                raise RuntimeError("unknown cloud device %r" % (dev_id,))
            dev = self.cloud_devices[dev_id]
            ser = self._cloud_serial(dev)
            if ser in self._devices():
                self._cleanup_cloud_device_locked(ser)
            self._run([self.adb, "disconnect", ser], timeout=10)
            self._stop_tunnel_locked(dev_id)
            self.leases.pop(ser, None)
            del self.cloud_devices[dev_id]
            self._save_cloud_devices()
            return {"ok": True, "removed": dev_id}

    def _start_emulator(self, avd):
        if not self.emulator:
            raise RuntimeError("local Android emulator binary not found on host")
        logf = open(os.path.join(self.data_root, "mobile-device.log"), "a")
        cmd = [self.emulator, "-avd", avd, "-no-window", "-no-audio", "-no-boot-anim",
               "-gpu", "swiftshader_indirect", "-no-snapshot", "-no-metrics"]
        self.log("starting emulator: %s" % " ".join(cmd))
        proc = subprocess.Popen(cmd, stdout=logf, stderr=subprocess.STDOUT, start_new_session=True)
        return proc

    def _install_artifact(self, serial, artifact_path):
        low = artifact_path.lower()
        if low.endswith(".xapk") or low.endswith(".apks") or low.endswith(".zip"):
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

    def _apply_proxy_locked(self, serial, proxy, proxy_port=0):
        is_cloud = self._is_cloud_serial(serial)
        port = parse_proxy_port(proxy, proxy_port)
        if not proxy and port == 0:
            self._run([self.adb, "-s", serial, "shell", "settings", "put", "global", "http_proxy", ":0"], timeout=20, check=True)
            if is_cloud:
                self._run([self.adb, "-s", serial, "reverse", "--remove-all"], timeout=15)
            return ":0", ("adb_reverse" if is_cloud else "emulator_loopback")

        if is_cloud:
            if port <= 0:
                port = 8788
            self._run([self.adb, "-s", serial, "reverse", "tcp:%d" % port, "tcp:%d" % port], timeout=20, check=True)
            val = "127.0.0.1:%d" % port
            self._run([self.adb, "-s", serial, "shell", "settings", "put", "global", "http_proxy", val], timeout=20, check=True)
            return val, "adb_reverse"

        val = proxy.strip() if proxy else ("10.0.2.2:%d" % port)
        self._run([self.adb, "-s", serial, "shell", "settings", "put", "global", "http_proxy", val], timeout=20, check=True)
        return val, "emulator_loopback"

    def setup_proxy(self, req):
        serial = (req.get("serial") or "").strip()
        proxy = (req.get("proxy") or "").strip()
        proxy_port = req.get("proxy_port")
        with self.lock:
            if not serial:
                devices = self._devices()
                if not devices:
                    raise RuntimeError("no connected Android device")
                serial = devices[0]
            val, mode = self._apply_proxy_locked(serial, proxy, proxy_port)
            return {"ok": True, "serial": serial, "http_proxy": val, "proxy_mode": mode}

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
            raise RuntimeError("no available iOS Simulator matching %r" % target)
        if chosen_state != "Booted":
            self._run([self.xcrun, "simctl", "boot", chosen_udid], timeout=60, check=True)
        return {"ok": True, "serial": chosen_udid, "platform": "ios", "package": (req.get("package") or "")}

    def _pick_cloud_candidate_locked(self, task_id):
        # Prefer: 1) already leased to this same task; 2) connected & unleased; 3) unleased registered cloud devices.
        candidates = []
        connected = set(self._devices())
        for dev_id, dev in sorted(self.cloud_devices.items()):
            ser = self._cloud_serial(dev)
            lease = self.leases.get(ser)
            if lease and lease.get("task_id") and task_id and lease["task_id"] != task_id:
                continue
            same_task = bool(lease and task_id and lease.get("task_id") == task_id)
            is_conn = ser in connected and self._tunnel_alive(dev_id)
            score = (0 if same_task else 1, 0 if is_conn else 1, dev_id)
            candidates.append((score, dev_id))
        candidates.sort(key=lambda x: x[0])
        return [c[1] for c in candidates]

    def ensure(self, req):
        if (req.get("platform") or "").strip().lower() == "ios":
            with self.lock:
                return self._ensure_ios(req)
        apk_rel = (req.get("apk") or "").strip()
        package = (req.get("package") or "").strip()
        avd = (req.get("avd") or "").strip() or self.avd
        proxy = (req.get("proxy") or "").strip()
        proxy_port = req.get("proxy_port")
        prefer = (req.get("prefer") or "auto").strip().lower()
        if prefer not in ("auto", "cloud", "local"):
            prefer = "auto"
        device_id = (req.get("device_id") or "").strip()
        task_id = (req.get("task_id") or "").strip()

        with self.lock:
            serial = ""
            device_type = "local_emulator"
            chosen_dev_id = ""
            meta = {}
            cloud_errors = []

            # 1. Explicit cloud device_id
            if device_id:
                serial, meta = self._connect_cloud_locked(device_id)
                device_type = "cloud_real"
                chosen_dev_id = device_id
            # 2. Cloud-preferred or auto with registered cloud pool
            elif prefer in ("cloud", "auto") and self.cloud_devices:
                for cand_id in self._pick_cloud_candidate_locked(task_id):
                    try:
                        serial, meta = self._connect_cloud_locked(cand_id)
                        device_type = "cloud_real"
                        chosen_dev_id = cand_id
                        self.log("selected cloud device id=%s serial=%s" % (cand_id, serial))
                        break
                    except Exception as exc:
                        cloud_errors.append("%s: %s" % (cand_id, exc))
                if not serial and prefer == "cloud":
                    detail = "; ".join(cloud_errors) if cloud_errors else "all cloud devices are currently leased"
                    raise RuntimeError("cloud device provisioning failed: %s" % detail)
            elif prefer == "cloud" and not self.cloud_devices:
                raise RuntimeError("prefer=cloud requested, but no cloud devices are registered in device_agent")

            # 3. Local emulator / USB fallback (or explicit prefer=local)
            if not serial:
                devices = [d for d in self._devices() if not self._is_cloud_serial(d)]
                if devices:
                    serial = devices[0]
                    self.log("reusing local device %s" % serial)
                else:
                    self._start_emulator(avd)
                    deadline = time.time() + self.boot_timeout
                    while time.time() < deadline:
                        time.sleep(3)
                        devices = [d for d in self._devices() if not self._is_cloud_serial(d)]
                        if devices:
                            serial = devices[0]
                            break
                    if not serial:
                        raise RuntimeError("emulator did not appear within %ds" % self.boot_timeout)
                if not self._wait_boot(serial):
                    raise RuntimeError("device %s did not finish booting" % serial)
                device_type = "local_emulator" if serial.startswith("emulator-") else "local_usb"
                meta = self._probe_device_meta(serial)

            # 4. Wire recording proxy cleanly for cloud (adb reverse) vs local (10.0.2.2)
            device_proxy = ""
            proxy_mode = ""
            eff_port = parse_proxy_port(proxy, proxy_port)
            if proxy or eff_port > 0:
                device_proxy, proxy_mode = self._apply_proxy_locked(serial, proxy, eff_port)

            # 5. Record lease
            self.leases[serial] = {
                "task_id": task_id,
                "leased_at": time.time(),
                "device_id": chosen_dev_id,
                "is_cloud": device_type == "cloud_real",
                "proxy_port": eff_port,
                "package": package,
            }

            # 6. Install APK / verify package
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
                    installed = False
            resp = {
                "ok": True,
                "serial": serial,
                "package": package or self._foreground_package(serial),
                "installed": installed,
                "device_type": device_type,
                "device_id": chosen_dev_id,
                "proxy_mode": proxy_mode,
                "device_proxy": device_proxy,
                "meta": meta,
            }
            if cloud_errors and device_type != "cloud_real":
                resp["cloud_fallback_reason"] = "; ".join(cloud_errors)[:400]
            return resp

    def health(self):
        with self.lock:
            devs = self._devices()
            connected = set(devs)
            cloud = [self._sanitize_cloud_record(k, v, connected) for k, v in sorted(self.cloud_devices.items())]
            return {
                "ok": True,
                "service": "obsidra-device-agent",
                "avd": self.avd,
                "adb_devices": devs,
                "cloud_devices": cloud,
                "cloud_count": len(cloud),
                "cloud_connected_count": sum(1 for c in cloud if c["connected"]),
                "ssh_available": bool(self.ssh),
                "emulator_available": bool(self.emulator),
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
        cleanup_pkg = (req.get("cleanup_package") or "").strip()
        shutdown = bool(req.get("shutdown"))
        close_tunnel = bool(req.get("close_tunnel", shutdown))
        with self.lock:
            if not serial:
                return {"ok": True, "kept": "pool"}
            dev_id, _ = self._find_cloud_by_serial(serial)
            if dev_id or self._is_cloud_serial(serial):
                # Cloud phone: NEVER destroy/kill the remote VM; only clean proxy/reverse/frida and optionally close SSH tunnel.
                if serial in self._devices():
                    self._cleanup_cloud_device_locked(serial, cleanup_pkg)
                self.leases.pop(serial, None)
                tunnel_closed = False
                if close_tunnel and dev_id:
                    self._run([self.adb, "disconnect", serial], timeout=10)
                    self._stop_tunnel_locked(dev_id)
                    tunnel_closed = True
                return {
                    "ok": True,
                    "released": serial,
                    "device_type": "cloud_real",
                    "device_id": dev_id or "",
                    "tunnel_closed": tunnel_closed,
                }
            self.leases.pop(serial, None)
            if shutdown:
                try:
                    self._run([self.adb, "-s", serial, "shell", "settings", "put", "global", "http_proxy", ":0"], timeout=10)
                except Exception:
                    pass
                self._run([self.adb, "-s", serial, "emu", "kill"], timeout=30)
                return {"ok": True, "stopped": serial, "device_type": "local_emulator"}
            return {"ok": True, "kept": serial, "device_type": "local_emulator"}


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
        if self.path == "/cloud/devices":
            if not self._allowed():
                return self._send(401, {"ok": False, "error": "unauthorized"})
            return self._send(200, PROVISIONER.list_cloud_devices())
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
            if self.path == "/cloud/register":
                return self._send(200, PROVISIONER.register_cloud_device(req))
            if self.path == "/cloud/connect":
                return self._send(200, PROVISIONER.connect_cloud_device(req))
            if self.path == "/cloud/disconnect":
                return self._send(200, PROVISIONER.disconnect_cloud_device(req))
            if self.path == "/cloud/remove":
                return self._send(200, PROVISIONER.remove_cloud_device(req))
            return self._send(404, {"ok": False, "error": "not found"})
        except ValueError as exc:
            return self._send(400, {"ok": False, "error": str(exc)[:800]})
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
    sys.stderr.write("device-agent: listening on %s:%d (avd=%s data=%s cloud=%d)\n" % (
        args.host, args.port, args.avd, args.data_root, len(PROVISIONER.cloud_devices)))
    srv.serve_forever()


if __name__ == "__main__":
    main()
