#!/usr/bin/env python3
"""Host-side unified Cloud Fleet & Local Android/iOS Device Provisioner for Obsidra.

The Obsidra server runs in a container and reaches the host's adb server through
ADB_SERVER_SOCKET=tcp:host.docker.internal:5037 and this provisioner on :8799.
This agent runs on the host next to the Android SDK (and OpenSSH / Xcode simctl)
and handles:
  - Starting adb with `-a` so containers can reach tcp:host.docker.internal:5037
  - Syncing the full VSPhone cloud fleet (userEquipment/list + utils/padInfo)
  - Zero-copy-paste auto-fetch & auto-refresh of rotating 24h SSH->ADB credentials
    (userEquipment/padAdb with {"padCode": ..., "enabled": true})
  - Self-healing SSH-to-ADB tunnels using SSH_ASKPASS (zero secret leakage in argv/logs),
    loopback-only forwarding, conflict-free local ports, keepalives, and auto-reconnect
  - Capability-aware fleet selection (android_version, region, pad_code, task leases)
  - Cloud-native proxy wiring: `adb reverse tcp:<port> tcp:<port>` + `http_proxy=127.0.0.1:<port>`
  - Non-destructive cloud release hygiene (reset proxy, clear reverse/forward, stop frida-server,
    optional pm clear, disconnect adb, close SSH tunnel without touching remote VM)
  - Opt-in local Android AVD / iOS Simulator fallback when prefer="local"
"""
import argparse
import atexit
import datetime
import json
import os
import re
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


_HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$")
_USER_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,80}$")
_REMOTE_RE = re.compile(r"^([A-Za-z0-9._-]+):(\d{1,5})$")
_VSPHONE_API_BASE = "https://api.vsphone.com/vsphone/api"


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


def parse_expire_epoch(expire_str):
    """Parse VSPhone expireTime like '2026-12-04 15:58:32' (UTC+8) to unix epoch seconds, or 0."""
    s = (expire_str or "").strip()
    if not s:
        return 0.0
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S"):
        try:
            dt = datetime.datetime.strptime(s[:19], fmt)
            # VSPhone backend timestamps are UTC+8 (Asia/Shanghai)
            tz = datetime.timezone(datetime.timedelta(hours=8))
            return dt.replace(tzinfo=tz).timestamp()
        except ValueError:
            continue
    return 0.0


def match_region(dev, want_region):
    want = (want_region or "").strip().lower()
    if not want:
        return True
    meta = dev.get("meta") or {}
    hay = " ".join(str(x or "") for x in (
        dev.get("region"), dev.get("country_code"),
        meta.get("region"), meta.get("country_code"), meta.get("sim_country"),
    )).lower()
    aliases = {
        "hk": ("hk", "hong kong"),
        "hong kong": ("hk", "hong kong"),
        "vn": ("vn", "vietnam"),
        "vietnam": ("vn", "vietnam"),
        "kr": ("kr", "south korea", "korea"),
        "south korea": ("kr", "south korea", "korea"),
        "uk": ("gb", "uk", "united kingdom"),
        "gb": ("gb", "uk", "united kingdom"),
        "united kingdom": ("gb", "uk", "united kingdom"),
        "th": ("th", "thailand"),
        "thailand": ("th", "thailand"),
        "sg": ("sg", "singapore"),
        "us": ("us", "united states"),
    }
    tokens = aliases.get(want, (want,))
    return any(tok in hay for tok in tokens)


def match_android_version(dev, want_ver):
    want = (want_ver or "").strip().lower().replace("android", "").strip()
    if not want:
        return True
    meta = dev.get("meta") or {}
    have = str(dev.get("android_version") or meta.get("android_version") or "").strip().lower().replace("android", "").strip()
    if not have:
        return False
    return have == want or have.startswith(want + ".")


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
        self.vsphone_acct_path = os.path.join(self.data_root, "vsphone_account.json")
        self.known_hosts_path = os.path.join(self.data_root, "cloud_known_hosts")
        self.askpass_path = os.path.join(self.data_root, ".obsidra-ssh-askpass")
        self.cloud_devices = {}   # id -> dict (contains ssh_key internally; never returned over HTTP)
        self.vsphone_account = {} # {"token": str, "user_id": str} (0600 on disk; never returned)
        self.cloud_procs = {}     # id -> subprocess.Popen
        self.leases = {}          # serial -> {"task_id": str, "leased_at": float, ...}

        self._ensure_askpass_helper()
        self._load_cloud_devices()
        self._load_vsphone_account()
        if start_adb:
            self._reap_orphaned_tunnels()
            self._ensure_adb_all_interfaces()

    def _reap_orphaned_tunnels(self):
        """Terminate any stale ssh processes left behind by a prior crashed/restarted device-agent."""
        marker = "UserKnownHostsFile=%s" % self.known_hosts_path
        try:
            out = subprocess.run(["ps", "-eo", "pid,comm,args"], capture_output=True, text=True, timeout=10).stdout
            for line in out.splitlines()[1:]:
                parts = line.strip().split(None, 2)
                if len(parts) < 3:
                    continue
                pid_s, comm, args = parts
                if os.path.basename(comm) != "ssh" or marker not in args:
                    continue
                try:
                    os.kill(int(pid_s), signal.SIGTERM)
                except Exception:
                    pass
        except Exception:
            pass

    def shutdown_all_tunnels(self):
        """Cleanly terminate all managed SSH tunnel child processes on agent exit."""
        with self.lock:
            for dev_id in list(self.cloud_procs.keys()):
                self._stop_tunnel_locked(dev_id)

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

    def _load_vsphone_account(self):
        if not os.path.isfile(self.vsphone_acct_path):
            return
        try:
            with open(self.vsphone_acct_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                self.vsphone_account = data
        except Exception as exc:
            self.log("warning: failed reading %s: %s" % (self.vsphone_acct_path, exc))

    def _save_vsphone_account(self):
        os.makedirs(self.data_root, exist_ok=True)
        tmp = self.vsphone_acct_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(self.vsphone_account, f, indent=2, sort_keys=True)
        os.chmod(tmp, 0o600)
        os.replace(tmp, self.vsphone_acct_path)

    def _ensure_adb_all_interfaces(self):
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
        p = int(dev.get("local_port") or 0)
        return ("localhost:%d" % p) if p > 0 else ""

    def _find_cloud_by_serial(self, serial):
        if not serial:
            return None, None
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
        if not port or int(port) <= 0:
            return False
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

    def _allocate_free_local_port(self, preferred=0, exclude_id=""):
        used = {int(d.get("local_port") or 0) for k, d in self.cloud_devices.items() if k != exclude_id}
        if preferred and 1024 <= int(preferred) <= 65535 and int(preferred) not in used and not self._port_listening(preferred):
            return int(preferred)
        # Find an unused ephemeral TCP port on loopback
        for _ in range(25):
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
            s.close()
            if port not in used and 1024 <= port <= 65535:
                return port
        raise RuntimeError("unable to allocate free local loopback port for cloud SSH tunnel")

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

    def _vsphone_api_call(self, path, body=None, timeout=20):
        token = (self.vsphone_account.get("token") or "").strip()
        uid = (self.vsphone_account.get("user_id") or "").strip()
        if not token:
            raise RuntimeError("vsphone account token is not configured")
        headers = {
            "Token": token,
            "supplierType": "0",
            "clientType": "web",
            "requestSource": "wechat-miniapp",
            "appVersion": "312031434",
            "Content-Type": "application/json",
        }
        if uid:
            headers["userId"] = uid
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(
            _VSPHONE_API_BASE + "/" + path.lstrip("/"),
            data=data,
            headers=headers,
            method="POST" if body is not None else "GET",
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def _refresh_vsphone_pad_adb_locked(self, dev_id):
        """Zero-copy-paste auto-fetch/auto-refresh of VSPhone 24h SSH+ADB tunnel & SIM/IP metadata."""
        dev = self.cloud_devices.get(dev_id)
        if not dev:
            raise RuntimeError("unknown cloud device %r" % (dev_id,))
        pad_code = (dev.get("pad_code") or "").strip()
        if not pad_code:
            raise RuntimeError("cloud device %s has no pad_code for VSPhone auto-refresh" % dev_id)
        if not (self.vsphone_account.get("token") or "").strip():
            raise RuntimeError("vsphone token not configured in device_agent for auto-refresh")

        res = self._vsphone_api_call("userEquipment/padAdb", {"padCode": pad_code, "enabled": True})
        if res.get("code") != 200 or not isinstance(res.get("data"), dict):
            raise RuntimeError("vsphone padAdb failed for %s (code=%s msg=%s)" % (pad_code, res.get("code"), res.get("msg")))
        data = res["data"]
        raw_cmd = (data.get("command") or "").strip()
        key = (data.get("key") or "").strip()
        expire_at = (data.get("expireTime") or "").strip()
        if not raw_cmd or not key:
            raise RuntimeError("vsphone padAdb returned incomplete command/key for %s" % pad_code)
        parsed = parse_ssh_command(raw_cmd)
        # Keep VSPhone's local port if free, otherwise allocate a conflict-free loopback port.
        local_port = self._allocate_free_local_port(parsed["local_port"], exclude_id=dev_id)
        dev["ssh_user"] = parsed["ssh_user"]
        dev["ssh_host"] = parsed["ssh_host"]
        dev["ssh_port"] = parsed["ssh_port"]
        dev["local_port"] = local_port
        dev["remote_target"] = parsed["remote_target"]
        dev["ssh_key"] = key
        dev["expire_at"] = expire_at

        # Best-effort enrich with SIM / virtual phone number / public IP / timezone / GPS from utils/padInfo
        try:
            info = self._vsphone_api_call("utils/padInfo", {"padCode": pad_code})
            if info.get("code") == 200 and isinstance(info.get("data"), dict):
                idta = info["data"]
                meta = dev.setdefault("meta", {})
                if idta.get("phoneNumber"):
                    meta["phone_number"] = str(idta["phoneNumber"])
                if idta.get("simCountry"):
                    meta["sim_country"] = str(idta["simCountry"])
                if idta.get("simIso"):
                    meta["sim_carrier"] = str(idta["simIso"])
                if idta.get("publicIp"):
                    meta["public_ip"] = str(idta["publicIp"])
                if idta.get("timeZone"):
                    meta["timezone"] = str(idta["timeZone"])
                if idta.get("padImei"):
                    meta["imei"] = str(idta["padImei"])
        except Exception:
            pass
        self._save_cloud_devices()
        self.log("auto-refreshed VSPhone 24h SSH+ADB credentials for %s (port=%d exp=%s)" % (pad_code, local_port, expire_at))

    def sync_vsphone_fleet(self, req):
        token = (req.get("token") or "").strip()
        user_id = str(req.get("user_id") or "").strip()
        with self.lock:
            if token:
                self.vsphone_account["token"] = token
            if user_id:
                self.vsphone_account["user_id"] = user_id
            if token or user_id:
                self._save_vsphone_account()
            res = self._vsphone_api_call("userEquipment/list?supplierType=-1&queryAuthorizedEquipments=true")
            if res.get("code") != 200:
                raise RuntimeError("vsphone userEquipment/list failed (code=%s msg=%s)" % (res.get("code"), res.get("msg")))
            raw_pads = []
            for grp in (res.get("data") or []):
                if isinstance(grp, dict) and isinstance(grp.get("userPads"), list):
                    raw_pads.extend(grp["userPads"])
            synced = 0
            for p in raw_pads:
                pad_code = (p.get("padCode") or "").strip()
                if not pad_code or not _ID_RE.match(pad_code):
                    continue
                prev = self.cloud_devices.get(pad_code) or {}
                meta = dict(prev.get("meta") or {})
                ver = str(p.get("androidVersion") or "").strip()
                if ver:
                    meta["android_version"] = ver
                region = str(p.get("armCountryMsg") or "").strip()
                cc = str(p.get("countryCode") or "").strip()
                if region:
                    meta["region"] = region
                if cc:
                    meta["country_code"] = cc
                tier = str(p.get("configName") or "").strip()
                if tier:
                    meta["tier"] = tier
                self.cloud_devices[pad_code] = {
                    "provider": "vsphone",
                    "pad_code": pad_code,
                    "label": "%s Android %s (%s)" % (tier or "VIP", ver or "?", region or cc or "Cloud"),
                    "android_version": ver,
                    "region": region,
                    "country_code": cc,
                    "tier": tier,
                    "pad_expire_ms": int(p.get("signExpirationTimeTamp") or 0),
                    "ssh_user": prev.get("ssh_user", "s"),
                    "ssh_host": prev.get("ssh_host", ""),
                    "ssh_port": int(prev.get("ssh_port") or 1824),
                    "local_port": int(prev.get("local_port") or 0),
                    "remote_target": prev.get("remote_target", "localhost:1"),
                    "ssh_key": prev.get("ssh_key", ""),
                    "expire_at": prev.get("expire_at", ""),
                    "meta": meta,
                    "last_connected_at": int(prev.get("last_connected_at") or 0),
                }
                synced += 1
            self._save_cloud_devices()
            connected = set(self._devices())
            items = [self._sanitize_cloud_record(k, v, connected) for k, v in sorted(self.cloud_devices.items())]
            return {"ok": True, "synced_count": synced, "total_cloud_devices": len(items), "devices": items}

    def _probe_device_meta(self, serial):
        cmd = (
            "echo abi=$(getprop ro.product.cpu.abi); "
            "echo release=$(getprop ro.build.version.release); "
            "echo sdk=$(getprop ro.build.version.sdk); "
            "echo manufacturer=$(getprop ro.product.manufacturer); "
            "echo model=$(getprop ro.product.model); "
            "echo qemu=$(getprop ro.kernel.qemu); "
            "echo hardware=$(getprop ro.hardware); "
            "echo uid=$(id -u 2>/dev/null || true); "
            "echo su=$(su -c id 2>/dev/null || su 0 id 2>/dev/null || true)"
        )
        p = self._run([self.adb, "-s", serial, "shell", cmd], timeout=15)
        kv = {}
        for line in (p.stdout or "").splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                kv[k.strip()] = v.strip()
        is_emu = bool(kv.get("qemu") == "1" or "ranchu" in kv.get("hardware", "").lower() or "goldfish" in kv.get("hardware", "").lower())
        rooted = (kv.get("uid") == "0") or ("uid=0(" in kv.get("su", ""))
        return {
            "abi": kv.get("abi", ""),
            "android_version": kv.get("release", ""),
            "sdk": kv.get("sdk", ""),
            "manufacturer": kv.get("manufacturer", ""),
            "model": kv.get("model", ""),
            "is_emulator": is_emu,
            "rooted": rooted,
        }

    def _needs_credential_refresh(self, dev):
        if not dev.get("ssh_host") or not dev.get("ssh_key") or not int(dev.get("local_port") or 0):
            return True
        exp = parse_expire_epoch(dev.get("expire_at"))
        if exp > 0 and time.time() >= (exp - 900):
            return True
        return False

    def _open_ssh_and_adb_locked(self, dev_id, dev):
        serial = self._cloud_serial(dev)
        if not self.ssh:
            raise RuntimeError("ssh binary not found on host; cannot open cloud device tunnel")

        self._stop_tunnel_locked(dev_id)
        if serial:
            self._run([self.adb, "disconnect", serial], timeout=10)
        if self._port_listening(dev["local_port"]):
            # Reassign a clean loopback port automatically instead of failing on port clash.
            dev["local_port"] = self._allocate_free_local_port(0, exclude_id=dev_id)
            serial = self._cloud_serial(dev)
            self._save_cloud_devices()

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
            raise RuntimeError("cloud SSH tunnel failed for %s: %s" % (dev_id, err_txt[:300]))

        c = self._run([self.adb, "connect", serial], timeout=20)
        if "connected" not in (c.stdout + c.stderr).lower():
            self._stop_tunnel_locked(dev_id)
            raise RuntimeError("adb connect %s failed: %s" % (serial, (c.stdout + c.stderr).strip()[:300]))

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

        probed = self._probe_device_meta(serial)
        meta = dict(dev.get("meta") or {})
        meta.update({k: v for k, v in probed.items() if v != "" or k in ("is_emulator", "rooted")})
        dev["meta"] = meta
        if probed.get("android_version"):
            dev["android_version"] = probed["android_version"]
        dev["last_connected_at"] = int(time.time())
        self._save_cloud_devices()
        return serial, meta

    def _connect_cloud_locked(self, dev_id):
        if dev_id not in self.cloud_devices:
            raise RuntimeError("unknown cloud device %r" % (dev_id,))
        dev = self.cloud_devices[dev_id]
        serial = self._cloud_serial(dev)

        # Fast-path: already connected, live, and not expired
        if serial and not self._needs_credential_refresh(dev) and self._tunnel_alive(dev_id) and self._port_listening(dev["local_port"]):
            if serial in self._devices() and self._booted(serial):
                return serial, dev.get("meta") or {}

        can_refresh = bool((dev.get("pad_code") or "").strip() and (self.vsphone_account.get("token") or "").strip())
        refreshed = False
        if self._needs_credential_refresh(dev):
            if can_refresh:
                self._refresh_vsphone_pad_adb_locked(dev_id)
                refreshed = True
            elif not dev.get("ssh_host") or not dev.get("ssh_key"):
                raise RuntimeError("cloud device %s has no SSH tunnel credentials and no VSPhone token for auto-refresh" % dev_id)

        try:
            return self._open_ssh_and_adb_locked(dev_id, dev)
        except Exception as first_err:
            if can_refresh and not refreshed:
                self.log("retrying %s after auto-refreshing VSPhone 24h credentials (previous error: %s)" % (dev_id, first_err))
                self._refresh_vsphone_pad_adb_locked(dev_id)
                return self._open_ssh_and_adb_locked(dev_id, dev)
            raise

    def _cleanup_cloud_device_locked(self, serial, cleanup_package=""):
        # Non-destructive cleanup: reset proxy, clear reverse/forward ports, stop frida-server cleanly (`-x`, never `-f`!).
        try:
            self._run([self.adb, "-s", serial, "shell", "settings", "put", "global", "http_proxy", ":0"], timeout=15)
        except Exception:
            pass
        try:
            self._run([self.adb, "-s", serial, "reverse", "--remove-all"], timeout=15)
        except Exception:
            pass
        try:
            self._run([self.adb, "-s", serial, "forward", "--remove-all"], timeout=15)
        except Exception:
            pass
        try:
            self._run([self.adb, "-s", serial, "shell", "pkill -x frida-server 2>/dev/null || killall frida-server 2>/dev/null || true"], timeout=10)
        except Exception:
            pass
        if cleanup_package:
            try:
                self._run([self.adb, "-s", serial, "shell", "pm", "clear", cleanup_package], timeout=20)
            except Exception:
                pass

    def _sanitize_cloud_record(self, dev_id, dev, connected_serials=None):
        serial = self._cloud_serial(dev)
        alive = bool(serial and self._tunnel_alive(dev_id) and self._port_listening(dev.get("local_port")))
        adb_ready = bool(alive and (serial in connected_serials if connected_serials is not None else serial in self._devices()))
        lease = self.leases.get(serial) if serial else None
        return {
            "id": dev_id,
            "provider": dev.get("provider", "vsphone"),
            "pad_code": dev.get("pad_code", ""),
            "label": dev.get("label", dev_id),
            "android_version": dev.get("android_version") or (dev.get("meta") or {}).get("android_version", ""),
            "region": dev.get("region") or (dev.get("meta") or {}).get("region", ""),
            "country_code": dev.get("country_code") or (dev.get("meta") or {}).get("country_code", ""),
            "tier": dev.get("tier") or (dev.get("meta") or {}).get("tier", ""),
            "serial": serial,
            "ssh_host": dev.get("ssh_host", ""),
            "ssh_port": dev.get("ssh_port", 1824),
            "ssh_user": dev.get("ssh_user", "s"),
            "local_port": dev.get("local_port", 0),
            "remote_target": dev.get("remote_target", "localhost:1"),
            "key_set": bool(dev.get("ssh_key")),
            "auto_refresh_ready": bool((dev.get("pad_code") or "").strip() and (self.vsphone_account.get("token") or "").strip()),
            "expire_at": dev.get("expire_at", ""),
            "pad_expire_ms": int(dev.get("pad_expire_ms") or 0),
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
            return {
                "ok": True,
                "vsphone_auto_refresh": bool((self.vsphone_account.get("token") or "").strip()),
                "devices": items,
            }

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
            if not ssh_key and prev.get("ssh_key"):
                ssh_key = prev["ssh_key"]
            if prev and (prev.get("ssh_host") != parsed["ssh_host"] or prev.get("local_port") != parsed["local_port"] or prev.get("ssh_key") != ssh_key):
                old_serial = self._cloud_serial(prev)
                self._stop_tunnel_locked(dev_id)
                if old_serial:
                    self._run([self.adb, "disconnect", old_serial], timeout=10)
                    self.leases.pop(old_serial, None)
            self.cloud_devices[dev_id] = {
                "provider": provider,
                "pad_code": pad_code or prev.get("pad_code", ""),
                "label": label,
                "android_version": prev.get("android_version", ""),
                "region": prev.get("region", ""),
                "country_code": prev.get("country_code", ""),
                "tier": prev.get("tier", ""),
                "pad_expire_ms": int(prev.get("pad_expire_ms") or 0),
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
        dev_id = (req.get("id") or req.get("device_id") or req.get("pad_code") or "").strip()
        with self.lock:
            if not dev_id:
                if not self.cloud_devices:
                    raise RuntimeError("no cloud devices registered")
                dev_id = sorted(self.cloud_devices.keys())[0]
            self._connect_cloud_locked(dev_id)
            rec = self._sanitize_cloud_record(dev_id, self.cloud_devices[dev_id])
            return {"ok": True, "device": rec}

    def disconnect_cloud_device(self, req):
        dev_id = (req.get("id") or req.get("device_id") or req.get("pad_code") or "").strip()
        serial = (req.get("serial") or "").strip()
        cleanup_pkg = (req.get("cleanup_package") or "").strip()
        with self.lock:
            if not dev_id and serial:
                dev_id, _ = self._find_cloud_by_serial(serial)
            if not dev_id or dev_id not in self.cloud_devices:
                raise RuntimeError("unknown cloud device %r" % (dev_id or serial,))
            dev = self.cloud_devices[dev_id]
            ser = self._cloud_serial(dev)
            if ser and ser in self._devices():
                self._cleanup_cloud_device_locked(ser, cleanup_pkg)
            if ser:
                self._run([self.adb, "disconnect", ser], timeout=10)
                self.leases.pop(ser, None)
            self._stop_tunnel_locked(dev_id)
            rec = self._sanitize_cloud_record(dev_id, dev)
            return {"ok": True, "device": rec}

    def remove_cloud_device(self, req):
        dev_id = (req.get("id") or req.get("device_id") or "").strip()
        with self.lock:
            if dev_id not in self.cloud_devices:
                raise RuntimeError("unknown cloud device %r" % (dev_id,))
            dev = self.cloud_devices[dev_id]
            ser = self._cloud_serial(dev)
            if ser and ser in self._devices():
                self._cleanup_cloud_device_locked(ser)
            if ser:
                self._run([self.adb, "disconnect", ser], timeout=10)
                self.leases.pop(ser, None)
            self._stop_tunnel_locked(dev_id)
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
        if self._is_cloud_serial(serial):
            remote = "/data/local/tmp/obsidra_install.apk"
            push = self._run([self.adb, "-s", serial, "push", artifact_path, remote], timeout=300)
            if push.returncode == 0:
                try:
                    pm = self._run([self.adb, "-s", serial, "shell", "pm", "install", "-r", "-t", remote], timeout=240)
                    if pm.returncode != 0 and "DEPRECATED_SDK_VERSION" in (pm.stdout + pm.stderr):
                        pm = self._run([self.adb, "-s", serial, "shell", "pm", "install", "-r", "-t", "--bypass-low-target-sdk-block", remote], timeout=240)
                    if pm.returncode == 0 and "Success" in (pm.stdout + pm.stderr):
                        return
                finally:
                    self._run([self.adb, "-s", serial, "shell", "rm", "-f", remote], timeout=20)
        p = self._run([self.adb, "-s", serial, "install", "--no-streaming", "-r", "-t", artifact_path], timeout=240)
        if p.returncode != 0 and "DEPRECATED_SDK_VERSION" in (p.stdout + p.stderr):
            p = self._run([self.adb, "-s", serial, "install", "--no-streaming", "-r", "-t", "--bypass-low-target-sdk-block", artifact_path], timeout=240)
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

    def _pick_cloud_candidate_locked(self, task_id, android_version="", region=""):
        """Rank unleased (or same-task-leased) cloud devices matching requested capabilities."""
        candidates = []
        connected = set(self._devices())
        has_vs_tok = bool((self.vsphone_account.get("token") or "").strip())
        for dev_id, dev in sorted(self.cloud_devices.items()):
            if not match_android_version(dev, android_version):
                continue
            if not match_region(dev, region):
                continue
            # Must either have tunnel creds or be auto-refreshable via VSPhone token
            if not (dev.get("ssh_host") and dev.get("ssh_key")) and not (has_vs_tok and (dev.get("pad_code") or "").strip()):
                continue
            ser = self._cloud_serial(dev)
            lease = self.leases.get(ser) if ser else None
            if lease and lease.get("task_id") and task_id and lease["task_id"] != task_id:
                continue
            same_task = bool(lease and task_id and lease.get("task_id") == task_id)
            is_conn = bool(ser and ser in connected and self._tunnel_alive(dev_id))
            has_creds = bool(dev.get("ssh_host") and dev.get("ssh_key"))
            # Prefer: 1) same task, 2) already connected, 3) already has creds, 4) longest pad expiry
            score = (
                0 if same_task else 1,
                0 if is_conn else 1,
                0 if has_creds else 1,
                -int(dev.get("pad_expire_ms") or 0),
                dev_id,
            )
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
        device_id = (req.get("device_id") or req.get("pad_code") or "").strip()
        android_version = str(req.get("android_version") or "").strip()
        region = (req.get("region") or "").strip()
        task_id = (req.get("task_id") or "").strip()

        with self.lock:
            serial = ""
            device_type = "local_emulator"
            chosen_dev_id = ""
            meta = {}
            cloud_errors = []

            # 1. Explicit cloud device_id / pad_code
            if device_id:
                serial, meta = self._connect_cloud_locked(device_id)
                device_type = "cloud_real"
                chosen_dev_id = device_id
            # 2. Cloud fleet (capability-matched + auto-refreshing 24h SSH credentials)
            elif prefer in ("cloud", "auto") and self.cloud_devices:
                cands = self._pick_cloud_candidate_locked(task_id, android_version=android_version, region=region)
                for cand_id in cands:
                    try:
                        serial, meta = self._connect_cloud_locked(cand_id)
                        device_type = "cloud_real"
                        chosen_dev_id = cand_id
                        self.log("selected cloud device id=%s serial=%s" % (cand_id, serial))
                        break
                    except Exception as exc:
                        cloud_errors.append("%s: %s" % (cand_id, exc))
                if not serial and prefer == "cloud":
                    if not cands:
                        raise RuntimeError("no available cloud device matching android_version=%r region=%r" % (android_version, region))
                    raise RuntimeError("cloud device provisioning failed: %s" % "; ".join(cloud_errors[:3]))
            elif prefer == "cloud" and not self.cloud_devices:
                raise RuntimeError("prefer=cloud requested, but no cloud devices are registered in device_agent")

            # 3. Local emulator / USB fallback (only when prefer=local or auto without available cloud)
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
                "vsphone_auto_refresh": bool((self.vsphone_account.get("token") or "").strip()),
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
            if self.path == "/cloud/vsphone/sync":
                return self._send(200, PROVISIONER.sync_vsphone_fleet(req))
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
    atexit.register(PROVISIONER.shutdown_all_tunnels)

    def _handle_sig(signum, _frame):
        PROVISIONER.shutdown_all_tunnels()
        raise SystemExit(0)

    signal.signal(signal.SIGTERM, _handle_sig)
    signal.signal(signal.SIGINT, _handle_sig)
    srv = ThreadingHTTPServer((args.host, args.port), Handler)
    sys.stderr.write("device-agent: listening on %s:%d (avd=%s data=%s cloud=%d)\n" % (
        args.host, args.port, args.avd, args.data_root, len(PROVISIONER.cloud_devices)))
    srv.serve_forever()


if __name__ == "__main__":
    main()
