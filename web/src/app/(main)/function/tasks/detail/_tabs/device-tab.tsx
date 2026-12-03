"use client";

import * as React from "react";

import {
  ActivityIcon,
  ArrowDownIcon,
  ArrowLeftIcon,
  ArrowUpIcon,
  CameraIcon,
  ChevronRightIcon,
  CircleIcon,
  CopyIcon,
  CornerDownLeftIcon,
  DeleteIcon,
  EyeIcon,
  HandIcon,
  PanelRightCloseIcon,
  PanelRightOpenIcon,
  PauseIcon,
  PlayIcon,
  PlugIcon,
  PowerOffIcon,
  RefreshCwIcon,
  SendIcon,
  ShieldCheckIcon,
  ShieldOffIcon,
  SmartphoneIcon,
  SquareIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Spinner } from "@/components/ui/spinner";
import { api } from "@/lib/api";
import type { TrafficDetail, TrafficExchange } from "@/lib/types";
import { copyText } from "@/lib/utils";

interface CloudDeviceEntry {
  id: string;
  pad_code?: string;
  label?: string;
  android_version?: string;
  region?: string;
  country_code?: string;
  tier?: string;
  serial?: string;
  connected?: boolean;
  tunnel_alive?: boolean;
  leased_by?: string;
  auto_refresh_ready?: boolean;
  meta?: {
    manufacturer?: string;
    model?: string;
    android_version?: string;
    abi?: string;
    phone_number?: string;
    public_ip?: string;
    rooted?: boolean;
  };
}

interface ActionEntry {
  id: string;
  ts: string;
  actor: "operator" | "system";
  text: string;
}

interface TapMark {
  id: number;
  pctX: number;
  pctY: number;
}

interface DragVector {
  x1Pct: number;
  y1Pct: number;
  x2Pct: number;
  y2Pct: number;
}

type StreamEngine = "h264" | "mjpeg";

function statusTone(code: number): string {
  if (code >= 500) return "text-rose-400 border-rose-500/30 bg-rose-500/10";
  if (code >= 400) return "text-amber-400 border-amber-500/30 bg-amber-500/10";
  if (code >= 300) return "text-sky-400 border-sky-500/30 bg-sky-500/10";
  return "text-emerald-400 border-emerald-500/30 bg-emerald-500/10";
}

function shortTime(ts: string): string {
  if (!ts) return "";
  const idx = ts.indexOf("T");
  if (idx >= 0) return ts.slice(idx + 1, idx + 9);
  return ts.slice(0, 8);
}

function extractCodecFromAnnexBSPS(payload: Uint8Array): string {
  // Find 00 00 00 01 67 (SPS) and format avc1.PPCCLL
  for (let i = 0; i + 7 < payload.length; i++) {
    if (
      payload[i] === 0 &&
      payload[i + 1] === 0 &&
      payload[i + 2] === 0 &&
      payload[i + 3] === 1 &&
      (payload[i + 4] & 0x1f) === 7
    ) {
      const p = payload[i + 5].toString(16).padStart(2, "0");
      const c = payload[i + 6].toString(16).padStart(2, "0");
      const l = payload[i + 7].toString(16).padStart(2, "0");
      return `avc1.${p}${c}${l}`;
    }
  }
  return "avc1.42c01f";
}

/**
 * Hardware-accelerated WebCodecs H.264 renderer reading our 5-byte length-framed
 * Annex-B stream (/api/mobile/device/h264). Automatically calls onFallback() if
 * WebCodecs is unavailable or no keyframe arrives within 5 seconds.
 */
function H264ScreenCanvas({
  serial,
  active,
  streamNonce,
  className,
  onFallback,
  onFps,
  onDimensions,
}: {
  serial: string;
  active: boolean;
  streamNonce: number;
  className: string;
  onFallback: (reason: string) => void;
  onFps: (fps: number) => void;
  onDimensions: (w: number, h: number) => void;
}) {
  const canvasRef = React.useRef<HTMLCanvasElement | null>(null);
  const onFallbackRef = React.useRef(onFallback);
  const onFpsRef = React.useRef(onFps);
  const onDimsRef = React.useRef(onDimensions);
  onFallbackRef.current = onFallback;
  onFpsRef.current = onFps;
  onDimsRef.current = onDimensions;

  React.useEffect(() => {
    if (!active || !serial) {
      onFpsRef.current(0);
      return;
    }
    if (typeof window === "undefined" || typeof VideoDecoder === "undefined" || typeof EncodedVideoChunk === "undefined") {
      onFallbackRef.current("WebCodecs unavailable in this browser");
      return;
    }

    let cancelled = false;
    const ac = new AbortController();
    let decoder: VideoDecoder | null = null;
    let configured = false;
    let gotFirstFrame = false;
    let frameTimes: number[] = [];

    const fpsTimer = window.setInterval(() => {
      const cutoff = performance.now() - 1000;
      frameTimes = frameTimes.filter((t) => t >= cutoff);
      onFpsRef.current(frameTimes.length);
    }, 500);

    const startupTimeout = window.setTimeout(() => {
      if (!gotFirstFrame && !cancelled) {
        ac.abort();
        onFallbackRef.current("H.264 stream timed out; switched to MJPEG");
      }
    }, 5500);

    function drawFrame(frame: VideoFrame) {
      try {
        const canvas = canvasRef.current;
        if (!canvas || cancelled) return;
        const fw = frame.displayWidth || frame.codedWidth;
        const fh = frame.displayHeight || frame.codedHeight;
        if (fw > 0 && fh > 0 && (canvas.width !== fw || canvas.height !== fh)) {
          canvas.width = fw;
          canvas.height = fh;
          onDimsRef.current(fw, fh);
        }
        const ctx = canvas.getContext("2d");
        if (ctx) {
          ctx.drawImage(frame, 0, 0, canvas.width, canvas.height);
        }
        gotFirstFrame = true;
        frameTimes.push(performance.now());
      } finally {
        frame.close();
      }
    }

    async function run() {
      try {
        decoder = new VideoDecoder({
          output: drawFrame,
          error: (err) => {
            if (!cancelled) {
              ac.abort();
              onFallbackRef.current(`VideoDecoder error (${err?.message || "decode"}); switched to MJPEG`);
            }
          },
        });

        const storedTok = typeof window !== "undefined" ? localStorage.getItem("obsidra_token") : null;
        const resp = await fetch(api.mobile.h264StreamUrl(serial), {
          signal: ac.signal,
          credentials: "include",
          headers: storedTok ? { Authorization: `Bearer ${storedTok}` } : undefined,
        });
        if (!resp.ok || !resp.body) {
          throw new Error(`HTTP ${resp.status}`);
        }
        const reader = resp.body.getReader();
        let buf = new Uint8Array(0);
        let tsUs = 0;

        while (!cancelled) {
          const { done, value } = await reader.read();
          if (done) break;
          if (!value || value.length === 0) continue;

          // Append incoming chunk
          const merged = new Uint8Array(buf.length + value.length);
          merged.set(buf, 0);
          merged.set(value, buf.length);
          buf = merged;

          // Parse 5-byte framed Access Units: [flags:1][len:4 BE][payload:len]
          while (buf.length >= 5) {
            const flags = buf[0];
            const len = ((buf[1] << 24) | (buf[2] << 16) | (buf[3] << 8) | buf[4]) >>> 0;
            if (len === 0 || len > 8 * 1024 * 1024) {
              throw new Error("corrupt H.264 frame length");
            }
            if (buf.length < 5 + len) break;

            const payload = buf.slice(5, 5 + len);
            buf = buf.slice(5 + len);

            const isConfig = (flags & 0x02) !== 0;
            const isKey = (flags & 0x01) !== 0;

            if ((isConfig || isKey) && !configured && decoder && decoder.state !== "closed") {
              const codec = extractCodecFromAnnexBSPS(payload);
              // WebCodecs defaults to MP4 'avc' length-prefixed format unless avc.format='annexb' is set!
              const cfg = {
                codec,
                optimizeForLatency: true,
                avc: { format: "annexb" },
              } as VideoDecoderConfig & { avc?: { format: "annexb" | "avc" } };
              decoder.configure(cfg);
              configured = true;
              if (isConfig) continue;
            }
            if (isConfig) continue;
            if (!configured || !decoder || decoder.state !== "configured") continue;
            if (!gotFirstFrame && !isKey) continue;

            // Keep decode queue shallow to stay real-time
            if (!isKey && decoder.decodeQueueSize > 6) continue;

            tsUs += 33333;
            decoder.decode(
              new EncodedVideoChunk({
                type: isKey ? "key" : "delta",
                timestamp: tsUs,
                data: payload,
              }),
            );
          }
        }
      } catch (err) {
        if (!cancelled && !(err instanceof DOMException && err.name === "AbortError")) {
          const detail = err instanceof Error ? err.message : String(err);
          onFallbackRef.current(`H.264 interrupted (${detail}); switched to MJPEG`);
        }
      }
    }

    void run();

    return () => {
      cancelled = true;
      window.clearTimeout(startupTimeout);
      window.clearInterval(fpsTimer);
      ac.abort();
      if (decoder && decoder.state !== "closed") {
        try {
          decoder.close();
        } catch {
          // ignore close race
        }
      }
      onFpsRef.current(0);
    };
  }, [serial, active, streamNonce]);

  return <canvas ref={canvasRef} className={className} />;
}

export function DeviceTab({
  taskId,
  taskStatus,
  onTaskControlChanged,
}: {
  taskId: string;
  taskStatus?: string;
  onTaskControlChanged?: () => void;
}) {
  const [devices, setDevices] = React.useState<CloudDeviceEntry[]>([]);
  const [rawAdbDevices, setRawAdbDevices] = React.useState<string[]>([]);
  const [selectedId, setSelectedId] = React.useState<string>("");
  const [activeSerial, setActiveSerial] = React.useState<string>("");
  const [deviceInfo, setDeviceInfo] = React.useState<{
    width: number;
    height: number;
    http_proxy: string;
    foreground: string;
  } | null>(null);

  const [loadingFleet, setLoadingFleet] = React.useState(true);
  const [busyAction, setBusyAction] = React.useState<string>("");
  const [takeControl, setTakeControl] = React.useState(false);
  const [pausedByTakeControl, setPausedByTakeControl] = React.useState(false);

  // Stream controls: H.264 WebCodecs primary (up to 30 fps) with automatic MJPEG fallback
  const [streamEngine, setStreamEngine] = React.useState<StreamEngine>("h264");
  const [streamActive, setStreamActive] = React.useState(true);
  const [streamNonce, setStreamNonce] = React.useState(0);
  const [streamError, setStreamError] = React.useState(false);
  const [measuredFps, setMeasuredFps] = React.useState(0);
  const [streamDims, setStreamDims] = React.useState<{ w: number; h: number }>({ w: 9, h: 19 });

  // Hideable Traffic Proxy panel (persisted per browser)
  const [showTraffic, setShowTraffic] = React.useState<boolean>(() => {
    if (typeof window === "undefined") return true;
    const saved = window.localStorage.getItem("obsidra_device_show_traffic");
    return saved === null ? true : saved === "1";
  });

  const [textInput, setTextInput] = React.useState("");
  const [tapMarks, setTapMarks] = React.useState<TapMark[]>([]);
  const [dragVector, setDragVector] = React.useState<DragVector | null>(null);
  const [hoverCoord, setHoverCoord] = React.useState<{ x: number; y: number } | null>(null);
  const [actions, setActions] = React.useState<ActionEntry[]>([]);

  // Live traffic proxy drawer state
  const [exchanges, setExchanges] = React.useState<TrafficExchange[]>([]);
  const [trafficHost, setTrafficHost] = React.useState("");
  const [trafficQuery, setTrafficQuery] = React.useState("");
  const [trafficLive, setTrafficLive] = React.useState(true);
  const [selectedExchangeId, setSelectedExchangeId] = React.useState<string>("");
  const [exchangeDetail, setExchangeDetail] = React.useState<TrafficDetail | null>(null);
  const [loadingDetail, setLoadingDetail] = React.useState(false);

  const stageRef = React.useRef<HTMLDivElement | null>(null);
  const pointerStartRef = React.useRef<{
    x: number;
    y: number;
    pctX: number;
    pctY: number;
    clientX: number;
    clientY: number;
    at: number;
  } | null>(null);

  React.useEffect(() => {
    try {
      window.localStorage.setItem("obsidra_device_show_traffic", showTraffic ? "1" : "0");
    } catch {
      // ignore storage errors
    }
  }, [showTraffic]);

  const pushAction = React.useCallback((actor: "operator" | "system", text: string) => {
    const ts = new Date().toTimeString().slice(0, 8);
    setActions((prev) => [{ id: `${Date.now()}-${Math.random()}`, ts, actor, text }, ...prev].slice(0, 30));
  }, []);

  const loadFleet = React.useCallback(
    async (silent = false) => {
      if (!silent) setLoadingFleet(true);
      try {
        const res = await api.mobile.devices();
        const list = res.host_device_agent?.cloud_devices ?? [];
        const adb = res.local_adb?.devices ?? [];
        setDevices(list);
        setRawAdbDevices(adb);
        setSelectedId((prev) => {
          if (prev && (list.some((d) => d.id === prev) || adb.includes(prev))) return prev;
          const own = list.find((d) => d.leased_by === taskId);
          if (own) return own.id;
          const conn = list.find((d) => d.connected && d.serial);
          if (conn) return conn.id;
          if (list.length > 0) return list[0].id;
          return adb[0] ?? "";
        });
      } catch (e) {
        if (!silent) toast.error(e instanceof Error ? e.message : "Failed to load mobile fleet");
      } finally {
        if (!silent) setLoadingFleet(false);
      }
    },
    [taskId],
  );

  React.useEffect(() => {
    void loadFleet(false);
    const id = window.setInterval(() => void loadFleet(true), 8000);
    return () => window.clearInterval(id);
  }, [loadFleet]);

  const selectedCloud = React.useMemo(
    () => devices.find((d) => d.id === selectedId) ?? null,
    [devices, selectedId],
  );

  const resolvedSerial = React.useMemo(() => {
    if (selectedCloud) {
      return selectedCloud.connected && selectedCloud.serial ? selectedCloud.serial : "";
    }
    if (rawAdbDevices.includes(selectedId)) return selectedId;
    return "";
  }, [selectedCloud, selectedId, rawAdbDevices]);

  React.useEffect(() => {
    if (busyAction === "connect" && !resolvedSerial) return;
    setActiveSerial((prev) => {
      if (prev === resolvedSerial) return prev;
      setStreamError(false);
      return resolvedSerial;
    });
  }, [resolvedSerial, busyAction]);

  const refreshDeviceInfo = React.useCallback(async (serial: string) => {
    if (!serial) {
      setDeviceInfo(null);
      return;
    }
    try {
      const info = await api.mobile.deviceInfo(serial);
      const w = info.width || 1080;
      const h = info.height || 1920;
      setDeviceInfo({
        width: w,
        height: h,
        http_proxy: info.http_proxy || "",
        foreground: info.foreground || "",
      });
      setStreamDims({ w, h });
    } catch {
      // Keep last known dimensions on transient poll error.
    }
  }, []);

  React.useEffect(() => {
    if (!activeSerial) {
      setDeviceInfo(null);
      return;
    }
    void refreshDeviceInfo(activeSerial);
    const id = window.setInterval(() => void refreshDeviceInfo(activeSerial), 10000);
    return () => window.clearInterval(id);
  }, [activeSerial, refreshDeviceInfo]);

  // Poll live proxy traffic ONLY when the Traffic Proxy drawer is visible (zero wasted calls when hidden).
  const loadTraffic = React.useCallback(async () => {
    try {
      const res = await api.traffic(1, 30, trafficHost.trim(), "", trafficQuery.trim());
      setExchanges(res.exchanges ?? []);
    } catch {
      // Ignore transient poll errors.
    }
  }, [trafficHost, trafficQuery]);

  React.useEffect(() => {
    if (!showTraffic) return;
    void loadTraffic();
    if (!trafficLive) return;
    const id = window.setInterval(() => void loadTraffic(), 2500);
    return () => window.clearInterval(id);
  }, [showTraffic, loadTraffic, trafficLive]);

  React.useEffect(() => {
    if (!selectedExchangeId) {
      setExchangeDetail(null);
      return;
    }
    let active = true;
    setLoadingDetail(true);
    api
      .trafficExchange(selectedExchangeId)
      .then((d) => {
        if (active) setExchangeDetail(d);
      })
      .catch(() => {
        if (active) setExchangeDetail(null);
      })
      .finally(() => {
        if (active) setLoadingDetail(false);
      });
    return () => {
      active = false;
    };
  }, [selectedExchangeId]);

  // Global keyboard shortcut: press "t" outside inputs to toggle Traffic Proxy drawer.
  React.useEffect(() => {
    function onKey(e: KeyboardEvent) {
      if (e.metaKey || e.ctrlKey || e.altKey) return;
      const tag = (e.target as HTMLElement | null)?.tagName;
      if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return;
      if (document.activeElement === stageRef.current && takeControl) return;
      if (e.key === "t" || e.key === "T") {
        setShowTraffic((v) => !v);
      }
    }
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [takeControl]);

  // ---- Control Bar Actions ----
  async function handleConnect() {
    setBusyAction("connect");
    try {
      const res = await api.mobile.ensure({
        task_id: taskId,
        device_id: selectedCloud?.id || undefined,
        prefer: "cloud",
        proxy_port: 8788,
      });
      if (!res.ok) throw new Error(res.error || "Connect failed");
      setActiveSerial(res.serial);
      setStreamEngine("h264");
      setStreamActive(true);
      setStreamError(false);
      setStreamNonce((n) => n + 1);
      pushAction("system", `Connected ${res.device_id || res.serial} (${res.device_proxy || "proxy off"})`);
      toast.success(`Connected ${res.device_id || res.serial}`);
      await loadFleet(true);
      await refreshDeviceInfo(res.serial);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Failed to connect cloud device");
    } finally {
      setBusyAction("");
    }
  }

  async function handleRelease() {
    if (!selectedCloud && !activeSerial) return;
    setBusyAction("release");
    try {
      await api.mobile.disconnect({ id: selectedCloud?.id, serial: activeSerial || undefined });
      pushAction("system", `Released ${selectedCloud?.id || activeSerial} (SSH tunnel closed)`);
      setActiveSerial("");
      setDeviceInfo(null);
      setTakeControl(false);
      toast.success("Device released cleanly");
      await loadFleet(true);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Release failed");
    } finally {
      setBusyAction("");
    }
  }

  async function handleSyncFleet() {
    setBusyAction("sync");
    try {
      const res = await api.mobile.syncFleet();
      pushAction("system", `Synced ${res.synced_count} cloud phones`);
      toast.success(`Synced ${res.synced_count} cloud devices`);
      await loadFleet(true);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Fleet sync failed");
    } finally {
      setBusyAction("");
    }
  }

  async function handleToggleProxy() {
    if (!activeSerial) return;
    setBusyAction("proxy");
    const enable = !deviceInfo?.http_proxy;
    try {
      const res = await api.mobile.deviceProxy(activeSerial, enable ? 8788 : 0);
      pushAction("operator", enable ? `Proxy ON (${res.http_proxy})` : "Proxy OFF");
      toast.success(enable ? `Proxy routed → ${res.http_proxy}` : "Proxy cleared");
      await refreshDeviceInfo(activeSerial);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Proxy toggle failed");
    } finally {
      setBusyAction("");
    }
  }

  async function handleToggleControl() {
    if (!takeControl) {
      setTakeControl(true);
      pushAction("operator", "Control armed");
      stageRef.current?.focus();
      if (taskStatus === "running") {
        try {
          // keep_mobile_leases: true pauses the AI agent WITHOUT disconnecting the live cloud phone!
          await api.controlTask(taskId, "pause", { keep_mobile_leases: true });
          setPausedByTakeControl(true);
          onTaskControlChanged?.();
          toast.info("Control armed — agent paused while keeping cloud device connected");
        } catch {
          toast.info("Control armed");
        }
      }
    } else {
      setTakeControl(false);
      pushAction("operator", "Control handed back");
      if (pausedByTakeControl) {
        try {
          await api.controlTask(taskId, "resume");
          setPausedByTakeControl(false);
          onTaskControlChanged?.();
          toast.success("Task resumed");
        } catch {
          setPausedByTakeControl(false);
        }
      }
    }
  }

  async function handleSaveEvidence() {
    if (!activeSerial) return;
    setBusyAction("evidence");
    try {
      const res = await api.mobile.saveEvidence(activeSerial, taskId, "device-screen");
      pushAction("operator", `Saved ${res.path}`);
      toast.success(`Saved to Files: ${res.path}`);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Save evidence failed");
    } finally {
      setBusyAction("");
    }
  }

  // ---- Interactive Coordinate & Gesture Handling ----
  function mapClientToDevice(clientX: number, clientY: number) {
    const el = stageRef.current;
    if (!el) return null;
    const rect = el.getBoundingClientRect();
    if (rect.width <= 0 || rect.height <= 0) return null;
    const normX = Math.max(0, Math.min(1, (clientX - rect.left) / rect.width));
    const normY = Math.max(0, Math.min(1, (clientY - rect.top) / rect.height));
    const devW = deviceInfo?.width || 1080;
    const devH = deviceInfo?.height || 1920;
    return {
      x: Math.round(normX * devW),
      y: Math.round(normY * devH),
      pctX: normX * 100,
      pctY: normY * 100,
    };
  }

  function showTapMark(pctX: number, pctY: number) {
    const id = Date.now() + Math.random();
    setTapMarks((prev) => [...prev, { id, pctX, pctY }]);
    window.setTimeout(() => {
      setTapMarks((prev) => prev.filter((m) => m.id !== id));
    }, 450);
  }

  function handlePointerDown(e: React.PointerEvent<HTMLDivElement>) {
    if (!activeSerial) return;
    if (!takeControl) {
      toast.info("Click 'Take Control' to tap or swipe");
      return;
    }
    e.currentTarget.setPointerCapture(e.pointerId);
    e.currentTarget.focus();
    const pt = mapClientToDevice(e.clientX, e.clientY);
    if (!pt) return;
    pointerStartRef.current = { ...pt, clientX: e.clientX, clientY: e.clientY, at: Date.now() };
  }

  function handlePointerMove(e: React.PointerEvent<HTMLDivElement>) {
    if (!activeSerial || !takeControl) {
      if (hoverCoord) setHoverCoord(null);
      return;
    }
    const pt = mapClientToDevice(e.clientX, e.clientY);
    if (!pt) return;
    setHoverCoord({ x: pt.x, y: pt.y });
    const start = pointerStartRef.current;
    if (start && Math.hypot(e.clientX - start.clientX, e.clientY - start.clientY) >= 12) {
      setDragVector({ x1Pct: start.pctX, y1Pct: start.pctY, x2Pct: pt.pctX, y2Pct: pt.pctY });
    }
  }

  async function handlePointerUp(e: React.PointerEvent<HTMLDivElement>) {
    const start = pointerStartRef.current;
    pointerStartRef.current = null;
    setDragVector(null);
    if (!start || !activeSerial || !takeControl) return;
    const end = mapClientToDevice(e.clientX, e.clientY);
    if (!end) return;

    const dist = Math.hypot(e.clientX - start.clientX, e.clientY - start.clientY);
    showTapMark(end.pctX, end.pctY);

    try {
      if (dist < 12) {
        await api.mobile.input({ serial: activeSerial, action: "tap", x: end.x, y: end.y });
        pushAction("operator", `tap (${end.x}, ${end.y})`);
      } else {
        const dur = Math.max(150, Math.min(1100, Date.now() - start.at));
        await api.mobile.input({
          serial: activeSerial,
          action: "swipe",
          x: start.x,
          y: start.y,
          x2: end.x,
          y2: end.y,
          duration_ms: dur,
        });
        pushAction("operator", `swipe (${start.x},${start.y}) -> (${end.x},${end.y})`);
      }
      if (showTraffic) window.setTimeout(() => void loadTraffic(), 650);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Input failed");
    }
  }

  async function handleStageKeyDown(e: React.KeyboardEvent<HTMLDivElement>) {
    if (!activeSerial || !takeControl) return;
    if (e.metaKey || e.ctrlKey || e.altKey) return;
    if (e.key === "Enter") {
      e.preventDefault();
      await sendKey("enter", "ENTER");
    } else if (e.key === "Backspace") {
      e.preventDefault();
      await sendKey("del", "DEL");
    } else if (e.key === "Escape") {
      e.preventDefault();
      await sendKey("back", "BACK");
    } else if (e.key === "Tab") {
      e.preventDefault();
      await sendKey("tab", "TAB");
    } else if (e.key.length === 1 && e.key.charCodeAt(0) >= 32 && e.key.charCodeAt(0) <= 126) {
      e.preventDefault();
      try {
        await api.mobile.input({ serial: activeSerial, action: "text", text: e.key });
      } catch {
        // ignore dropped single keystroke
      }
    }
  }

  async function sendKey(keycode: string, label: string) {
    if (!activeSerial) return;
    if (!takeControl) {
      toast.info("Click 'Take Control' first");
      return;
    }
    try {
      await api.mobile.input({ serial: activeSerial, action: "key", keycode });
      pushAction("operator", `key ${label}`);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Key failed");
    }
  }

  async function sendQuickSwipe(dir: "up" | "down") {
    if (!activeSerial) return;
    if (!takeControl) {
      toast.info("Click 'Take Control' first");
      return;
    }
    const w = deviceInfo?.width || 1080;
    const h = deviceInfo?.height || 1920;
    const x = Math.round(w * 0.5);
    const y1 = Math.round(h * (dir === "up" ? 0.72 : 0.28));
    const y2 = Math.round(h * (dir === "up" ? 0.28 : 0.72));
    try {
      await api.mobile.input({ serial: activeSerial, action: "swipe", x, y: y1, x2: x, y2, duration_ms: 280 });
      pushAction("operator", `scroll ${dir}`);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Swipe failed");
    }
  }

  async function sendText(e: React.FormEvent) {
    e.preventDefault();
    const txt = textInput.trim();
    if (!txt || !activeSerial) return;
    if (!takeControl) {
      toast.info("Click 'Take Control' first");
      return;
    }
    try {
      await api.mobile.input({ serial: activeSerial, action: "text", text: txt });
      pushAction("operator", `sent ${txt.length} chars`);
      setTextInput("");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Text send failed");
    }
  }

  const handleH264Fallback = React.useCallback(
    (reason: string) => {
      setStreamEngine("mjpeg");
      pushAction("system", reason);
    },
    [pushAction],
  );

  const sortedDevices = React.useMemo(() => {
    return [...devices].sort((a, b) => {
      const sa = a.leased_by === taskId ? 0 : a.connected ? 1 : 2;
      const sb = b.leased_by === taskId ? 0 : b.connected ? 1 : 2;
      if (sa !== sb) return sa - sb;
      return a.id.localeCompare(b.id);
    });
  }, [devices, taskId]);

  const aspectW = deviceInfo?.width || streamDims.w || 9;
  const aspectH = deviceInfo?.height || streamDims.h || 19;

  return (
    <div className="flex flex-col gap-3">
      {/* Slim Workspace Header Bar — one clean surface, zero visual noise */}
      <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border bg-card px-3 py-2">
        <div className="flex min-w-0 flex-wrap items-center gap-2">
          <SmartphoneIcon className="size-4 shrink-0 text-muted-foreground" />
          <select
            aria-label="Select cloud device"
            className="h-8 max-w-[340px] rounded-md border border-input bg-background px-2.5 font-mono text-xs text-foreground focus:outline-none focus:ring-1 focus:ring-ring"
            value={selectedId}
            onChange={(e) => setSelectedId(e.target.value)}
            disabled={loadingFleet}
          >
            {sortedDevices.length === 0 && rawAdbDevices.length === 0 && (
              <option value="">No synced devices — click Sync</option>
            )}
            {sortedDevices.map((d) => {
              const tag =
                d.leased_by === taskId
                  ? "[This task]"
                  : d.leased_by
                    ? `[Task #${d.leased_by}]`
                    : d.connected
                      ? "[Live]"
                      : "[Idle]";
              const sim = d.meta?.phone_number ? ` · ${d.meta.phone_number}` : "";
              return (
                <option key={d.id} value={d.id}>
                  {`${tag} ${d.id} · Android ${d.android_version || "?"} · ${d.country_code || d.region || "Cloud"}${sim}`}
                </option>
              );
            })}
            {rawAdbDevices
              .filter((ser) => !devices.some((d) => d.serial === ser))
              .map((ser) => (
                <option key={ser} value={ser}>
                  [ADB] {ser}
                </option>
              ))}
          </select>

          {/* Real state indicator: solid dot, no decorative glow or pulse */}
          <span
            className={`inline-flex items-center gap-1.5 rounded-md border px-2 py-1 font-mono text-[11px] ${
              activeSerial
                ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-400"
                : "border-border bg-muted/40 text-muted-foreground"
            }`}
          >
            <span className={`size-1.5 rounded-full ${activeSerial ? "bg-emerald-400" : "bg-muted-foreground/60"}`} />
            {activeSerial || "Disconnected"}
          </span>

          {activeSerial && (
            <Button
              size="sm"
              variant="outline"
              className="h-7 gap-1.5 px-2 font-mono text-[11px]"
              onClick={handleToggleProxy}
              disabled={busyAction !== ""}
              title="Toggle recording proxy (adb reverse -> 127.0.0.1:8788)"
            >
              {deviceInfo?.http_proxy ? (
                <>
                  <ShieldCheckIcon className="size-3.5 text-emerald-400" />
                  {deviceInfo.http_proxy}
                </>
              ) : (
                <>
                  <ShieldOffIcon className="size-3.5 text-muted-foreground" />
                  Proxy off
                </>
              )}
            </Button>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          {!activeSerial ? (
            <Button
              size="sm"
              className="h-8 gap-1.5"
              onClick={handleConnect}
              disabled={busyAction !== "" || (!selectedCloud && devices.length === 0)}
            >
              {busyAction === "connect" ? <Spinner className="size-3.5" /> : <PlugIcon className="size-3.5" />}
              Connect
            </Button>
          ) : (
            <>
              <Button
                size="sm"
                variant={takeControl ? "default" : "outline"}
                className={`h-8 gap-1.5 ${
                  takeControl ? "border-amber-500/50 bg-amber-500 text-zinc-950 hover:bg-amber-400" : ""
                }`}
                onClick={handleToggleControl}
              >
                {takeControl ? <HandIcon className="size-3.5" /> : <EyeIcon className="size-3.5" />}
                {takeControl ? "Hand Back" : "Take Control"}
              </Button>
              <Button
                size="sm"
                variant="outline"
                className="h-8 gap-1.5"
                onClick={handleSaveEvidence}
                disabled={busyAction !== ""}
                title="Save full-resolution PNG to this task's Files tab"
              >
                {busyAction === "evidence" ? <Spinner className="size-3.5" /> : <CameraIcon className="size-3.5" />}
                Save PNG
              </Button>
              <Button
                size="sm"
                variant="outline"
                className="h-8 gap-1.5 text-rose-400 hover:text-rose-300"
                onClick={handleRelease}
                disabled={busyAction !== ""}
              >
                {busyAction === "release" ? <Spinner className="size-3.5" /> : <PowerOffIcon className="size-3.5" />}
                Release
              </Button>
            </>
          )}

          <Button
            size="sm"
            variant="ghost"
            className="h-8 gap-1 px-2 text-xs"
            onClick={handleSyncFleet}
            disabled={busyAction !== ""}
            title="Sync cloud fleet"
          >
            <RefreshCwIcon className={`size-3.5 ${busyAction === "sync" ? "animate-spin" : ""}`} />
            Sync ({devices.length})
          </Button>

          {/* Hideable Traffic Proxy drawer toggle (shortcut: T) */}
          <Button
            size="sm"
            variant={showTraffic ? "secondary" : "outline"}
            className="h-8 gap-1.5 px-2.5 text-xs"
            aria-expanded={showTraffic}
            onClick={() => setShowTraffic((v) => !v)}
            title="Show or hide live recording proxy traffic (shortcut: T)"
          >
            {showTraffic ? <PanelRightCloseIcon className="size-3.5" /> : <PanelRightOpenIcon className="size-3.5" />}
            Traffic Proxy
            {showTraffic && exchanges.length > 0 && (
              <span className="ml-0.5 rounded bg-background/70 px-1 font-mono text-[10px] text-muted-foreground">
                {exchanges.length}
              </span>
            )}
          </Button>
        </div>
      </div>

      {/* Main Stage: dynamically expands when Traffic Proxy is hidden */}
      <div
        className={`grid grid-cols-1 gap-4 transition-all duration-200 ${
          showTraffic ? "lg:grid-cols-12" : "mx-auto w-full max-w-5xl lg:grid-cols-12"
        }`}
      >
        {/* Left: Phone Stage */}
        <div
          className={`flex flex-col rounded-lg border bg-card ${
            takeControl && activeSerial ? "border-amber-500/50" : "border-border"
          } ${showTraffic ? "lg:col-span-5 xl:col-span-4" : "lg:col-span-6"}`}
        >
          {/* Phone Stage Header */}
          <div className="flex items-center justify-between gap-2 border-b border-border px-3 py-2">
            <div className="min-w-0">
              <div className="flex items-center gap-2 text-xs font-medium">
                <span>
                  {selectedCloud?.meta?.manufacturer || selectedCloud?.meta?.model
                    ? `${selectedCloud.meta.manufacturer ?? ""} ${selectedCloud.meta.model ?? ""}`.trim()
                    : "Device Screen"}
                </span>
                {activeSerial && streamActive && (
                  <span className="rounded border border-border bg-muted/50 px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground">
                    {streamEngine === "h264"
                      ? measuredFps > 0
                        ? `H.264 · ${measuredFps} fps`
                        : "H.264 · ready"
                      : "MJPEG"}
                  </span>
                )}
              </div>
              {takeControl && activeSerial && (
                <p className="mt-0.5 font-mono text-[10px] text-amber-400">
                  Control armed — click to tap, drag to swipe, type directly
                  {pausedByTakeControl ? " (agent paused)" : ""}
                </p>
              )}
            </div>

            {activeSerial && (
              <div className="flex items-center gap-1">
                <Button
                  size="sm"
                  variant="ghost"
                  className="h-7 px-2 font-mono text-[10px]"
                  onClick={() => {
                    setStreamEngine((m) => (m === "h264" ? "mjpeg" : "h264"));
                    setStreamError(false);
                    setStreamNonce((n) => n + 1);
                  }}
                  title="Switch stream transport between smooth H.264 WebCodecs and MJPEG"
                >
                  {streamEngine === "h264" ? "MJPEG" : "H.264"}
                </Button>
                <Button
                  size="sm"
                  variant="ghost"
                  className="h-7 px-1.5"
                  onClick={() => {
                    setStreamActive((v) => !v);
                    setStreamError(false);
                    setStreamNonce((n) => n + 1);
                  }}
                  title={streamActive ? "Pause stream (0 B/s)" : "Resume stream"}
                >
                  {streamActive ? <PauseIcon className="size-3.5" /> : <PlayIcon className="size-3.5" />}
                </Button>
              </div>
            )}
          </div>

          {/* Phone Chassis & Viewport (reserved intrinsic aspect ratio -> zero CLS) */}
          <div className="flex flex-1 flex-col items-center justify-center gap-3 p-4">
            <div
              className={`relative w-full overflow-hidden rounded-[26px] border-[3px] bg-zinc-950 p-1.5 ${
                takeControl && activeSerial ? "border-amber-500/60" : "border-zinc-800"
              } ${showTraffic ? "max-w-[330px]" : "max-w-[380px]"}`}
            >
              <div
                ref={stageRef}
                tabIndex={activeSerial ? 0 : -1}
                onKeyDown={handleStageKeyDown}
                onPointerDown={handlePointerDown}
                onPointerMove={handlePointerMove}
                onPointerUp={handlePointerUp}
                onPointerLeave={() => {
                  setHoverCoord(null);
                  setDragVector(null);
                }}
                style={{ aspectRatio: `${aspectW} / ${aspectH}` }}
                className={`relative w-full max-h-[68vh] select-none overflow-hidden rounded-[20px] bg-black outline-none ${
                  takeControl && activeSerial ? "cursor-crosshair" : "cursor-default"
                }`}
              >
                {activeSerial && streamActive && !streamError ? (
                  streamEngine === "h264" ? (
                    <H264ScreenCanvas
                      serial={activeSerial}
                      active={streamActive}
                      streamNonce={streamNonce}
                      className="block h-full w-full object-contain"
                      onFallback={handleH264Fallback}
                      onFps={setMeasuredFps}
                      onDimensions={(w, h) => setStreamDims({ w, h })}
                    />
                  ) : (
                    // eslint-disable-next-line @next/next/no-img-element
                    <img
                      key={`${activeSerial}-${streamNonce}`}
                      src={api.mobile.streamUrl(activeSerial)}
                      alt="Live Android device screen"
                      draggable={false}
                      fetchPriority="high"
                      onError={() => setStreamError(true)}
                      className="block h-full w-full object-contain"
                    />
                  )
                ) : (
                  <div className="flex h-full w-full flex-col items-center justify-center gap-3 p-6 text-center text-muted-foreground">
                    <SmartphoneIcon className="size-8 opacity-40" />
                    {!activeSerial ? (
                      <>
                        <p className="text-xs">Device disconnected. Connect a pad to start streaming.</p>
                        <Button size="sm" onClick={handleConnect} disabled={busyAction !== ""}>
                          {busyAction === "connect" ? <Spinner className="mr-1.5 size-3.5" /> : null}
                          Connect Pad
                        </Button>
                      </>
                    ) : streamError ? (
                      <>
                        <p className="text-xs text-amber-400">Stream connection dropped.</p>
                        <Button
                          size="sm"
                          variant="outline"
                          onClick={() => {
                            setStreamError(false);
                            setStreamNonce((n) => n + 1);
                          }}
                        >
                          Reconnect Stream
                        </Button>
                      </>
                    ) : (
                      <p className="text-xs">Stream paused (0 B/s idle).</p>
                    )}
                  </div>
                )}

                {/* Live swipe vector preview while dragging */}
                {dragVector && (
                  <svg
                    viewBox="0 0 100 100"
                    preserveAspectRatio="none"
                    className="pointer-events-none absolute inset-0 h-full w-full"
                  >
                    <line
                      x1={dragVector.x1Pct}
                      y1={dragVector.y1Pct}
                      x2={dragVector.x2Pct}
                      y2={dragVector.y2Pct}
                      stroke="#f59e0b"
                      strokeWidth="0.9"
                      strokeDasharray="2 1.5"
                    />
                    <circle cx={dragVector.x1Pct} cy={dragVector.y1Pct} r="1.4" fill="#f59e0b" />
                    <circle cx={dragVector.x2Pct} cy={dragVector.y2Pct} r="1.8" fill="#fbbf24" />
                  </svg>
                )}

                {/* One-shot tap confirmation ring (no infinite loop) */}
                {tapMarks.map((m) => (
                  <span
                    key={m.id}
                    style={{ left: `${m.pctX}%`, top: `${m.pctY}%` }}
                    className="pointer-events-none absolute -ml-3 -mt-3 size-6 rounded-full border-2 border-amber-400 bg-amber-400/20 transition-opacity duration-300"
                  />
                ))}
              </div>
            </div>

            {/* Hardware nav bar + text input directly beneath the phone */}
            {activeSerial && (
              <div className={`flex w-full flex-col gap-2 ${showTraffic ? "max-w-[330px]" : "max-w-[380px]"}`}>
                <div className="grid grid-cols-7 gap-1">
                  <Button
                    size="sm"
                    variant="outline"
                    className="h-8 px-1"
                    onClick={() => void sendKey("back", "BACK")}
                    title="Back (Esc)"
                  >
                    <ArrowLeftIcon className="size-3.5" />
                  </Button>
                  <Button
                    size="sm"
                    variant="outline"
                    className="h-8 px-1"
                    onClick={() => void sendKey("home", "HOME")}
                    title="Home"
                  >
                    <CircleIcon className="size-3.5" />
                  </Button>
                  <Button
                    size="sm"
                    variant="outline"
                    className="h-8 px-1"
                    onClick={() => void sendKey("recents", "RECENTS")}
                    title="Recents"
                  >
                    <SquareIcon className="size-3.5" />
                  </Button>
                  <Button
                    size="sm"
                    variant="outline"
                    className="h-8 px-1"
                    onClick={() => void sendQuickSwipe("up")}
                    title="Scroll down (swipe up)"
                  >
                    <ArrowUpIcon className="size-3.5" />
                  </Button>
                  <Button
                    size="sm"
                    variant="outline"
                    className="h-8 px-1"
                    onClick={() => void sendQuickSwipe("down")}
                    title="Scroll up (swipe down)"
                  >
                    <ArrowDownIcon className="size-3.5" />
                  </Button>
                  <Button
                    size="sm"
                    variant="outline"
                    className="h-8 px-1"
                    onClick={() => void sendKey("del", "DEL")}
                    title="Backspace"
                  >
                    <DeleteIcon className="size-3.5" />
                  </Button>
                  <Button
                    size="sm"
                    variant="outline"
                    className="h-8 px-1"
                    onClick={() => void sendKey("enter", "ENTER")}
                    title="Enter"
                  >
                    <CornerDownLeftIcon className="size-3.5" />
                  </Button>
                </div>

                <form onSubmit={sendText} className="flex gap-1.5">
                  <Input
                    value={textInput}
                    onChange={(e) => setTextInput(e.target.value)}
                    placeholder={takeControl ? "Paste OTP, passcode, or URL..." : "Arm Take Control to type"}
                    disabled={!takeControl}
                    className="h-8 font-mono text-xs"
                  />
                  <Button type="submit" size="sm" className="h-8 px-2.5" disabled={!takeControl || !textInput.trim()}>
                    <SendIcon className="size-3.5" />
                  </Button>
                </form>

                {/* Honest telemetry footer */}
                <div className="flex items-center justify-between gap-2 font-mono text-[10px] text-muted-foreground">
                  <span className="truncate" title={deviceInfo?.foreground || ""}>
                    {deviceInfo?.foreground || "Idle"}
                  </span>
                  <span className="shrink-0">
                    {hoverCoord
                      ? `(${hoverCoord.x}, ${hoverCoord.y})`
                      : deviceInfo?.width
                        ? `${deviceInfo.width}×${deviceInfo.height}`
                        : ""}
                  </span>
                </div>
              </div>
            )}
          </div>
        </div>

        {/* Right: Either Hideable Live Traffic Proxy Drawer OR Clean Device Inspector Rail when Traffic is hidden */}
        {showTraffic ? (
          <div className="flex flex-col gap-3 lg:col-span-7 xl:col-span-8">
            <div className="flex flex-1 flex-col rounded-lg border border-border bg-card">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border px-3 py-2">
                <div className="flex items-center gap-2 text-xs font-medium">
                  <ActivityIcon className="size-3.5 text-emerald-400" />
                  <span>Recording Proxy (:8788)</span>
                </div>
                <div className="flex flex-wrap items-center gap-1.5">
                  <Input
                    value={trafficHost}
                    onChange={(e) => setTrafficHost(e.target.value)}
                    placeholder="Filter host..."
                    className="h-7 w-40 font-mono text-xs"
                  />
                  <Input
                    value={trafficQuery}
                    onChange={(e) => setTrafficQuery(e.target.value)}
                    placeholder="Filter path or RPC..."
                    className="h-7 w-36 font-mono text-xs"
                  />
                  <Button
                    size="sm"
                    variant={trafficLive ? "secondary" : "outline"}
                    className="h-7 px-2 font-mono text-[11px]"
                    onClick={() => setTrafficLive((v) => !v)}
                  >
                    {trafficLive ? "Live" : "Paused"}
                  </Button>
                  <Button size="sm" variant="ghost" className="h-7 px-1.5" onClick={() => void loadTraffic()}>
                    <RefreshCwIcon className="size-3.5" />
                  </Button>
                </div>
              </div>

              <div className="flex flex-1 flex-col gap-3 p-3">
                <div className="max-h-[380px] overflow-auto rounded-md border border-border">
                  {exchanges.length === 0 ? (
                    <div className="py-12 text-center font-mono text-xs text-muted-foreground">
                      No proxy traffic matches this filter yet. Enable Proxy and interact with the app.
                    </div>
                  ) : (
                    <table className="w-full text-left font-mono text-xs">
                      <thead className="sticky top-0 bg-muted/90 text-[10px] uppercase text-muted-foreground">
                        <tr>
                          <th className="px-2.5 py-1.5">Time</th>
                          <th className="px-2 py-1.5">Method</th>
                          <th className="px-2 py-1.5">URL</th>
                          <th className="px-2.5 py-1.5 text-right">Status</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-border/60">
                        {exchanges.map((ex) => {
                          const active = selectedExchangeId === ex.id;
                          return (
                            <tr
                              key={ex.id}
                              onClick={() => setSelectedExchangeId(active ? "" : ex.id)}
                              className={`cursor-pointer transition-colors hover:bg-muted/40 ${
                                active ? "bg-muted/60" : ""
                              }`}
                            >
                              <td className="whitespace-nowrap px-2.5 py-1.5 text-[11px] text-muted-foreground">
                                {shortTime(ex.ts)}
                              </td>
                              <td className="whitespace-nowrap px-2 py-1.5 font-semibold text-foreground">
                                {ex.method}
                              </td>
                              <td className="max-w-[380px] truncate px-2 py-1.5 text-muted-foreground" title={ex.url}>
                                {ex.url}
                              </td>
                              <td className="whitespace-nowrap px-2.5 py-1.5 text-right">
                                <span
                                  className={`inline-block rounded border px-1.5 py-0.5 text-[10px] font-semibold ${statusTone(
                                    ex.status,
                                  )}`}
                                >
                                  {ex.status}
                                </span>
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  )}
                </div>

                {selectedExchangeId && (
                  <div className="grid grid-cols-1 gap-2 rounded-md border border-border bg-muted/20 p-2.5 xl:grid-cols-2">
                    {loadingDetail ? (
                      <div className="col-span-2 flex items-center gap-2 py-4 font-mono text-xs text-muted-foreground">
                        <Spinner className="size-3.5" /> Loading raw HTTP exchange…
                      </div>
                    ) : exchangeDetail ? (
                      <>
                        <div className="min-w-0">
                          <div className="mb-1 flex items-center justify-between">
                            <span className="font-mono text-[10px] font-semibold uppercase text-muted-foreground">
                              Request
                            </span>
                            <Button
                              size="sm"
                              variant="ghost"
                              className="h-6 px-1.5 text-[10px]"
                              onClick={() => void copyText(exchangeDetail.req).then((ok) => ok && toast.success("Request copied"))}
                            >
                              <CopyIcon className="mr-1 size-3" /> Copy
                            </Button>
                          </div>
                          <pre className="max-h-56 overflow-auto rounded border border-border/60 bg-background p-2 font-mono text-[11px] whitespace-pre-wrap break-all">
                            {exchangeDetail.req}
                          </pre>
                        </div>
                        <div className="min-w-0">
                          <div className="mb-1 flex items-center justify-between">
                            <span className="font-mono text-[10px] font-semibold uppercase text-muted-foreground">
                              Response
                            </span>
                            <Button
                              size="sm"
                              variant="ghost"
                              className="h-6 px-1.5 text-[10px]"
                              onClick={() => void copyText(exchangeDetail.resp).then((ok) => ok && toast.success("Response copied"))}
                            >
                              <CopyIcon className="mr-1 size-3" /> Copy
                            </Button>
                          </div>
                          <pre className="max-h-56 overflow-auto rounded border border-border/60 bg-background p-2 font-mono text-[11px] whitespace-pre-wrap break-all">
                            {exchangeDetail.resp}
                          </pre>
                        </div>
                      </>
                    ) : (
                      <div className="col-span-2 py-2 font-mono text-xs text-muted-foreground">
                        Exchange body unavailable.
                      </div>
                    )}
                  </div>
                )}
              </div>
            </div>

            {/* Compact Action Log */}
            <div className="rounded-lg border border-border bg-card px-3 py-2.5">
              <div className="mb-1.5 flex items-center justify-between text-xs font-medium text-muted-foreground">
                <span>Action Log</span>
                <span className="font-mono text-[10px]">Press T to hide Traffic Proxy</span>
              </div>
              {actions.length === 0 ? (
                <p className="font-mono text-xs text-muted-foreground">
                  No device actions recorded yet in this view.
                </p>
              ) : (
                <div className="max-h-28 space-y-1 overflow-auto font-mono text-xs">
                  {actions.map((a) => (
                    <div key={a.id} className="flex items-center gap-2 text-muted-foreground">
                      <span className="text-[10px] opacity-70">{a.ts}</span>
                      <span className="rounded border border-border bg-muted/50 px-1.5 py-0.5 text-[10px] text-foreground">
                        {a.actor}
                      </span>
                      <span className="truncate text-foreground">{a.text}</span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        ) : (
          /* Focus Mode Rail (when Traffic Proxy is hidden): Device Telemetry + Fleet Quick-Switch + Action Log */
          <div className="flex flex-col gap-3 lg:col-span-6">
            <div className="rounded-lg border border-border bg-card p-3">
              <div className="mb-2 flex items-center justify-between">
                <span className="text-xs font-medium">Selected Device Specs</span>
                <Button
                  size="sm"
                  variant="outline"
                  className="h-7 gap-1 px-2 text-xs"
                  onClick={() => setShowTraffic(true)}
                >
                  Open Traffic Proxy <ChevronRightIcon className="size-3.5" />
                </Button>
              </div>
              {selectedCloud ? (
                <dl className="grid grid-cols-2 gap-x-4 gap-y-2 font-mono text-xs">
                  <div>
                    <dt className="text-[10px] text-muted-foreground">Pad ID</dt>
                    <dd className="truncate text-foreground">{selectedCloud.id}</dd>
                  </div>
                  <div>
                    <dt className="text-[10px] text-muted-foreground">Android / ABI</dt>
                    <dd className="text-foreground">
                      Android {selectedCloud.android_version || "?"} · {selectedCloud.meta?.abi || "arm64-v8a"}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-[10px] text-muted-foreground">Region / IP</dt>
                    <dd className="truncate text-foreground">
                      {selectedCloud.region || selectedCloud.country_code || "Cloud"}
                      {selectedCloud.meta?.public_ip ? ` · ${selectedCloud.meta.public_ip}` : ""}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-[10px] text-muted-foreground">Virtual SIM</dt>
                    <dd className="text-foreground">{selectedCloud.meta?.phone_number || "Connect to read"}</dd>
                  </div>
                  <div>
                    <dt className="text-[10px] text-muted-foreground">Lease Owner</dt>
                    <dd className="text-foreground">
                      {selectedCloud.leased_by ? `Task #${selectedCloud.leased_by}` : "Available"}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-[10px] text-muted-foreground">Stream Mode</dt>
                    <dd className="text-foreground">
                      {activeSerial ? (streamEngine === "h264" ? "H.264 WebCodecs" : "MJPEG") : "Idle (0 B/s)"}
                    </dd>
                  </div>
                </dl>
              ) : (
                <p className="font-mono text-xs text-muted-foreground">Select a cloud device above to view specs.</p>
              )}
            </div>

            <div className="flex-1 rounded-lg border border-border bg-card p-3">
              <div className="mb-2 text-xs font-medium">Action Log</div>
              {actions.length === 0 ? (
                <p className="font-mono text-xs text-muted-foreground">
                  Arm Take Control to click, swipe, or type directly onto the phone.
                </p>
              ) : (
                <div className="max-h-72 space-y-1.5 overflow-auto font-mono text-xs">
                  {actions.map((a) => (
                    <div key={a.id} className="flex items-center gap-2">
                      <span className="text-[10px] text-muted-foreground">{a.ts}</span>
                      <span className="rounded border border-border bg-muted/50 px-1.5 py-0.5 text-[10px]">
                        {a.actor}
                      </span>
                      <span className="truncate text-foreground">{a.text}</span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
