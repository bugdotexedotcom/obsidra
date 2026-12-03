"use client";

import * as React from "react";

import {
  ActivityIcon,
  ArrowLeftIcon,
  CameraIcon,
  CircleIcon,
  CornerDownLeftIcon,
  DeleteIcon,
  EyeIcon,
  HandIcon,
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
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Spinner } from "@/components/ui/spinner";
import { api } from "@/lib/api";
import type { TrafficDetail, TrafficExchange } from "@/lib/types";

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

interface TapRipple {
  id: number;
  pctX: number;
  pctY: number;
}

function statusPillClass(code: number): string {
  if (code >= 500) return "bg-rose-500/15 text-rose-400 border-rose-500/30";
  if (code >= 400) return "bg-amber-500/15 text-amber-400 border-amber-500/30";
  if (code >= 300) return "bg-sky-500/15 text-sky-400 border-sky-500/30";
  return "bg-emerald-500/15 text-emerald-400 border-emerald-500/30";
}

function shortTime(ts: string): string {
  if (!ts) return "";
  const idx = ts.indexOf("T");
  if (idx >= 0) return ts.slice(idx + 1, idx + 9);
  return ts.slice(0, 8);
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
  const [streamActive, setStreamActive] = React.useState(true);
  const [streamKey, setStreamKey] = React.useState(0);
  const [streamError, setStreamError] = React.useState(false);

  const [textInput, setTextInput] = React.useState("");
  const [ripples, setRipples] = React.useState<TapRipple[]>([]);
  const [actions, setActions] = React.useState<ActionEntry[]>([]);

  // Live traffic side-pane state
  const [exchanges, setExchanges] = React.useState<TrafficExchange[]>([]);
  const [trafficHost, setTrafficHost] = React.useState("");
  const [trafficQuery, setTrafficQuery] = React.useState("");
  const [trafficLive, setTrafficLive] = React.useState(true);
  const [selectedExchangeId, setSelectedExchangeId] = React.useState<string>("");
  const [exchangeDetail, setExchangeDetail] = React.useState<TrafficDetail | null>(null);
  const [loadingDetail, setLoadingDetail] = React.useState(false);

  const imgRef = React.useRef<HTMLImageElement | null>(null);
  const pointerStartRef = React.useRef<{ x: number; y: number; clientX: number; clientY: number; at: number } | null>(
    null,
  );

  const pushAction = React.useCallback((actor: "operator" | "system", text: string) => {
    const now = new Date();
    const ts = now.toTimeString().slice(0, 8);
    setActions((prev) => [{ id: `${Date.now()}-${Math.random()}`, ts, actor, text }, ...prev].slice(0, 40));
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

        // Pick best default selection on first load:
        // 1) pad leased by THIS task, 2) any connected pad, 3) first pad in fleet, 4) raw adb device.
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

  // Resolve active ADB serial whenever selected device changes or connects.
  React.useEffect(() => {
    if (selectedCloud) {
      setActiveSerial(selectedCloud.connected && selectedCloud.serial ? selectedCloud.serial : "");
    } else if (rawAdbDevices.includes(selectedId)) {
      setActiveSerial(selectedId);
    } else {
      setActiveSerial("");
    }
    setStreamError(false);
  }, [selectedCloud, selectedId, rawAdbDevices]);

  // Fetch device screen geometry & proxy/foreground info while connected.
  const refreshDeviceInfo = React.useCallback(async (serial: string) => {
    if (!serial) {
      setDeviceInfo(null);
      return;
    }
    try {
      const info = await api.mobile.deviceInfo(serial);
      setDeviceInfo({
        width: info.width || 1080,
        height: info.height || 1920,
        http_proxy: info.http_proxy || "",
        foreground: info.foreground || "",
      });
    } catch {
      // Transient ADB blip; keep last known geometry.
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

  // Poll live recording proxy (:8788) traffic.
  const loadTraffic = React.useCallback(async () => {
    try {
      const res = await api.traffic(1, 25, trafficHost.trim(), "", trafficQuery.trim());
      setExchanges(res.exchanges ?? []);
    } catch {
      // Ignore transient poll errors.
    }
  }, [trafficHost, trafficQuery]);

  React.useEffect(() => {
    void loadTraffic();
    if (!trafficLive) return;
    const id = window.setInterval(() => void loadTraffic(), 2500);
    return () => window.clearInterval(id);
  }, [loadTraffic, trafficLive]);

  // Lazy-load clicked exchange detail.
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

  // ---- Actions ----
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
      setStreamActive(true);
      setStreamKey((k) => k + 1);
      setStreamError(false);
      pushAction("system", `Connected ${res.device_id || res.serial} (${res.device_proxy || "no proxy"})`);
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
      pushAction("system", `Synced ${res.synced_count} cloud devices from VSPhone`);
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
      pushAction("operator", enable ? `Enabled proxy (${res.http_proxy})` : "Cleared device HTTP proxy");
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
      pushAction("operator", "Took interactive control of device");
      if (taskStatus === "running") {
        try {
          await api.controlTask(taskId, "pause");
          setPausedByTakeControl(true);
          onTaskControlChanged?.();
          toast.info("Take Control active — task paused so the agent won't fight your taps");
        } catch {
          toast.info("Take Control active");
        }
      } else {
        toast.info("Take Control active — click, drag-swipe, or type directly");
      }
    } else {
      setTakeControl(false);
      pushAction("operator", "Handed control back to Watch mode");
      if (pausedByTakeControl) {
        try {
          await api.controlTask(taskId, "resume");
          setPausedByTakeControl(false);
          onTaskControlChanged?.();
          toast.success("Handed back — task resumed");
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
      pushAction("operator", `Saved screenshot to ${res.path}`);
      toast.success(`Saved to Files: ${res.path}`);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Save evidence failed");
    } finally {
      setBusyAction("");
    }
  }

  // ---- Interactive canvas coordinate mapping ----
  function mapClientToDevice(clientX: number, clientY: number): { x: number; y: number; pctX: number; pctY: number } | null {
    const img = imgRef.current;
    if (!img) return null;
    const rect = img.getBoundingClientRect();
    if (rect.width <= 0 || rect.height <= 0) return null;
    const pctX = Math.max(0, Math.min(1, (clientX - rect.left) / rect.width));
    const pctY = Math.max(0, Math.min(1, (clientY - rect.top) / rect.height));
    const devW = deviceInfo?.width || img.naturalWidth || 1080;
    const devH = deviceInfo?.height || img.naturalHeight || 1920;
    return {
      x: Math.round(pctX * devW),
      y: Math.round(pctY * devH),
      pctX: pctX * 100,
      pctY: pctY * 100,
    };
  }

  function addRipple(pctX: number, pctY: number) {
    const id = Date.now() + Math.random();
    setRipples((prev) => [...prev, { id, pctX, pctY }]);
    window.setTimeout(() => {
      setRipples((prev) => prev.filter((r) => r.id !== id));
    }, 650);
  }

  function handlePointerDown(e: React.PointerEvent<HTMLImageElement>) {
    if (!activeSerial) return;
    if (!takeControl) {
      toast.info("Click 'Take Control' first to tap or swipe the phone");
      return;
    }
    const pt = mapClientToDevice(e.clientX, e.clientY);
    if (!pt) return;
    pointerStartRef.current = { x: pt.x, y: pt.y, clientX: e.clientX, clientY: e.clientY, at: Date.now() };
  }

  async function handlePointerUp(e: React.PointerEvent<HTMLImageElement>) {
    const start = pointerStartRef.current;
    pointerStartRef.current = null;
    if (!start || !activeSerial || !takeControl) return;
    const end = mapClientToDevice(e.clientX, e.clientY);
    if (!end) return;

    const dx = e.clientX - start.clientX;
    const dy = e.clientY - start.clientY;
    const dist = Math.hypot(dx, dy);
    addRipple(end.pctX, end.pctY);

    try {
      if (dist < 12) {
        await api.mobile.input({ serial: activeSerial, action: "tap", x: end.x, y: end.y });
        pushAction("operator", `tap (${end.x}, ${end.y})`);
      } else {
        const dur = Math.max(150, Math.min(1200, Date.now() - start.at));
        await api.mobile.input({
          serial: activeSerial,
          action: "swipe",
          x: start.x,
          y: start.y,
          x2: end.x,
          y2: end.y,
          duration_ms: dur,
        });
        pushAction("operator", `swipe (${start.x},${start.y}) → (${end.x},${end.y})`);
      }
      window.setTimeout(() => void loadTraffic(), 700);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Input failed");
    }
  }

  async function sendKey(keycode: string, label: string) {
    if (!activeSerial) return;
    if (!takeControl) {
      toast.info("Enable 'Take Control' to send device keys");
      return;
    }
    try {
      await api.mobile.input({ serial: activeSerial, action: "key", keycode });
      pushAction("operator", `key ${label}`);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Key event failed");
    }
  }

  async function sendText(e: React.FormEvent) {
    e.preventDefault();
    const txt = textInput.trim();
    if (!txt || !activeSerial) return;
    if (!takeControl) {
      toast.info("Enable 'Take Control' to type onto the phone");
      return;
    }
    try {
      await api.mobile.input({ serial: activeSerial, action: "text", text: txt });
      pushAction("operator", `typed ${txt.length} chars`);
      setTextInput("");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Text input failed");
    }
  }

  const sortedDevices = React.useMemo(() => {
    return [...devices].sort((a, b) => {
      const sa = a.leased_by === taskId ? 0 : a.connected ? 1 : 2;
      const sb = b.leased_by === taskId ? 0 : b.connected ? 1 : 2;
      if (sa !== sb) return sa - sb;
      return a.id.localeCompare(b.id);
    });
  }, [devices, taskId]);

  return (
    <div className="flex flex-col gap-4">
      {/* Top Device Control Bar */}
      <Card>
        <CardContent className="flex flex-wrap items-center justify-between gap-3 py-3">
          <div className="flex min-w-0 flex-wrap items-center gap-2">
            <SmartphoneIcon className="size-4 shrink-0 text-muted-foreground" />
            <select
              aria-label="Select cloud device"
              className="h-8 max-w-[360px] rounded-md border border-input bg-background px-2.5 font-mono text-xs text-foreground focus:outline-none focus:ring-1 focus:ring-ring"
              value={selectedId}
              onChange={(e) => setSelectedId(e.target.value)}
              disabled={loadingFleet}
            >
              {sortedDevices.length === 0 && rawAdbDevices.length === 0 && (
                <option value="">No devices synced — click Sync Fleet</option>
              )}
              {sortedDevices.map((d) => {
                const badge =
                  d.leased_by === taskId
                    ? "● THIS TASK"
                    : d.leased_by
                      ? `● Task #${d.leased_by}`
                      : d.connected
                        ? "● LIVE"
                        : "○";
                const sim = d.meta?.phone_number ? ` · ${d.meta.phone_number}` : "";
                return (
                  <option key={d.id} value={d.id}>
                    {`${badge} ${d.id} · Android ${d.android_version || "?"} · ${d.country_code || d.region || "Cloud"}${sim}`}
                  </option>
                );
              })}
              {rawAdbDevices
                .filter((ser) => !devices.some((d) => d.serial === ser))
                .map((ser) => (
                  <option key={ser} value={ser}>
                    ● ADB {ser}
                  </option>
                ))}
            </select>

            {activeSerial ? (
              <span className="inline-flex items-center gap-1.5 rounded-md border border-emerald-500/30 bg-emerald-500/10 px-2 py-1 font-mono text-[11px] text-emerald-400">
                <span className="size-1.5 rounded-full bg-emerald-400" />
                {activeSerial}
              </span>
            ) : (
              <span className="inline-flex items-center gap-1.5 rounded-md border border-border bg-muted/40 px-2 py-1 font-mono text-[11px] text-muted-foreground">
                Disconnected
              </span>
            )}

            {activeSerial && (
              <Button
                size="sm"
                variant="outline"
                className="h-7 gap-1.5 px-2 font-mono text-[11px]"
                onClick={handleToggleProxy}
                disabled={busyAction !== ""}
                title="Toggle device recording proxy (adb reverse -> 127.0.0.1:8788)"
              >
                {deviceInfo?.http_proxy ? (
                  <>
                    <ShieldCheckIcon className="size-3.5 text-emerald-400" />
                    Proxy {deviceInfo.http_proxy}
                  </>
                ) : (
                  <>
                    <ShieldOffIcon className="size-3.5 text-muted-foreground" />
                    Proxy OFF
                  </>
                )}
              </Button>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-2">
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
                  className="h-8 gap-1.5"
                  onClick={handleToggleControl}
                >
                  {takeControl ? <HandIcon className="size-3.5" /> : <EyeIcon className="size-3.5" />}
                  {takeControl ? "Hand Back (Control ON)" : "Take Control"}
                </Button>
                <Button
                  size="sm"
                  variant="outline"
                  className="h-8 gap-1.5"
                  onClick={handleSaveEvidence}
                  disabled={busyAction !== ""}
                >
                  {busyAction === "evidence" ? <Spinner className="size-3.5" /> : <CameraIcon className="size-3.5" />}
                  Save Evidence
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
              className="h-8 gap-1.5"
              onClick={handleSyncFleet}
              disabled={busyAction !== ""}
              title="Sync 19-device VSPhone fleet"
            >
              <RefreshCwIcon className={`size-3.5 ${busyAction === "sync" ? "animate-spin" : ""}`} />
              Sync ({devices.length})
            </Button>
          </div>
        </CardContent>
      </Card>

      {/* Split Co-Pilot Main Grid */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
        {/* Left Pane: Live Interactive Phone Canvas */}
        <Card className="lg:col-span-5 xl:col-span-4">
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
            <CardTitle className="flex items-center gap-2 text-sm font-medium">
              <span>Live Screen</span>
              {selectedCloud?.meta?.model && (
                <span className="font-mono text-[11px] font-normal text-muted-foreground">
                  {selectedCloud.meta.manufacturer} {selectedCloud.meta.model}
                </span>
              )}
            </CardTitle>
            {activeSerial && (
              <Button
                size="sm"
                variant="ghost"
                className="h-7 px-2 font-mono text-[11px]"
                onClick={() => {
                  setStreamActive((v) => !v);
                  setStreamError(false);
                  setStreamKey((k) => k + 1);
                }}
              >
                {streamActive ? "Pause Stream" : "Resume Stream"}
              </Button>
            )}
          </CardHeader>
          <CardContent className="flex flex-col items-center gap-3">
            {takeControl && activeSerial && (
              <div className="w-full rounded-md border border-violet-500/30 bg-violet-500/10 px-2.5 py-1.5 text-center font-mono text-[11px] text-violet-300">
                Interactive control active — click to tap, drag to swipe{pausedByTakeControl ? " (task paused)" : ""}
              </div>
            )}

            <div className="relative flex w-full max-w-[360px] items-center justify-center overflow-hidden rounded-2xl border-2 border-border bg-black/80 shadow-inner">
              {activeSerial && streamActive && !streamError ? (
                <div className="relative w-full select-none">
                  {/* eslint-disable-next-line @next/next/no-img-element */}
                  <img
                    ref={imgRef}
                    key={`${activeSerial}-${streamKey}`}
                    src={api.mobile.streamUrl(activeSerial)}
                    alt="Live Android device screen"
                    draggable={false}
                    onPointerDown={handlePointerDown}
                    onPointerUp={handlePointerUp}
                    onError={() => setStreamError(true)}
                    className={`block max-h-[620px] w-full object-contain ${
                      takeControl ? "cursor-crosshair" : "cursor-default"
                    }`}
                  />
                  {ripples.map((rp) => (
                    <span
                      key={rp.id}
                      style={{ left: `${rp.pctX}%`, top: `${rp.pctY}%` }}
                      className="pointer-events-none absolute -ml-3 -mt-3 size-6 animate-ping rounded-full border-2 border-violet-400 bg-violet-500/30"
                    />
                  ))}
                </div>
              ) : (
                <div className="flex aspect-[9/19] w-full flex-col items-center justify-center gap-3 p-6 text-center text-muted-foreground">
                  <SmartphoneIcon className="size-10 opacity-35" />
                  {!activeSerial ? (
                    <>
                      <p className="text-xs">No live cloud device connected for this view.</p>
                      <Button size="sm" onClick={handleConnect} disabled={busyAction !== ""}>
                        {busyAction === "connect" ? <Spinner className="mr-1.5 size-3.5" /> : null}
                        Connect Selected Pad
                      </Button>
                    </>
                  ) : streamError ? (
                    <>
                      <p className="text-xs text-amber-400">Stream interrupted.</p>
                      <Button
                        size="sm"
                        variant="outline"
                        onClick={() => {
                          setStreamError(false);
                          setStreamKey((k) => k + 1);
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
            </div>

            {/* Hardware nav & quick text input */}
            {activeSerial && (
              <div className="flex w-full max-w-[360px] flex-col gap-2">
                <div className="grid grid-cols-5 gap-1.5">
                  <Button
                    size="sm"
                    variant="outline"
                    className="h-8 px-1.5"
                    onClick={() => void sendKey("back", "BACK")}
                    title="Back"
                  >
                    <ArrowLeftIcon className="size-3.5" />
                  </Button>
                  <Button
                    size="sm"
                    variant="outline"
                    className="h-8 px-1.5"
                    onClick={() => void sendKey("home", "HOME")}
                    title="Home"
                  >
                    <CircleIcon className="size-3.5" />
                  </Button>
                  <Button
                    size="sm"
                    variant="outline"
                    className="h-8 px-1.5"
                    onClick={() => void sendKey("recents", "RECENTS")}
                    title="Recents"
                  >
                    <SquareIcon className="size-3.5" />
                  </Button>
                  <Button
                    size="sm"
                    variant="outline"
                    className="h-8 px-1.5"
                    onClick={() => void sendKey("del", "DEL")}
                    title="Backspace"
                  >
                    <DeleteIcon className="size-3.5" />
                  </Button>
                  <Button
                    size="sm"
                    variant="outline"
                    className="h-8 px-1.5"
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
                    placeholder={takeControl ? "Type text to send to phone..." : "Enable Take Control to type"}
                    disabled={!takeControl}
                    className="h-8 font-mono text-xs"
                  />
                  <Button type="submit" size="sm" className="h-8 px-2.5" disabled={!takeControl || !textInput.trim()}>
                    <SendIcon className="size-3.5" />
                  </Button>
                </form>

                {deviceInfo?.foreground && (
                  <p className="truncate font-mono text-[10px] text-muted-foreground" title={deviceInfo.foreground}>
                    Active: {deviceInfo.foreground}
                    {deviceInfo.width > 0 ? ` · ${deviceInfo.width}×${deviceInfo.height}` : ""}
                  </p>
                )}
              </div>
            )}
          </CardContent>
        </Card>

        {/* Right Pane: Synced Live Proxy Traffic (:8788) + Action Timeline */}
        <div className="flex flex-col gap-4 lg:col-span-7 xl:col-span-8">
          <Card className="flex flex-1 flex-col">
            <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-2 space-y-0 pb-2">
              <CardTitle className="flex items-center gap-2 text-sm font-medium">
                <ActivityIcon className="size-4 text-emerald-400" />
                Live Recording Proxy (:8788)
              </CardTitle>
              <div className="flex flex-wrap items-center gap-1.5">
                <Input
                  value={trafficHost}
                  onChange={(e) => setTrafficHost(e.target.value)}
                  placeholder="Host filter (e.g. 136.228.160.228)"
                  className="h-7 w-44 font-mono text-xs"
                />
                <Input
                  value={trafficQuery}
                  onChange={(e) => setTrafficQuery(e.target.value)}
                  placeholder="Search path / RPC..."
                  className="h-7 w-36 font-mono text-xs"
                />
                <Button
                  size="sm"
                  variant={trafficLive ? "secondary" : "outline"}
                  className="h-7 px-2 font-mono text-[11px]"
                  onClick={() => setTrafficLive((v) => !v)}
                >
                  {trafficLive ? "● Live" : "Paused"}
                </Button>
                <Button size="sm" variant="ghost" className="h-7 px-2" onClick={() => void loadTraffic()}>
                  <RefreshCwIcon className="size-3.5" />
                </Button>
              </div>
            </CardHeader>
            <CardContent className="flex flex-col gap-3">
              <div className="max-h-[340px] overflow-auto rounded-md border border-border">
                {exchanges.length === 0 ? (
                  <div className="py-10 text-center font-mono text-xs text-muted-foreground">
                    No matching proxy exchanges yet. Tap inside the app to capture live API traffic.
                  </div>
                ) : (
                  <table className="w-full text-left font-mono text-xs">
                    <thead className="sticky top-0 bg-muted/80 text-[10px] uppercase text-muted-foreground backdrop-blur">
                      <tr>
                        <th className="px-2.5 py-1.5">Time</th>
                        <th className="px-2 py-1.5">Method</th>
                        <th className="px-2 py-1.5">URL</th>
                        <th className="px-2 py-1.5 text-right">Status</th>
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
                              active ? "bg-violet-500/10" : ""
                            }`}
                          >
                            <td className="whitespace-nowrap px-2.5 py-1.5 text-[11px] text-muted-foreground">
                              {shortTime(ex.ts)}
                            </td>
                            <td className="whitespace-nowrap px-2 py-1.5 font-semibold text-sky-400">{ex.method}</td>
                            <td className="max-w-[360px] truncate px-2 py-1.5 text-foreground" title={ex.url}>
                              {ex.url}
                            </td>
                            <td className="whitespace-nowrap px-2 py-1.5 text-right">
                              <span
                                className={`inline-block rounded border px-1.5 py-0.5 text-[10px] font-semibold ${statusPillClass(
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
                      <Spinner className="size-3.5" /> Loading exchange…
                    </div>
                  ) : exchangeDetail ? (
                    <>
                      <div className="min-w-0">
                        <div className="mb-1 font-mono text-[10px] font-semibold uppercase text-muted-foreground">
                          Request
                        </div>
                        <pre className="max-h-48 overflow-auto rounded bg-background/80 p-2 font-mono text-[11px] whitespace-pre-wrap break-all">
                          {exchangeDetail.req}
                        </pre>
                      </div>
                      <div className="min-w-0">
                        <div className="mb-1 font-mono text-[10px] font-semibold uppercase text-muted-foreground">
                          Response
                        </div>
                        <pre className="max-h-48 overflow-auto rounded bg-background/80 p-2 font-mono text-[11px] whitespace-pre-wrap break-all">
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
            </CardContent>
          </Card>

          <Card>
            <CardHeader className="pb-2">
              <CardTitle className="text-sm font-medium">Operator &amp; Device Log</CardTitle>
            </CardHeader>
            <CardContent>
              {actions.length === 0 ? (
                <p className="font-mono text-xs text-muted-foreground">
                  Connect a pad or enable Take Control to see live taps, swipes, and saved evidence here.
                </p>
              ) : (
                <div className="max-h-40 space-y-1 overflow-auto font-mono text-xs">
                  {actions.map((a) => (
                    <div key={a.id} className="flex items-center gap-2 text-muted-foreground">
                      <span className="text-[10px] opacity-70">{a.ts}</span>
                      <span
                        className={`rounded px-1.5 py-0.5 text-[10px] ${
                          a.actor === "operator"
                            ? "bg-violet-500/15 text-violet-300"
                            : "bg-emerald-500/15 text-emerald-300"
                        }`}
                      >
                        {a.actor}
                      </span>
                      <span className="truncate text-foreground">{a.text}</span>
                    </div>
                  ))}
                </div>
              )}
            </CardContent>
          </Card>
        </div>
      </div>
    </div>
  );
}
