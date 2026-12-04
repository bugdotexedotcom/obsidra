"use client";

import * as React from "react";

import {
  EyeOffIcon,
  KeyRoundIcon,
  Loader2Icon,
  RefreshCwIcon,
  RotateCwIcon,
  SearchIcon,
  ShieldAlertIcon,
  ShieldCheckIcon,
  ShieldOffIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { api } from "@/lib/api";

interface InstalledAppItem {
  app_name: string;
  package_name: string;
}

export function VSPhoneRootControls({
  padCode,
  adbPackages,
  openAPIConfigured,
  onConfiguredChange,
  onLogAction,
}: {
  padCode: string;
  adbPackages: string[];
  openAPIConfigured: boolean;
  onConfiguredChange?: (configured: boolean) => void;
  onLogAction?: (text: string) => void;
}) {
  const [apps, setApps] = React.useState<InstalledAppItem[]>([]);
  const [loadingApps, setLoadingApps] = React.useState(false);
  const [search, setSearch] = React.useState("");
  const [selected, setSelected] = React.useState<Set<string>>(new Set());
  const [busy, setBusy] = React.useState<string>("");

  // Write-only VSPhone OpenAPI keys editor
  const [showKeyForm, setShowKeyForm] = React.useState(false);
  const [accessKey, setAccessKey] = React.useState("");
  const [secretKey, setSecretKey] = React.useState("");
  const [savingKeys, setSavingKeys] = React.useState(false);

  // Merge VSPhone API apps with any ADB-detected packages so the checklist is always populated.
  const mergedApps = React.useMemo(() => {
    const byPkg = new Map<string, InstalledAppItem>();
    for (const a of apps) {
      if (a.package_name) byPkg.set(a.package_name, a);
    }
    for (const pkg of adbPackages) {
      if (pkg && !byPkg.has(pkg)) {
        byPkg.set(pkg, { app_name: pkg, package_name: pkg });
      }
    }
    const list = Array.from(byPkg.values()).sort((a, b) => a.app_name.localeCompare(b.app_name));
    const q = search.trim().toLowerCase();
    if (!q) return list;
    return list.filter(
      (item) => item.app_name.toLowerCase().includes(q) || item.package_name.toLowerCase().includes(q),
    );
  }, [apps, adbPackages, search]);

  const fetchVSApps = React.useCallback(async () => {
    if (!padCode || !openAPIConfigured) return;
    setLoadingApps(true);
    try {
      const res = await api.mobile.vsphoneInstalledApps(padCode);
      setApps(res.apps ?? []);
    } catch (e) {
      toast.error((e as Error).message || "Failed to fetch installed apps from VSPhone");
    } finally {
      setLoadingApps(false);
    }
  }, [padCode, openAPIConfigured]);

  React.useEffect(() => {
    setSelected(new Set());
    if (openAPIConfigured && padCode) {
      void fetchVSApps();
    }
  }, [padCode, openAPIConfigured, fetchVSApps]);

  function togglePkg(pkg: string) {
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(pkg)) next.delete(pkg);
      else next.add(pkg);
      return next;
    });
  }

  function toggleAllVisible() {
    const allSelected = mergedApps.length > 0 && mergedApps.every((a) => selected.has(a.package_name));
    setSelected((prev) => {
      const next = new Set(prev);
      for (const a of mergedApps) {
        if (allSelected) next.delete(a.package_name);
        else next.add(a.package_name);
      }
      return next;
    });
  }

  async function handleSaveKeys() {
    if (!accessKey.trim() || !secretKey.trim()) {
      toast.error("Both Access Key and Secret Key are required");
      return;
    }
    setSavingKeys(true);
    try {
      const res = await api.mobile.saveSettings({
        vsphone_access_key: accessKey.trim(),
        vsphone_secret_key: secretKey.trim(),
      });
      toast.success("VSPhone OpenAPI keys saved");
      setAccessKey("");
      setSecretKey("");
      setShowKeyForm(false);
      onConfiguredChange?.(Boolean(res.vsphone_openapi_configured));
    } catch (e) {
      toast.error((e as Error).message || "Failed to save VSPhone OpenAPI keys");
    } finally {
      setSavingKeys(false);
    }
  }

  async function handlePerAppRoot(rootStatus: 0 | 1) {
    const pkgs = Array.from(selected);
    if (pkgs.length === 0) {
      toast.error("Select at least one installed app first");
      return;
    }
    setBusy(rootStatus === 1 ? "open-root" : "close-root");
    try {
      await api.mobile.vsphoneSwitchRoot({
        pad_code: padCode,
        root_status: rootStatus,
        global_root: false,
        packages: pkgs,
      });
      const label = rootStatus === 1 ? "Opened ROOT" : "Closed ROOT";
      toast.success(`${label} for ${pkgs.length} app(s) on ${padCode}`);
      onLogAction?.(`${label} for ${pkgs.join(", ")}`);
    } catch (e) {
      toast.error((e as Error).message || "Failed to toggle per-app ROOT");
    } finally {
      setBusy("");
    }
  }

  async function handleGlobalRoot(rootStatus: 0 | 1) {
    setBusy(rootStatus === 1 ? "global-on" : "global-off");
    try {
      await api.mobile.vsphoneSwitchRoot({
        pad_code: padCode,
        root_status: rootStatus,
        global_root: true,
      });
      const label = rootStatus === 1 ? "Enabled Global ROOT" : "Closed Global ROOT";
      toast.success(`${label} on ${padCode}`);
      onLogAction?.(label);
    } catch (e) {
      toast.error((e as Error).message || "Failed to toggle Global ROOT");
    } finally {
      setBusy("");
    }
  }

  async function handleHideSelected() {
    const pkgs = Array.from(selected);
    setBusy("hide-apps");
    try {
      await api.mobile.vsphoneHideApps(padCode, pkgs);
      toast.success(pkgs.length > 0 ? `Hid ${pkgs.length} app(s) on ${padCode}` : `Cleared hidden app list on ${padCode}`);
      onLogAction?.(pkgs.length > 0 ? `Hidden apps: ${pkgs.join(", ")}` : "Cleared hidden app list");
    } catch (e) {
      toast.error((e as Error).message || "Failed to update hidden apps");
    } finally {
      setBusy("");
    }
  }

  async function handleRestart() {
    setBusy("restart");
    try {
      await api.mobile.vsphoneRestart(padCode);
      toast.success(`Restart requested for ${padCode}`);
      onLogAction?.(`Restarted pad ${padCode}`);
    } catch (e) {
      toast.error((e as Error).message || "Failed to restart pad");
    } finally {
      setBusy("");
    }
  }

  const allVisibleSelected = mergedApps.length > 0 && mergedApps.every((a) => selected.has(a.package_name));

  return (
    <div className="flex flex-col gap-2.5 rounded-md border border-border bg-muted/20 p-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <span className="text-xs font-semibold text-foreground">ROOT &amp; App Controls</span>
          <Badge variant={openAPIConfigured ? "secondary" : "outline"} className="text-[10px]">
            {openAPIConfigured ? "VSPhone OpenAPI Ready" : "AK/SK Needed"}
          </Badge>
        </div>
        <div className="flex items-center gap-1">
          <Button
            size="sm"
            variant="ghost"
            className="h-6 gap-1 px-2 text-[11px]"
            onClick={() => setShowKeyForm((v) => !v)}
          >
            <KeyRoundIcon className="size-3" />
            {openAPIConfigured ? "Keys" : "Set AK/SK"}
          </Button>
          <Button
            size="sm"
            variant="ghost"
            className="h-6 gap-1 px-2 text-[11px]"
            disabled={!openAPIConfigured || busy !== ""}
            onClick={() => void handleRestart()}
          >
            {busy === "restart" ? <Loader2Icon className="size-3 animate-spin" /> : <RotateCwIcon className="size-3" />}
            Restart
          </Button>
        </div>
      </div>

      {showKeyForm || !openAPIConfigured ? (
        <div className="flex flex-col gap-2 rounded-md border border-border bg-background/60 p-2.5">
          <p className="text-[11px] text-muted-foreground">
            Enter your VSPhone OpenAPI <b>Access Key</b> &amp; <b>Secret Key</b> (stored write-only) to control per-app
            ROOT, hide apps, and restart pads directly from Obsidra.
          </p>
          <div className="grid grid-cols-1 gap-1.5 sm:grid-cols-2">
            <Input
              className="h-7 font-mono text-xs"
              placeholder="VSPhone Access Key (AK)"
              value={accessKey}
              onChange={(e) => setAccessKey(e.target.value)}
            />
            <Input
              type="password"
              className="h-7 font-mono text-xs"
              placeholder="VSPhone Secret Key (SK)"
              value={secretKey}
              onChange={(e) => setSecretKey(e.target.value)}
            />
          </div>
          <div className="flex justify-end gap-1.5">
            {openAPIConfigured ? (
              <Button size="sm" variant="ghost" className="h-7 text-xs" onClick={() => setShowKeyForm(false)}>
                Cancel
              </Button>
            ) : null}
            <Button size="sm" className="h-7 text-xs" disabled={savingKeys} onClick={() => void handleSaveKeys()}>
              {savingKeys ? "Saving..." : "Save OpenAPI Keys"}
            </Button>
          </div>
        </div>
      ) : null}

      <div className="flex items-start gap-2 rounded border border-amber-500/30 bg-amber-500/10 px-2.5 py-1.5 text-[11px] text-amber-300">
        <ShieldAlertIcon className="mt-0.5 size-3.5 shrink-0" />
        <span>
          Ensure the app is installed before toggling ROOT, otherwise it will be invalid. Prefer per-app ROOT on Cloud
          Real Devices to avoid anti-fraud detection.
        </span>
      </div>

      {/* Search + refresh bar */}
      <div className="flex items-center gap-1.5">
        <div className="relative flex-1">
          <SearchIcon className="pointer-events-none absolute top-1/2 left-2 size-3.5 -translate-y-1/2 text-muted-foreground" />
          <Input
            className="h-7 pl-7 font-mono text-xs"
            placeholder="Search installed apps..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
        </div>
        <Button
          size="sm"
          variant="outline"
          className="h-7 px-2"
          disabled={!openAPIConfigured || loadingApps}
          onClick={() => void fetchVSApps()}
          title="Refresh installed apps from VSPhone"
        >
          <RefreshCwIcon className={`size-3.5 ${loadingApps ? "animate-spin" : ""}`} />
        </Button>
      </div>

      {/* Multi-select Installed Apps table matching cloud.vsphone.com */}
      <div className="max-h-52 overflow-auto rounded border border-border bg-background/50">
        <div className="sticky top-0 z-10 flex items-center gap-2 border-b border-border bg-muted/80 px-2.5 py-1.5 text-[11px] font-medium text-muted-foreground backdrop-blur-xs">
          <Checkbox
            checked={allVisibleSelected}
            onCheckedChange={() => toggleAllVisible()}
            aria-label="Select all visible apps"
          />
          <span className="w-12 shrink-0 font-mono">
            ({selected.size}/{mergedApps.length})
          </span>
          <span className="flex-1">App Name</span>
          <span className="flex-1">Package Name</span>
        </div>
        {loadingApps && mergedApps.length === 0 ? (
          <div className="flex items-center justify-center gap-2 py-6 font-mono text-xs text-muted-foreground">
            <Loader2Icon className="size-3.5 animate-spin" /> Loading installed apps…
          </div>
        ) : mergedApps.length === 0 ? (
          <div className="py-6 text-center font-mono text-xs text-muted-foreground">
            {openAPIConfigured
              ? "No apps loaded yet — click Refresh or connect ADB."
              : "Configure VSPhone AK/SK or connect ADB to list apps."}
          </div>
        ) : (
          <div className="divide-y divide-border/50">
            {mergedApps.map((item) => {
              const checked = selected.has(item.package_name);
              return (
                <button
                  key={item.package_name}
                  type="button"
                  onClick={() => togglePkg(item.package_name)}
                  className="flex w-full items-center gap-2 px-2.5 py-1.5 text-left text-xs hover:bg-muted/40"
                >
                  <Checkbox checked={checked} tabIndex={-1} />
                  <span className="w-12 shrink-0" />
                  <span className="flex-1 truncate text-foreground" title={item.app_name}>
                    {item.app_name}
                  </span>
                  <span className="flex-1 truncate font-mono text-[11px] text-muted-foreground" title={item.package_name}>
                    {item.package_name}
                  </span>
                </button>
              );
            })}
          </div>
        )}
      </div>

      {/* Per-app & global action buttons */}
      <div className="flex flex-wrap items-center justify-between gap-1.5 pt-0.5">
        <div className="flex flex-wrap items-center gap-1.5">
          <Button
            size="sm"
            className="h-7 gap-1 bg-amber-500 text-xs text-black hover:bg-amber-400"
            disabled={!openAPIConfigured || selected.size === 0 || busy !== ""}
            onClick={() => void handlePerAppRoot(0)}
          >
            {busy === "close-root" ? <Loader2Icon className="size-3 animate-spin" /> : <ShieldOffIcon className="size-3" />}
            Close ROOT ({selected.size})
          </Button>
          <Button
            size="sm"
            variant="outline"
            className="h-7 gap-1 text-xs"
            disabled={!openAPIConfigured || selected.size === 0 || busy !== ""}
            onClick={() => void handlePerAppRoot(1)}
          >
            {busy === "open-root" ? <Loader2Icon className="size-3 animate-spin" /> : <ShieldCheckIcon className="size-3" />}
            Open ROOT
          </Button>
          <Button
            size="sm"
            variant="outline"
            className="h-7 gap-1 text-xs"
            disabled={!openAPIConfigured || busy !== ""}
            onClick={() => void handleHideSelected()}
            title="Push selected packages as hidden list (select 0 to clear)"
          >
            {busy === "hide-apps" ? <Loader2Icon className="size-3 animate-spin" /> : <EyeOffIcon className="size-3" />}
            {selected.size > 0 ? `Hide (${selected.size})` : "Unhide All"}
          </Button>
        </div>
        <div className="flex items-center gap-1">
          <Button
            size="sm"
            variant="ghost"
            className="h-7 px-2 text-[11px] text-muted-foreground"
            disabled={!openAPIConfigured || busy !== ""}
            onClick={() => void handleGlobalRoot(1)}
          >
            Global ON
          </Button>
          <Button
            size="sm"
            variant="ghost"
            className="h-7 px-2 text-[11px] text-muted-foreground"
            disabled={!openAPIConfigured || busy !== ""}
            onClick={() => void handleGlobalRoot(0)}
          >
            Global OFF
          </Button>
        </div>
      </div>
    </div>
  );
}
