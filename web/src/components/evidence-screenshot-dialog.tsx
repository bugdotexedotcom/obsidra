"use client";

import * as React from "react";

import { CameraIcon, CheckIcon, CopyIcon, DownloadIcon, Loader2Icon, RefreshCwIcon } from "lucide-react";
import { toast } from "sonner";

import { Alert, AlertDescription } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { api } from "@/lib/api";

export type EvidenceScreenshotTarget =
  | { kind: "finding"; findingId: string; bindingId: string; contextTask?: string; label?: string }
  | { kind: "traffic"; trafficId: string; label?: string };

export function EvidenceScreenshotDialog({
  target,
  onClose,
}: {
  target: EvidenceScreenshotTarget | null;
  onClose: () => void;
}) {
  const [theme, setTheme] = React.useState<"dark" | "light">("dark");
  const [layout, setLayout] = React.useState<"split" | "stacked">("split");
  const [redact, setRedact] = React.useState(true);
  const [highlightInput, setHighlightInput] = React.useState("");
  const [appliedHighlight, setAppliedHighlight] = React.useState("");
  const [blob, setBlob] = React.useState<Blob | null>(null);
  const [previewUrl, setPreviewUrl] = React.useState<string | null>(null);
  const [loading, setLoading] = React.useState(false);
  const [error, setError] = React.useState("");
  const [copied, setCopied] = React.useState(false);
  const [reloadTick, setReloadTick] = React.useState(0);

  // biome-ignore lint/correctness/useExhaustiveDependencies: reloadTick forces an intentional re-render.
  React.useEffect(() => {
    if (!target) {
      setBlob(null);
      setPreviewUrl(null);
      setError("");
      return;
    }
    let active = true;
    let createdUrl: string | null = null;
    setLoading(true);
    setError("");

    const opts = { theme, layout, redact, highlight: appliedHighlight };
    const req =
      target.kind === "finding"
        ? api.fetchFindingTrafficScreenshot(target.findingId, target.bindingId, opts, target.contextTask)
        : api.fetchTrafficExchangeScreenshot(target.trafficId, opts);

    req
      .then((nextBlob) => {
        if (!active) return;
        createdUrl = URL.createObjectURL(nextBlob);
        setBlob(nextBlob);
        setPreviewUrl((prev) => {
          if (prev) URL.revokeObjectURL(prev);
          return createdUrl;
        });
      })
      .catch((e: Error) => {
        if (active) setError(e.message || "Failed to render screenshot");
      })
      .finally(() => {
        if (active) setLoading(false);
      });

    return () => {
      active = false;
      if (createdUrl) {
        URL.revokeObjectURL(createdUrl);
      }
    };
  }, [target, theme, layout, redact, appliedHighlight, reloadTick]);

  const filename =
    target?.kind === "finding"
      ? `finding-${target.findingId}-evidence-${target.bindingId}.png`
      : target?.kind === "traffic"
        ? `traffic-${target.trafficId}.png`
        : "evidence-screenshot.png";

  function handleDownload() {
    if (!blob) return;
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    toast.success(`Downloaded ${filename}`);
  }

  async function handleCopy() {
    if (!blob) return;
    try {
      if (typeof ClipboardItem === "undefined" || !navigator.clipboard?.write) {
        throw new Error("Clipboard PNG copy is unavailable in this browser context; use Download PNG");
      }
      await navigator.clipboard.write([new ClipboardItem({ "image/png": blob })]);
      setCopied(true);
      toast.success("Evidence PNG copied to clipboard");
      setTimeout(() => setCopied(false), 1800);
    } catch (e) {
      toast.error((e as Error).message || "Failed to copy PNG");
    }
  }

  return (
    <Dialog open={target !== null} onOpenChange={(open) => !open && onClose()}>
      <DialogContent className="flex max-h-[92vh] w-[96vw] max-w-6xl flex-col gap-4">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <CameraIcon className="size-4 text-primary" />
            Evidence Screenshot Mode
          </DialogTitle>
          <DialogDescription>
            {target?.label || "Shareable 2x retina HTTP request/response PNG for bug bounty reports."}
          </DialogDescription>
        </DialogHeader>

        <div className="flex flex-wrap items-end gap-3 rounded-md border bg-muted/30 p-3">
          <div className="flex flex-col gap-1">
            <Label className="text-xs text-muted-foreground">Theme</Label>
            <Select value={theme} onValueChange={(v) => setTheme(v as "dark" | "light")}>
              <SelectTrigger className="h-8 w-28">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="dark">Dark</SelectItem>
                <SelectItem value="light">Light</SelectItem>
              </SelectContent>
            </Select>
          </div>

          <div className="flex flex-col gap-1">
            <Label className="text-xs text-muted-foreground">Layout</Label>
            <Select value={layout} onValueChange={(v) => setLayout(v as "split" | "stacked")}>
              <SelectTrigger className="h-8 w-28">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="split">Split</SelectItem>
                <SelectItem value="stacked">Stacked</SelectItem>
              </SelectContent>
            </Select>
          </div>

          <div className="flex items-center gap-2 pb-1">
            <Switch id="shot-redact" checked={redact} onCheckedChange={setRedact} />
            <Label htmlFor="shot-redact" className="cursor-pointer text-xs">
              Redact auth/cookies
            </Label>
          </div>

          <form
            className="flex min-w-[220px] flex-1 items-end gap-2"
            onSubmit={(e) => {
              e.preventDefault();
              setAppliedHighlight(highlightInput);
            }}
          >
            <div className="flex flex-1 flex-col gap-1">
              <Label htmlFor="shot-highlight" className="text-xs text-muted-foreground">
                Highlight markers (comma-separated)
              </Label>
              <Input
                id="shot-highlight"
                className="h-8 font-mono text-xs"
                placeholder="victim@example.com, role=admin"
                value={highlightInput}
                onChange={(e) => setHighlightInput(e.target.value)}
              />
            </div>
            <Button type="submit" variant="outline" size="sm" className="h-8" disabled={loading}>
              Apply
            </Button>
          </form>

          <div className="ml-auto flex items-center gap-1.5">
            <Button
              variant="ghost"
              size="icon-sm"
              aria-label="Regenerate screenshot"
              disabled={loading}
              onClick={() => setReloadTick((n) => n + 1)}
            >
              <RefreshCwIcon className={loading ? "size-3.5 animate-spin" : "size-3.5"} />
            </Button>
            <Button variant="outline" size="sm" className="h-8" disabled={!blob || loading} onClick={() => void handleCopy()}>
              {copied ? <CheckIcon className="size-3.5" data-icon="inline-start" /> : <CopyIcon className="size-3.5" data-icon="inline-start" />}
              {copied ? "Copied" : "Copy PNG"}
            </Button>
            <Button size="sm" className="h-8" disabled={!blob || loading} onClick={handleDownload}>
              <DownloadIcon className="size-3.5" data-icon="inline-start" />
              Download PNG
            </Button>
          </div>
        </div>

        {error ? (
          <Alert variant="destructive">
            <AlertDescription>{error}</AlertDescription>
          </Alert>
        ) : null}

        <div className="relative min-h-[260px] flex-1 overflow-auto rounded-md border bg-black/40 p-3">
          {loading ? (
            <div className="flex h-64 items-center justify-center gap-2 text-sm text-muted-foreground">
              <Loader2Icon className="size-4 animate-spin" />
              Rendering 2x retina PNG screenshot...
            </div>
          ) : previewUrl ? (
            /* biome-ignore lint/performance/noImgElement: blob object URL preview for rendered PNG evidence */
            <img src={previewUrl} alt="Rendered HTTP evidence screenshot" className="mx-auto h-auto max-w-full rounded shadow-lg" />
          ) : null}
        </div>
      </DialogContent>
    </Dialog>
  );
}
