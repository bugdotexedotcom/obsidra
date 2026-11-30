import * as React from "react";

import { StatusBadge } from "@/components/status-badge";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { labelKey } from "@/lib/program-labels";
import { cn } from "@/lib/utils";

// One tone per kind of change, used by the diff strip, status pills and history counts so a color
// always means the same thing: emerald added, cyan re-added, rose removed, amber edited.
export type ChangeTone = "added" | "readded" | "removed" | "edited";

export const CHANGE_PILL: Record<ChangeTone, string> = {
  added: "border-emerald-500/25 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400",
  readded: "border-cyan-500/25 bg-cyan-500/10 text-cyan-800 dark:text-cyan-300",
  removed: "border-rose-500/25 bg-rose-500/10 text-rose-700 dark:text-rose-400",
  edited: "border-amber-500/25 bg-amber-500/10 text-amber-800 dark:text-amber-400",
};

export const CHANGE_TEXT: Record<ChangeTone, string> = {
  added: "text-emerald-700 dark:text-emerald-400",
  readded: "text-cyan-800 dark:text-cyan-300",
  removed: "text-rose-700 dark:text-rose-400",
  edited: "text-amber-800 dark:text-amber-400",
};

export function ChangePill({
  tone,
  children,
  className,
}: {
  tone: ChangeTone;
  children: React.ReactNode;
  className?: string;
}) {
  return (
    <span
      className={cn(
        "inline-flex shrink-0 items-center rounded-md border px-1.5 py-0.5 font-mono text-[10px] uppercase tracking-[0.06em]",
        CHANGE_PILL[tone],
        className,
      )}
    >
      {children}
    </span>
  );
}

export function AssetTypeChip({ type, className }: { type: string; className?: string }) {
  return (
    <span
      className={cn(
        "shrink-0 rounded bg-muted px-1 py-0.5 font-mono text-[10px] text-muted-foreground uppercase tracking-[0.06em]",
        className,
      )}
    >
      {type}
    </span>
  );
}

// Same severity palette as the stats tab: critical rose, high orange, medium amber, low slate.
export function severityTextClass(severity?: string | null): string {
  switch (labelKey(severity)) {
    case "critical":
      return "text-rose-700 dark:text-rose-400";
    case "high":
      return "text-orange-700 dark:text-orange-400";
    case "medium":
      return "text-amber-700 dark:text-amber-400";
    default:
      return "text-slate-700 dark:text-slate-400";
  }
}

export function SeverityChip({ severity }: { severity?: string | null }) {
  const key = labelKey(severity);
  if (!key) return null;
  return <StatusBadge domain="severity" value={key} className="shrink-0" />;
}

export function BountyMark() {
  return (
    <span
      className="shrink-0 font-mono text-[10px] text-emerald-700 uppercase tracking-[0.08em] dark:text-emerald-400"
      title="Eligible for bounty"
    >
      bounty
    </span>
  );
}

// Radix opens a tooltip on hover and keyboard focus only, so a tap does nothing on a phone. Opening
// it on click as well gives touch users the same detail. The dotted underline marks that more is
// behind the text.
export function InfoTip({
  content,
  children,
  label,
}: {
  content: React.ReactNode;
  children: React.ReactNode;
  label?: string;
}) {
  const [open, setOpen] = React.useState(false);
  return (
    <Tooltip delayDuration={200} open={open} onOpenChange={setOpen}>
      <TooltipTrigger asChild>
        <button
          type="button"
          aria-label={label}
          onClick={() => setOpen(true)}
          className="pointer-coarse:inline-flex pointer-coarse:min-h-11 pointer-coarse:items-center rounded-sm text-left underline decoration-muted-foreground/60 decoration-dotted underline-offset-4 hover:decoration-foreground"
        >
          {children}
        </button>
      </TooltipTrigger>
      <TooltipContent side="top" className="max-w-72 flex-col items-start gap-0.5 text-left leading-snug">
        {content}
      </TooltipContent>
    </Tooltip>
  );
}
