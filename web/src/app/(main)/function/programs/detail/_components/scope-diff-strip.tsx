"use client";

import { RefreshCwIcon } from "lucide-react";

import { CountUp } from "@/components/fx/count-up";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import { type ScopeView, type SinceWindow, sinceLabel } from "@/lib/program-detail";
import { cn } from "@/lib/utils";

import { CHANGE_TEXT, type ChangeTone } from "./scope-chips";
import type { ScopeDiffState } from "./use-scope-diff";

type CellKey = "added" | "readded" | "removed" | "edited";

// Added and re-added both open the New view: it lists every asset really added or re-added in the
// window, with the re-adds flagged.
const CELLS: { key: CellKey; label: string; tone: ChangeTone; view: ScopeView }[] = [
  { key: "added", label: "Added", tone: "added", view: "new" },
  { key: "readded", label: "Re-added", tone: "readded", view: "new" },
  { key: "removed", label: "Removed", tone: "removed", view: "removed" },
  { key: "edited", label: "Edited", tone: "edited", view: "changed" },
];

export const BASELINE_NOTE = "Assets that existed when tracking began are not counted as new.";

export function ScopeDiffStrip({
  state,
  since,
  view,
  onView,
  onRetry,
  baselineTracked,
}: {
  state: ScopeDiffState;
  since: SinceWindow;
  view: ScopeView;
  onView: (view: ScopeView) => void;
  onRetry: () => void;
  baselineTracked: boolean;
}) {
  const windowText = sinceLabel(since);

  if (state.status === "loading") {
    return (
      <div aria-busy="true" className="grid grid-cols-2 gap-2 sm:grid-cols-4">
        <span role="status" className="sr-only">
          Loading scope changes for the last {windowText}
        </span>
        {CELLS.map((cell) => (
          <Skeleton key={cell.key} className="h-[62px] w-full" />
        ))}
      </div>
    );
  }

  if (state.status === "error") {
    return (
      <div
        role="alert"
        className="flex flex-wrap items-center gap-x-3 gap-y-2 rounded-lg border border-rose-500/30 bg-rose-500/5 px-3 py-2.5 text-xs"
      >
        <p className="min-w-0 flex-1 text-rose-700 leading-relaxed dark:text-rose-300">
          Could not load scope changes for the last {windowText}: {state.message}
        </p>
        <Button type="button" size="sm" variant="outline" onClick={onRetry}>
          <RefreshCwIcon aria-hidden="true" />
          Retry
        </Button>
      </div>
    );
  }

  const { counts } = state.diff;
  if (counts.added + counts.readded + counts.removed + counts.edited === 0) {
    return (
      <div className="rounded-lg border px-3 py-2.5">
        <p className="text-xs">No scope changes in the last {windowText}.</p>
        {baselineTracked && <p className="mt-1 text-[11px] text-muted-foreground leading-relaxed">{BASELINE_NOTE}</p>}
      </div>
    );
  }

  return (
    <fieldset className="grid min-w-0 grid-cols-2 gap-2 sm:grid-cols-4">
      <legend className="sr-only">Scope changes in the last {windowText}</legend>
      {CELLS.map((cell) => {
        const count = counts[cell.key];
        const active = view === cell.view;
        return (
          <button
            key={cell.key}
            type="button"
            aria-pressed={active}
            onClick={() => onView(cell.view)}
            className={cn(
              "flex flex-col items-start gap-1.5 rounded-lg border px-3 py-2 text-left transition-colors hover:bg-muted/60 active:bg-muted",
              active && "border-[var(--signal-line)] bg-[var(--signal-soft)]",
            )}
          >
            <span className={cn("text-[11px]", active ? "font-medium text-foreground" : "text-muted-foreground")}>
              {cell.label}
            </span>
            <CountUp
              value={count}
              duration={700}
              className={cn(
                "font-mono font-semibold text-[22px] leading-none",
                count > 0 ? CHANGE_TEXT[cell.tone] : "text-muted-foreground",
              )}
            />
          </button>
        );
      })}
    </fieldset>
  );
}
