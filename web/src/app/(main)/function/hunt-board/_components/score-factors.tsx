"use client";

import * as React from "react";

import { ChevronDownIcon } from "lucide-react";

import { Button } from "@/components/ui/button";
import type { HuntScore } from "@/lib/types";
import { cn } from "@/lib/utils";

const VISIBLE_FACTORS = 3;

function fmtPoints(value: number): string {
  return Number.isInteger(value) ? String(value) : value.toFixed(1);
}

function barWidth(points: number, maxPoints: number): string {
  if (!Number.isFinite(points) || !Number.isFinite(maxPoints) || maxPoints <= 0) return "0%";
  return `${Math.min(100, Math.max(0, Math.round((points / maxPoints) * 100)))}%`;
}

// Factor strength bands: >= 70% of max reads as the signal tone, 30-70% amber,
// below muted. The earned points carry the colour, the denominator stays quiet.
type FactorTone = "high" | "mid" | "low";

function factorTone(points: number, maxPoints: number): FactorTone {
  if (!Number.isFinite(points) || !Number.isFinite(maxPoints) || maxPoints <= 0) return "low";
  const ratio = points / maxPoints;
  if (ratio >= 0.7) return "high";
  if (ratio >= 0.3) return "mid";
  return "low";
}

const FACTOR_TEXT: Record<FactorTone, string> = {
  high: "text-[var(--signal)]",
  mid: "text-amber-700 dark:text-amber-400",
  low: "text-muted-foreground",
};

const FACTOR_BAR: Record<FactorTone, string> = {
  high: "bg-[var(--signal)]",
  mid: "bg-amber-500",
  low: "bg-slate-400",
};

/**
 * The deterministic HuntScore behind a row. It stays on every row, with or without a
 * verdict, so the model's text never replaces the numbers it was given.
 */
export function ScoreFactors({ score }: { score: HuntScore }) {
  const detailsId = React.useId();
  const [expanded, setExpanded] = React.useState(false);
  const { factors } = score;
  const positive = factors.filter((factor) => factor.points > 0).slice(0, VISIBLE_FACTORS);

  return (
    <div className="mt-3 border-t pt-2.5">
      {positive.length === 0 ? (
        <p className="text-[11px] text-muted-foreground">No scoring factor earned points in this window.</p>
      ) : (
        <ul className="space-y-1">
          {positive.map((factor) => (
            <li key={factor.name} className="text-[11px] leading-snug">
              <span className="font-medium">{factor.name}</span>{" "}
              <span className="text-muted-foreground">{factor.reason}</span>
            </li>
          ))}
        </ul>
      )}
      {factors.length > 0 && (
        <>
          <Button
            variant="ghost"
            size="xs"
            className="mt-1 -ml-2 text-muted-foreground"
            aria-expanded={expanded}
            aria-controls={detailsId}
            onClick={() => setExpanded((current) => !current)}
          >
            <ChevronDownIcon className={cn("transition-transform", expanded && "rotate-180")} aria-hidden="true" />
            {expanded ? "Hide factors" : "Why this HuntScore"}
          </Button>
          {expanded && (
            <ul id={detailsId} className="mt-1 space-y-2 rounded-lg border bg-muted/20 p-3">
              {factors.map((factor) => {
                const tone = factorTone(factor.points, factor.max_points);
                return (
                  <li key={factor.name}>
                    <div className="flex items-baseline justify-between gap-2">
                      <span className="font-medium text-[11px]">{factor.name}</span>
                      <span className="font-mono text-[10px] tabular-nums">
                        <span className={FACTOR_TEXT[tone]}>{fmtPoints(factor.points)}</span>
                        <span className="text-muted-foreground"> / {fmtPoints(factor.max_points)}</span>
                      </span>
                    </div>
                    <div className="mt-1 h-1 w-full overflow-hidden rounded-full bg-muted">
                      <div
                        className={cn("bar-fill-x h-full rounded-full", FACTOR_BAR[tone])}
                        style={{ "--bar-w": barWidth(factor.points, factor.max_points) } as React.CSSProperties}
                      />
                    </div>
                    <p className="mt-1 text-[10px] text-muted-foreground leading-snug">{factor.reason}</p>
                  </li>
                );
              })}
            </ul>
          )}
        </>
      )}
    </div>
  );
}
