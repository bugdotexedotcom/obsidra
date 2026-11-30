"use client";

import * as React from "react";

import { ChevronDownIcon, RefreshCwIcon, TriangleAlertIcon } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible";
import { insightByline, interestLabel, sortAssetsByInterest, staleNote } from "@/lib/hunt-board";
import type { InsightAsset, ProgramInsight } from "@/lib/types";
import { cn } from "@/lib/utils";

import { VerdictBadge } from "./badges";

// Interest is attractiveness to hunt, not severity: the same family of colors as the
// verdicts (emerald, cyan, slate), a three bar glyph, and the word itself.
const INTEREST_TEXT: Record<string, string> = {
  high: "text-emerald-700 dark:text-emerald-400",
  medium: "text-cyan-800 dark:text-cyan-300",
  low: "text-slate-700 dark:text-slate-300",
};

const INTEREST_BARS: Record<string, number> = { high: 3, medium: 2, low: 1 };

function InterestMark({ interest }: { interest: string }) {
  const key = interest.trim().toLowerCase();
  const filled = INTEREST_BARS[key] ?? 0;
  return (
    <span className={cn("inline-flex items-center gap-1 font-mono text-[9px] uppercase", INTEREST_TEXT[key])}>
      <span aria-hidden="true" className="flex items-end gap-px">
        {[1, 2, 3].map((bar) => (
          <span
            key={bar}
            className={cn("w-[3px] rounded-[1px] bg-current", bar <= filled ? "opacity-100" : "opacity-25")}
            style={{ height: `${3 + bar * 2}px` }}
          />
        ))}
      </span>
      <span aria-hidden="true">{key || "n/a"}</span>
      <span className="sr-only">{interestLabel(interest)}</span>
    </span>
  );
}

function AssetPicks({ assets }: { assets: InsightAsset[] }) {
  const sorted = React.useMemo(() => sortAssetsByInterest(assets), [assets]);
  return (
    <div className="mt-2.5">
      <p className="font-mono text-[9px] text-muted-foreground uppercase tracking-[0.12em]">Assets the model flagged</p>
      <ul className="mt-1 flex flex-wrap gap-1.5">
        {sorted.map((asset) => (
          <li
            key={asset.identifier}
            title={asset.note || undefined}
            className="inline-flex max-w-full items-center gap-1.5 rounded-md border bg-background/60 px-1.5 py-0.5 text-[11px]"
          >
            <InterestMark interest={asset.interest} />
            <span className="min-w-0 break-all font-mono">{asset.identifier}</span>
          </li>
        ))}
      </ul>
      {sorted.some((asset) => asset.note) && (
        <Collapsible>
          <CollapsibleTrigger asChild>
            <Button variant="ghost" size="xs" className="mt-0.5 -ml-2 text-muted-foreground">
              <ChevronDownIcon
                className="transition-transform group-data-[state=open]/button:rotate-180"
                aria-hidden="true"
              />
              Notes on these assets
            </Button>
          </CollapsibleTrigger>
          <CollapsibleContent>
            <dl className="mt-1 space-y-1.5 rounded-lg border bg-background/40 p-2.5">
              {sorted
                .filter((asset) => asset.note)
                .map((asset) => (
                  <div key={asset.identifier} className="text-[11px] leading-snug">
                    <dt className="inline break-all font-mono">{asset.identifier}</dt>{" "}
                    <dd className="inline text-muted-foreground">{asset.note}</dd>
                  </div>
                ))}
            </dl>
          </CollapsibleContent>
        </Collapsible>
      )}
    </div>
  );
}

interface InsightPanelProps {
  insight: ProgramInsight;
  /** Named in the Re-analyze button so each one is distinguishable by assistive technology. */
  programName: string;
  busy: boolean;
  /** Re-run the analysis. Offered only while the verdict is outdated. */
  onReanalyze: () => void;
}

/** The model's verdict for one program: summary, reasons, first steps, risks and asset notes. */
export function InsightPanel({ insight, programName, busy, onReanalyze }: InsightPanelProps) {
  const note = staleNote(insight);
  const { reasons, angles, risks, assets } = insight;

  return (
    <section aria-label="LLM verdict" className="mt-3 rounded-lg border bg-muted/20 p-3">
      <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1.5">
        <VerdictBadge verdict={insight.verdict} priority={insight.priority} />
        {insight.stale && (
          <span className="inline-flex items-center rounded-md border border-amber-500/30 bg-amber-500/10 px-1.5 py-0.5 font-medium text-[10px] text-amber-800 dark:text-amber-300">
            Outdated
          </span>
        )}
        <span className="text-[10px] text-muted-foreground">{insightByline(insight)}</span>
        {insight.stale && (
          <Button
            size="xs"
            variant="outline"
            className="ml-auto"
            onClick={onReanalyze}
            disabled={busy}
            aria-busy={busy}
            aria-label={`Re-analyze ${programName}`}
          >
            <RefreshCwIcon className={busy ? "animate-spin" : undefined} aria-hidden="true" />
            {busy ? "Re-analyzing" : "Re-analyze"}
          </Button>
        )}
      </div>
      {note && <p className="mt-1.5 text-[11px] text-amber-800 dark:text-amber-300">{note}</p>}

      <p className="mt-2 text-[13px] leading-relaxed">{insight.summary}</p>

      {reasons.length > 0 && (
        <ul className="mt-2 list-disc space-y-1 pl-4 text-[12px] leading-snug marker:text-muted-foreground">
          {reasons.map((reason) => (
            <li key={reason}>{reason}</li>
          ))}
        </ul>
      )}

      {risks.length > 0 && (
        <div className="mt-2.5 rounded-md border border-amber-500/25 bg-amber-500/10 px-2.5 py-2">
          <p className="flex items-center gap-1.5 font-medium text-[11px] text-amber-800 dark:text-amber-300">
            <TriangleAlertIcon className="size-3.5 shrink-0" aria-hidden="true" />
            Risks
          </p>
          <ul className="mt-1 list-disc space-y-1 pl-4 text-[11px] text-amber-900 leading-snug dark:text-amber-200">
            {risks.map((risk) => (
              <li key={risk}>{risk}</li>
            ))}
          </ul>
        </div>
      )}

      {angles.length > 0 && (
        <Collapsible>
          <CollapsibleTrigger asChild>
            <Button variant="ghost" size="xs" className="mt-1.5 -ml-2 text-muted-foreground">
              <ChevronDownIcon
                className="transition-transform group-data-[state=open]/button:rotate-180"
                aria-hidden="true"
              />
              First steps ({angles.length})
            </Button>
          </CollapsibleTrigger>
          <CollapsibleContent>
            <ol className="mt-1 list-decimal space-y-1 rounded-lg border bg-background/40 py-2.5 pr-2.5 pl-7 text-[12px] leading-snug">
              {angles.map((angle) => (
                <li key={angle}>{angle}</li>
              ))}
            </ol>
          </CollapsibleContent>
        </Collapsible>
      )}

      {assets.length > 0 && <AssetPicks assets={assets} />}
    </section>
  );
}
