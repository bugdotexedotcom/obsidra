"use client";

import * as React from "react";

import { CalendarClockIcon } from "lucide-react";

import { dateQualityLegend, dateSourceCount } from "@/lib/hunt-board";

interface ProvenanceLegendProps {
  /** Scope-row counts per date source from GET /api/programs/board. */
  quality?: Record<string, number>;
}

/**
 * Where the "new assets" dates come from.
 *
 * Every age on the board is an inference: the platform reports some dates, its version history
 * gives others, and the rest are our first sighting or a program-launch bound. Those claims are
 * not equally strong, and a board that shows only "added 3d ago" hides that. The legend makes
 * the difference visible and shows how many scope entries currently rest on each source, so an
 * operator can tell a real new asset from a date we merely bounded.
 *
 * Kept to a single collapsed-by-default disclosure: it is reference material, not a headline,
 * and it must not push the first program row below the fold.
 */
export function ProvenanceLegend({ quality }: ProvenanceLegendProps) {
  const rows = dateQualityLegend(quality);
  const hasCounts = rows.some((row) => row.count > 0);
  return (
    <details className="group rounded-lg border bg-card/60 px-3 py-2 text-xs">
      <summary className="flex cursor-pointer list-none items-center gap-1.5 font-mono text-[10px] text-muted-foreground uppercase tracking-[0.1em]">
        <CalendarClockIcon className="size-3.5 shrink-0" aria-hidden="true" />
        Where the dates come from
        <span className="ml-auto font-sans text-[10px] normal-case tracking-normal text-muted-foreground group-open:hidden">
          how scope dates are sourced
        </span>
      </summary>
      <dl className="mt-2 grid gap-x-6 gap-y-1.5 sm:grid-cols-2">
        {rows.map((row) => (
          <div key={row.source} className="flex flex-wrap items-baseline gap-x-2">
            <dt className="font-medium text-foreground">{row.label}</dt>
            {row.count > 0 && (
              <dd className="font-mono text-[10px] text-muted-foreground tabular-nums">{dateSourceCount(row.count)}</dd>
            )}
            <dd className="w-full text-[11px] text-muted-foreground leading-relaxed">{row.note}</dd>
          </div>
        ))}
        {!hasCounts && (
          <p className="text-[11px] text-muted-foreground leading-relaxed sm:col-span-2">
            The per-source counts appear once the board has scope dates to count.
          </p>
        )}
      </dl>
      <p className="mt-2 text-[11px] text-muted-foreground leading-relaxed">
        &ldquo;New&rdquo; is derived from the best date we have for a scope entry, never from the program&rsquo;s own
        first-seen time, so a program that has not been re-read cannot look freshly changed.
      </p>
    </details>
  );
}
