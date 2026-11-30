"use client";

import * as React from "react";

import { RefreshCwIcon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Label } from "@/components/ui/label";
import { Skeleton } from "@/components/ui/skeleton";
import { Spinner } from "@/components/ui/spinner";
import { Switch } from "@/components/ui/switch";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import { api } from "@/lib/api";
import {
  EVENT_FILTER_LABELS,
  EVENT_FILTERS,
  type EventFilter,
  formatCount,
  formatRelative,
  groupEventsByDay,
  matchesEventFilter,
  pluralize,
} from "@/lib/program-detail";
import type { ProgramEvent } from "@/lib/types";

import { HistoryEventRow } from "./history-event";

const HISTORY_PAGE = 30;

type LoadError = { mode: "reset" | "more"; message: string };

function isEventFilter(value: string): value is EventFilter {
  return (EVENT_FILTERS as readonly string[]).includes(value);
}

function ErrorNotice({ message, onRetry }: { message: string; onRetry: () => void }) {
  return (
    <div
      role="alert"
      className="flex flex-wrap items-center gap-x-3 gap-y-2 rounded-lg border border-rose-500/30 bg-rose-500/5 px-3 py-2.5 text-xs"
    >
      <p className="min-w-0 flex-1 text-rose-700 leading-relaxed dark:text-rose-300">
        Could not load history: {message}
      </p>
      <Button type="button" size="sm" variant="outline" onClick={onRetry}>
        <RefreshCwIcon aria-hidden="true" />
        Retry
      </Button>
    </div>
  );
}

export function HistoryTab({
  programId,
  trackingStartedAt,
}: {
  programId: number;
  /** When this instance first read the program, used to say how long the quiet stretch has been. */
  trackingStartedAt?: string | null;
}) {
  const baselineId = React.useId();
  const [events, setEvents] = React.useState<ProgramEvent[]>([]);
  const [hasMore, setHasMore] = React.useState(false);
  const [loading, setLoading] = React.useState(true);
  const [loadingMore, setLoadingMore] = React.useState(false);
  const [error, setError] = React.useState<LoadError | null>(null);
  const [filter, setFilter] = React.useState<EventFilter>("all");
  const [showBaseline, setShowBaseline] = React.useState(false);
  const [now, setNow] = React.useState(() => Date.now());
  const requestRef = React.useRef(0);
  const eventsRef = React.useRef<ProgramEvent[]>([]);
  eventsRef.current = events;

  const load = React.useCallback(
    async (mode: "reset" | "more") => {
      const request = ++requestRef.current;
      if (mode === "reset") {
        setLoading(true);
        setError(null);
      } else {
        setLoadingMore(true);
        setError(null);
      }
      try {
        const result = await api.programs.history(programId, {
          limit: HISTORY_PAGE,
          before: mode === "more" ? eventsRef.current.at(-1)?.id : undefined,
          baseline: showBaseline || undefined,
        });
        if (request !== requestRef.current) return;
        const batch = result.events ?? [];
        setEvents((current) => (mode === "reset" ? batch : [...current, ...batch]));
        setHasMore(batch.length >= HISTORY_PAGE);
        if (mode === "reset") setNow(Date.now());
      } catch (e) {
        if (request !== requestRef.current) return;
        const message = (e as Error).message || "request failed";
        setError({ mode, message });
        toast.error(`Failed to load history: ${message}`);
      } finally {
        if (request === requestRef.current) {
          setLoading(false);
          setLoadingMore(false);
        }
      }
    },
    [programId, showBaseline],
  );

  React.useEffect(() => {
    void load("reset");
  }, [load]);

  const visibleEvents = React.useMemo(
    () => events.filter((event) => matchesEventFilter(event.kind, filter)),
    [events, filter],
  );
  const groups = React.useMemo(() => groupEventsByDay(visibleEvents, now), [visibleEvents, now]);

  const filterLabel = EVENT_FILTER_LABELS[filter].toLowerCase();
  let status = `${formatCount(events.length)} ${pluralize(events.length, "event")}${hasMore ? " loaded so far" : ""}`;
  if (filter !== "all") {
    status = `${formatCount(visibleEvents.length)} ${filterLabel} ${pluralize(visibleEvents.length, "event")} in the ${formatCount(events.length)} loaded`;
  }

  const controls = (
    <div className="flex flex-wrap items-center justify-between gap-2">
      <ToggleGroup
        type="single"
        value={filter}
        onValueChange={(value) => {
          if (isEventFilter(value)) setFilter(value);
        }}
        variant="outline"
        size="sm"
        spacing={0}
        aria-label="Filter history by kind"
      >
        {EVENT_FILTERS.map((key) => (
          <ToggleGroupItem key={key} value={key} className="pointer-coarse:min-h-11">
            {EVENT_FILTER_LABELS[key]}
          </ToggleGroupItem>
        ))}
      </ToggleGroup>
      <div className="flex items-center gap-2">
        <Switch id={baselineId} size="sm" checked={showBaseline} onCheckedChange={setShowBaseline} />
        <Label htmlFor={baselineId} className="font-normal text-xs">
          Show tracking baseline
        </Label>
      </div>
    </div>
  );

  if (loading) {
    return (
      <div className="space-y-3">
        {controls}
        <div aria-busy="true" className="space-y-2">
          <span role="status" className="sr-only">
            Loading history
          </span>
          {[0, 1, 2, 3].map((row) => (
            <Skeleton key={row} className="h-14 w-full" />
          ))}
        </div>
      </div>
    );
  }

  if (error?.mode === "reset" && events.length === 0) {
    return (
      <div className="space-y-3">
        {controls}
        <ErrorNotice message={error.message} onRetry={() => void load("reset")} />
      </div>
    );
  }

  if (events.length === 0) {
    return (
      <div className="space-y-3">
        {controls}
        <Card>
          <CardContent className="space-y-2 py-8 text-center">
            {showBaseline ? (
              <p className="mx-auto max-w-lg text-muted-foreground text-xs leading-relaxed">
                No history recorded yet. The first full poll writes the tracking baseline; later polls add scope,
                policy, bounty and state changes.
              </p>
            ) : (
              <>
                <p className="font-medium text-sm">No changes recorded yet</p>
                <p className="mx-auto max-w-lg text-muted-foreground text-xs leading-relaxed">
                  Tracking began {formatRelative(trackingStartedAt, now, "recently")}. Scope, policy, bounty and state
                  changes appear here as they happen.
                </p>
                <Button type="button" size="sm" variant="outline" onClick={() => setShowBaseline(true)}>
                  Show tracking baseline
                </Button>
              </>
            )}
          </CardContent>
        </Card>
      </div>
    );
  }

  return (
    <div className="space-y-3">
      {controls}
      <p aria-live="polite" className="font-mono text-[10px] text-muted-foreground uppercase tracking-[0.1em]">
        {status}
      </p>

      {visibleEvents.length === 0 ? (
        <Card>
          <CardContent className="space-y-2 py-6 text-center">
            <p className="text-xs">
              No {filterLabel} events in the {formatCount(events.length)} loaded.
              {hasMore ? " Older events may include some." : ""}
            </p>
            <div className="flex flex-wrap justify-center gap-2">
              <Button type="button" size="sm" variant="outline" onClick={() => setFilter("all")}>
                Show all kinds
              </Button>
            </div>
          </CardContent>
        </Card>
      ) : (
        <div className="space-y-4">
          {groups.map((group) => (
            <section key={group.id} aria-labelledby={`${baselineId}-${group.id}`}>
              <h2
                id={`${baselineId}-${group.id}`}
                className="sticky top-0 z-[1] flex items-baseline gap-2 bg-background py-1 font-mono text-[10px] uppercase tracking-[0.1em] [html[data-navbar-style=sticky]_&]:top-12"
              >
                <span className="text-foreground/85">{group.label}</span>{" "}
                <span className="text-muted-foreground tabular-nums">
                  {formatCount(group.events.length)} {pluralize(group.events.length, "event")}
                </span>
              </h2>
              <ol className="mt-1.5">
                {group.events.map((event) => (
                  <HistoryEventRow key={event.id} event={event} />
                ))}
              </ol>
            </section>
          ))}
        </div>
      )}

      {error?.mode === "more" && <ErrorNotice message={error.message} onRetry={() => void load("more")} />}

      {hasMore && (
        <Button type="button" size="sm" variant="outline" disabled={loadingMore} onClick={() => void load("more")}>
          {loadingMore ? <Spinner data-icon="inline-start" /> : null}
          {loadingMore ? "Loading..." : "Load more"}
        </Button>
      )}
    </div>
  );
}
