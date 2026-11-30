"use client";

import * as React from "react";

import { SearchIcon } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Skeleton } from "@/components/ui/skeleton";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import { scopeDiffMarkdown, scopeTableMarkdown } from "@/lib/program-copy";
import {
  buildRemovedRows,
  filterScopeEntries,
  formatCount,
  isScopeView,
  isSinceWindow,
  listCountLine,
  matchesScopeFilter,
  newScopeEntries,
  type RemovedRow,
  type ScopeView,
  SINCE_WINDOWS,
  type SinceWindow,
  scopeKey,
  sinceLabel,
} from "@/lib/program-detail";
import type { ProgramScopeEntry, ScopeDiffEdit } from "@/lib/types";

import { LazyCopyButton } from "./lazy-copy-button";
import { BASELINE_NOTE, ScopeDiffStrip } from "./scope-diff-strip";
import { ChangedList, RemovedTable, ScopeEntriesTable } from "./scope-tables";
import { useScopeDiff } from "./use-scope-diff";

const PAGE_SIZE = 200;

const NO_ENTRIES: ProgramScopeEntry[] = [];
const NO_REMOVED: RemovedRow[] = [];
const NO_EDITS: ScopeDiffEdit[] = [];

const VIEW_LABELS: Record<ScopeView, string> = { all: "All", new: "New", removed: "Removed", changed: "Changed" };

export interface ScopeTabProps {
  programId: number;
  programName: string;
  scope: ProgramScopeEntry[];
  removedScope: ProgramScopeEntry[];
  view: ScopeView;
  onViewChange: (view: ScopeView) => void;
  since: SinceWindow;
  onSinceChange: (since: SinceWindow) => void;
  /** False until the remembered window has been read, so the first diff request uses the right one. */
  sinceReady: boolean;
}

function TableSkeleton() {
  return (
    <div aria-busy="true" className="space-y-1.5 p-3">
      <span role="status" className="sr-only">
        Loading scope changes
      </span>
      {[0, 1, 2, 3].map((row) => (
        <Skeleton key={row} className="h-9 w-full" />
      ))}
    </div>
  );
}

function ViewMessage({ message, note, children }: { message: string; note?: string; children?: React.ReactNode }) {
  return (
    <div className="space-y-2 p-6">
      <p className="text-xs">{message}</p>
      {note && <p className="text-[11px] text-muted-foreground leading-relaxed">{note}</p>}
      {children && <div className="flex flex-wrap gap-2">{children}</div>}
    </div>
  );
}

export function ScopeTab({
  programId,
  programName,
  scope,
  removedScope,
  view,
  onViewChange,
  since,
  onSinceChange,
  sinceReady,
}: ScopeTabProps) {
  const searchId = React.useId();
  const bountyOnlyId = React.useId();
  const sinceId = React.useId();
  const [search, setSearch] = React.useState("");
  const deferredSearch = React.useDeferredValue(search);
  const [bountyOnly, setBountyOnly] = React.useState(false);
  const signature = `${view}|${since}|${bountyOnly ? 1 : 0}|${deferredSearch.trim().toLowerCase()}`;
  const [expanded, setExpanded] = React.useState({ signature, count: PAGE_SIZE });
  // Any change of view, window or filter starts the table over at the first page, even when it
  // returns to a filter the reader had already expanded.
  if (expanded.signature !== signature) setExpanded({ signature, count: PAGE_SIZE });
  const tableRef = React.useRef<HTMLDivElement>(null);
  const { state: diffState, retry } = useScopeDiff(programId, since, sinceReady);
  const diff = diffState.status === "ready" ? diffState.diff : null;

  const stats = React.useMemo(() => {
    const bountyByKey = new Map<string, boolean>();
    let bountyCount = 0;
    let baselineTracked = false;
    for (const entry of scope) {
      bountyByKey.set(scopeKey(entry.asset_type, entry.identifier), entry.eligible_for_bounty);
      if (entry.eligible_for_bounty) bountyCount++;
      if (entry.added_source === "baseline") baselineTracked = true;
    }
    return { bountyByKey, bountyCount, baselineTracked };
  }, [scope]);

  // One clock per data load, so a row's NEW badge cannot flip while the page is being read.
  const fresh = React.useMemo(() => {
    const now = Date.now();
    return { now, newEntries: newScopeEntries(scope, since, now) };
  }, [scope, since]);
  const { now } = fresh;

  const editedAll = diff ? diff.edited : NO_EDITS;
  const editedKeys = React.useMemo(
    () => new Set(editedAll.map((edit) => scopeKey(edit.asset_type, edit.identifier))),
    [editedAll],
  );
  // Until the diff has loaded the Removed view waits for it. The 30 day list only stands in when the
  // diff failed, because it is capped and not net.
  const removedAll = React.useMemo(
    () => buildRemovedRows(diff ? diff.removed : null, removedScope, since, now),
    [diff, removedScope, since, now],
  );

  const entriesMatched = React.useMemo(() => {
    if (view !== "all" && view !== "new") return NO_ENTRIES;
    return filterScopeEntries(view === "new" ? fresh.newEntries : scope, deferredSearch, bountyOnly);
  }, [view, scope, fresh.newEntries, deferredSearch, bountyOnly]);

  const removedMatched = React.useMemo(() => {
    if (view !== "removed") return NO_REMOVED;
    return removedAll.filter((row) =>
      matchesScopeFilter(
        { assetType: row.assetType, identifier: row.identifier, severity: row.maxSeverity, bounty: row.bounty },
        deferredSearch,
        bountyOnly,
      ),
    );
  }, [view, removedAll, deferredSearch, bountyOnly]);

  const editedMatched = React.useMemo(() => {
    if (view !== "changed") return NO_EDITS;
    return editedAll.filter((edit) =>
      matchesScopeFilter(
        {
          assetType: edit.asset_type,
          identifier: edit.identifier,
          bounty: stats.bountyByKey.get(scopeKey(edit.asset_type, edit.identifier)) === true,
        },
        deferredSearch,
        bountyOnly,
      ),
    );
  }, [view, editedAll, stats.bountyByKey, deferredSearch, bountyOnly]);

  const windowText = sinceLabel(since);
  const filtersActive = bountyOnly || search.trim() !== "";
  const visible = expanded.signature === signature ? expanded.count : PAGE_SIZE;

  const diffHasChanges =
    diff !== null && diff.added.length + diff.readded.length + diff.removed.length + diff.edited.length > 0;
  const viewCounts: Record<ScopeView, number | null> = {
    all: scope.length,
    new: fresh.newEntries.length,
    removed: diff ? removedAll.length : null,
    changed: diff ? editedAll.length : null,
  };

  if (scope.length === 0 && removedScope.length === 0) {
    return (
      <Card>
        <CardContent className="space-y-1.5 py-8 text-center">
          <p className="font-medium text-sm">No scope entries stored yet</p>
          <p className="mx-auto max-w-lg text-muted-foreground text-xs leading-relaxed">
            Scope is read in batches, so a large program can take more than one poll. Entries appear here after the next
            full poll of this program.
          </p>
        </CardContent>
      </Card>
    );
  }

  let base = 0;
  let matched = 0;
  let headline = "";
  if (view === "all") {
    base = scope.length;
    matched = entriesMatched.length;
    headline = `${formatCount(scope.length)} in scope, ${formatCount(stats.bountyCount)} bounty eligible`;
  } else if (view === "new") {
    base = fresh.newEntries.length;
    matched = entriesMatched.length;
    headline = `${formatCount(base)} added or re-added in the last ${windowText}`;
  } else if (view === "removed") {
    base = removedAll.length;
    matched = removedMatched.length;
    headline = `${formatCount(base)} removed in the last ${windowText}`;
  } else {
    base = editedAll.length;
    matched = editedMatched.length;
    headline = `${formatCount(base)} edited in the last ${windowText}`;
  }
  const shown = Math.min(visible, matched);

  // Removed and Changed come from the diff, so while it loads or after it fails a count of zero
  // would be a claim the page cannot back up.
  let countLine = listCountLine({ headline, base, matched, shown });
  if ((view === "removed" || view === "changed") && diffState.status === "loading") {
    countLine = "Loading scope changes";
  } else if (view === "changed" && diffState.status === "error") {
    countLine = "Edited assets are unavailable";
  } else if (view === "removed" && diffState.status === "error" && base === 0) {
    countLine = "Removals could not be confirmed";
  }

  function showMore() {
    setExpanded({ signature, count: shown + PAGE_SIZE });
    // The button leaves the page once everything is drawn, so keyboard focus moves to the table.
    if (matched - shown <= PAGE_SIZE) {
      window.requestAnimationFrame(() => tableRef.current?.focus({ preventScroll: true }));
    }
  }

  function clearFilters() {
    setSearch("");
    setBountyOnly(false);
  }

  const emptyActions = (
    <>
      {filtersActive && (
        <Button type="button" size="sm" variant="outline" onClick={clearFilters}>
          Clear filters
        </Button>
      )}
      {!filtersActive && since !== "30d" && view !== "all" && (
        <Button type="button" size="sm" variant="outline" onClick={() => onSinceChange("30d")}>
          Show the last 30 days
        </Button>
      )}
    </>
  );

  let body: React.ReactNode;
  if (view === "all" || view === "new") {
    if (matched === 0) {
      let message = "No scope entries match these filters.";
      if (base === 0 && view === "new") message = `No assets were added in the last ${windowText}.`;
      else if (base === 0) message = "There are no active scope entries.";
      else if (view === "new") message = "No new assets match these filters.";
      body = (
        <ViewMessage message={message} note={view === "new" && stats.baselineTracked ? BASELINE_NOTE : undefined}>
          {emptyActions}
        </ViewMessage>
      );
    } else {
      body = (
        <ScopeEntriesTable entries={entriesMatched.slice(0, visible)} since={since} now={now} editedKeys={editedKeys} />
      );
    }
  } else if (view === "removed") {
    if (diffState.status === "loading") {
      body = <TableSkeleton />;
    } else if (diffState.status === "error" && base === 0) {
      body = (
        <ViewMessage message="Removals could not be confirmed because the scope changes failed to load. Use Retry above." />
      );
    } else if (matched === 0) {
      body = (
        <ViewMessage
          message={
            base === 0 ? `No assets were removed in the last ${windowText}.` : "No removed assets match these filters."
          }
        >
          {emptyActions}
        </ViewMessage>
      );
    } else {
      body = <RemovedTable rows={removedMatched.slice(0, visible)} since={since} now={now} />;
    }
  } else if (diffState.status === "loading") {
    body = <TableSkeleton />;
  } else if (diffState.status === "error") {
    body = <ViewMessage message="Edited assets come from the scope changes, which failed to load. Use Retry above." />;
  } else if (matched === 0) {
    body = (
      <ViewMessage
        message={
          base === 0 ? `No assets were edited in the last ${windowText}.` : "No edited assets match these filters."
        }
      >
        {emptyActions}
      </ViewMessage>
    );
  } else {
    body = <ChangedList edits={editedMatched.slice(0, visible)} bountyByKey={stats.bountyByKey} now={now} />;
  }

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
        <div className="relative min-w-0 basis-full sm:max-w-xs sm:flex-1 sm:basis-auto">
          <SearchIcon
            className="pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-muted-foreground"
            aria-hidden="true"
          />
          <Input
            id={searchId}
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search identifier or type"
            aria-label="Search scope"
            className="pl-8"
          />
        </div>
        <div className="flex items-center gap-2">
          <Checkbox id={bountyOnlyId} checked={bountyOnly} onCheckedChange={(value) => setBountyOnly(value === true)} />
          <Label htmlFor={bountyOnlyId} className="font-normal text-xs">
            Bounty eligible only
          </Label>
        </div>
        <div className="flex items-center gap-2 sm:ml-auto">
          <Label htmlFor={sinceId} className="font-normal text-muted-foreground text-xs">
            Window
          </Label>
          <Select
            value={since}
            onValueChange={(value) => {
              if (isSinceWindow(value)) onSinceChange(value);
            }}
          >
            <SelectTrigger id={sinceId} size="sm" className="w-[9.5rem]">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectGroup>
                {SINCE_WINDOWS.map((option) => (
                  <SelectItem key={option} value={option}>
                    Last {sinceLabel(option)}
                  </SelectItem>
                ))}
              </SelectGroup>
            </SelectContent>
          </Select>
        </div>
      </div>

      <ScopeDiffStrip
        state={diffState}
        since={since}
        view={view}
        onView={onViewChange}
        onRetry={retry}
        baselineTracked={stats.baselineTracked}
      />

      <div className="flex flex-wrap items-center justify-between gap-2">
        <ToggleGroup
          type="single"
          value={view}
          onValueChange={(value) => {
            if (isScopeView(value)) onViewChange(value);
          }}
          variant="outline"
          size="sm"
          spacing={0}
          aria-label="Scope view"
        >
          {(Object.keys(VIEW_LABELS) as ScopeView[]).map((key) => {
            const count = viewCounts[key];
            return (
              <ToggleGroupItem
                key={key}
                value={key}
                aria-label={count === null ? VIEW_LABELS[key] : `${VIEW_LABELS[key]}, ${formatCount(count)}`}
                className="pointer-coarse:min-h-11"
              >
                <span>{VIEW_LABELS[key]}</span>
                {count !== null && (
                  <span className="font-mono text-[10px] text-muted-foreground tabular-nums">{formatCount(count)}</span>
                )}
              </ToggleGroupItem>
            );
          })}
        </ToggleGroup>
        <div className="flex flex-wrap items-center gap-2">
          {(view === "all" || view === "new") && (
            <LazyCopyButton
              label="Copy scope table"
              disabled={entriesMatched.length === 0}
              getText={() => scopeTableMarkdown(entriesMatched, { added: true })}
              successMessage={`${entriesMatched.length} scope entries copied as Markdown`}
            />
          )}
          <LazyCopyButton
            label="Copy diff (Markdown)"
            disabled={!diffHasChanges}
            getText={() => (diff ? scopeDiffMarkdown({ programName, windowLabel: `last ${windowText}`, diff }) : "")}
            successMessage={`Scope changes for the last ${windowText} copied as Markdown`}
          />
        </div>
      </div>

      <div className="space-y-1">
        <p aria-live="polite" className="font-mono text-[10px] text-muted-foreground uppercase tracking-[0.1em]">
          {countLine}
        </p>
        {view === "new" && stats.baselineTracked && base > 0 && (
          <p className="text-[11px] text-muted-foreground leading-relaxed">{BASELINE_NOTE}</p>
        )}
        {view === "removed" && diffState.status === "error" && removedAll.length > 0 && (
          <p className="text-[11px] text-amber-800 leading-relaxed dark:text-amber-400">
            The scope changes failed to load, so this is the 30 day removal list for the last {windowText}. It can be
            incomplete.
          </p>
        )}
      </div>

      <div ref={tableRef} tabIndex={-1} className="overflow-x-auto rounded-lg border">
        {body}
      </div>

      {shown < matched && (
        <div className="flex flex-wrap items-center gap-3">
          <Button type="button" size="sm" variant="outline" onClick={showMore}>
            Show {formatCount(Math.min(PAGE_SIZE, matched - shown))} more
          </Button>
          <span className="font-mono text-[10px] text-muted-foreground">
            {formatCount(matched - shown)} not shown yet
          </span>
        </div>
      )}
    </div>
  );
}
