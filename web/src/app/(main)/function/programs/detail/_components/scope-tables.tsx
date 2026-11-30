"use client";

import * as React from "react";

import { Table, TableBody, TableCaption, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import {
  BEFORE_TRACKING_LABEL,
  BEFORE_TRACKING_TEXT,
  classifyScopeEntry,
  formatAbsolute,
  formatRelative,
  type RemovedRow,
  type ScopeFreshness,
  type SinceWindow,
  scopeKey,
  withUniqueKeys,
} from "@/lib/program-detail";
import type { ProgramScopeEntry, ProgramScopeFieldChange, ScopeAddedSource, ScopeDiffEdit } from "@/lib/types";
import { cn } from "@/lib/utils";

import { AssetTypeChip, BountyMark, ChangePill, InfoTip, SeverityChip } from "./scope-chips";

function AddedCell({
  addedAt,
  source,
  since,
  now,
}: {
  addedAt?: string | null;
  source?: ScopeAddedSource;
  since: SinceWindow;
  now: number;
}) {
  if (!addedAt && source === undefined) {
    return <span className="text-muted-foreground">Unknown</span>;
  }
  const freshness = classifyScopeEntry({ added_at: addedAt, added_source: source }, since, now);
  if (freshness.labelKey === "before_tracking") {
    return (
      <InfoTip content={BEFORE_TRACKING_TEXT} label={`${BEFORE_TRACKING_LABEL}. ${BEFORE_TRACKING_TEXT}`}>
        <span className="text-muted-foreground">{BEFORE_TRACKING_LABEL}</span>
      </InfoTip>
    );
  }
  const relative = formatRelative(addedAt, now);
  const absolute = formatAbsolute(addedAt);
  return (
    <InfoTip
      label={`Added ${relative}. ${freshness.sourceText}. ${absolute}`}
      content={
        <>
          <span>{absolute}</span>
          <span className="opacity-80">{freshness.sourceText}</span>
        </>
      }
    >
      <time dateTime={addedAt ?? undefined} className="text-muted-foreground">
        {relative}
      </time>
    </InfoTip>
  );
}

function BountyCell({ eligible }: { eligible: boolean }) {
  return (
    <span
      className={cn(
        "font-mono text-[10px]",
        eligible ? "text-emerald-700 dark:text-emerald-400" : "text-muted-foreground",
      )}
    >
      {eligible ? "yes" : "no"}
    </span>
  );
}

function SeverityCell({ severity }: { severity?: string | null }) {
  if (!severity?.trim()) return <span className="text-[10px] text-muted-foreground">none</span>;
  return <SeverityChip severity={severity} />;
}

function NoSubmissionMark() {
  return (
    <span
      className="shrink-0 rounded border px-1 font-mono text-[10px] text-muted-foreground"
      title="Listed, but not eligible for submission"
    >
      no submissions
    </span>
  );
}

function IdentifierCell({
  identifier,
  instruction,
  noSubmission,
  struck,
}: {
  identifier: string;
  instruction?: string;
  noSubmission: boolean;
  struck?: boolean;
}) {
  return (
    <>
      <div className="flex min-w-0 items-center gap-2">
        <span
          className={cn("truncate font-mono text-[11px]", struck && "text-muted-foreground line-through")}
          title={identifier}
        >
          {identifier}
        </span>
        {noSubmission && <NoSubmissionMark />}
      </div>
      {instruction && (
        <div className="mt-0.5 truncate text-[10px] text-muted-foreground" title={instruction}>
          {instruction}
        </div>
      )}
    </>
  );
}

function hasStatus(freshness: ScopeFreshness, edited: boolean): boolean {
  return freshness.labelKey === "new" || freshness.labelKey === "readded" || edited;
}

function StatusCell({ freshness, edited }: { freshness: ScopeFreshness; edited: boolean }) {
  if (!hasStatus(freshness, edited)) return null;
  return (
    <div className="flex flex-wrap items-center gap-1">
      {freshness.labelKey === "new" && <ChangePill tone="added">New</ChangePill>}
      {freshness.labelKey === "readded" && <ChangePill tone="readded">Re-added</ChangePill>}
      {edited && <ChangePill tone="edited">Edited</ChangePill>}
    </div>
  );
}

const ScopeEntryRow = React.memo(function ScopeEntryRow({
  entry,
  since,
  now,
  edited,
}: {
  entry: ProgramScopeEntry;
  since: SinceWindow;
  now: number;
  edited: boolean;
}) {
  const freshness = classifyScopeEntry(entry, since, now);
  return (
    <TableRow>
      <TableCell className="font-mono text-[11px] text-muted-foreground">{entry.asset_type}</TableCell>
      <TableCell className="max-w-[26rem]">
        <IdentifierCell
          identifier={entry.identifier}
          instruction={entry.instruction}
          noSubmission={!entry.eligible_for_submission}
        />
        {hasStatus(freshness, edited) && (
          // The Status column sits off screen on a phone, so the pills repeat under the identifier there.
          <div className="mt-1 md:hidden" aria-hidden="true">
            <StatusCell freshness={freshness} edited={edited} />
          </div>
        )}
      </TableCell>
      <TableCell>
        <SeverityCell severity={entry.max_severity} />
      </TableCell>
      <TableCell>
        <BountyCell eligible={entry.eligible_for_bounty} />
      </TableCell>
      <TableCell className="whitespace-nowrap text-xs">
        <AddedCell addedAt={entry.added_at} source={entry.added_source} since={since} now={now} />
      </TableCell>
      <TableCell>
        <StatusCell freshness={freshness} edited={edited} />
      </TableCell>
    </TableRow>
  );
});

export function ScopeEntriesTable({
  entries,
  since,
  now,
  editedKeys,
}: {
  entries: readonly ProgramScopeEntry[];
  since: SinceWindow;
  now: number;
  editedKeys: ReadonlySet<string>;
}) {
  return (
    <Table>
      <TableCaption className="sr-only">
        Scope entries, when each was added, and what changed in the window
      </TableCaption>
      <TableHeader>
        <TableRow>
          <TableHead>Asset type</TableHead>
          <TableHead>Identifier</TableHead>
          <TableHead>Max severity</TableHead>
          <TableHead>Bounty</TableHead>
          <TableHead>Added</TableHead>
          <TableHead>Status</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        {entries.map((entry) => (
          <ScopeEntryRow
            key={entry.id}
            entry={entry}
            since={since}
            now={now}
            edited={editedKeys.has(scopeKey(entry.asset_type, entry.identifier))}
          />
        ))}
      </TableBody>
    </Table>
  );
}

const RemovedEntryRow = React.memo(function RemovedEntryRow({
  row,
  since,
  now,
}: {
  row: RemovedRow;
  since: SinceWindow;
  now: number;
}) {
  return (
    <TableRow>
      <TableCell className="font-mono text-[11px] text-muted-foreground">{row.assetType}</TableCell>
      <TableCell className="max-w-[26rem]">
        <IdentifierCell identifier={row.identifier} noSubmission={!row.submission} struck />
      </TableCell>
      <TableCell>
        <SeverityCell severity={row.maxSeverity} />
      </TableCell>
      <TableCell>
        <BountyCell eligible={row.bounty} />
      </TableCell>
      <TableCell className="whitespace-nowrap text-xs">
        <AddedCell addedAt={row.addedAt} source={row.addedSource} since={since} now={now} />
      </TableCell>
      <TableCell>
        <div className="flex items-center gap-2 text-xs">
          <ChangePill tone="removed">Removed</ChangePill>
          <InfoTip label={`Removed ${formatRelative(row.removedAt, now)}`} content={formatAbsolute(row.removedAt)}>
            <time dateTime={row.removedAt} className="text-muted-foreground">
              {formatRelative(row.removedAt, now)}
            </time>
          </InfoTip>
        </div>
      </TableCell>
    </TableRow>
  );
});

export function RemovedTable({ rows, since, now }: { rows: readonly RemovedRow[]; since: SinceWindow; now: number }) {
  return (
    <Table>
      <TableCaption className="sr-only">Assets removed from scope in the window, with the removal time</TableCaption>
      <TableHeader>
        <TableRow>
          <TableHead>Asset type</TableHead>
          <TableHead>Identifier</TableHead>
          <TableHead>Max severity</TableHead>
          <TableHead>Bounty</TableHead>
          <TableHead>Added</TableHead>
          <TableHead>Status</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        {rows.map((row) => (
          <RemovedEntryRow key={row.key} row={row} since={since} now={now} />
        ))}
      </TableBody>
    </Table>
  );
}

function FieldValue({ value, tone }: { value?: string; tone: "from" | "to" }) {
  if (!value) return <span className="text-muted-foreground">(none)</span>;
  if (tone === "from") {
    return <del className="text-rose-700 decoration-rose-500/60 dark:text-rose-400">{value}</del>;
  }
  return <ins className="text-emerald-700 no-underline dark:text-emerald-400">{value}</ins>;
}

function FieldChangeLine({ change }: { change: ProgramScopeFieldChange }) {
  return (
    <li className="break-words font-mono text-[11px] leading-relaxed">
      <span className="text-muted-foreground">{change.field}: </span>
      <FieldValue value={change.from} tone="from" />
      <span className="text-muted-foreground"> to </span>
      <FieldValue value={change.to} tone="to" />
    </li>
  );
}

const ChangedItem = React.memo(function ChangedItem({
  edit,
  bounty,
  now,
}: {
  edit: ScopeDiffEdit;
  bounty: boolean | undefined;
  now: number;
}) {
  const relative = formatRelative(edit.at, now);
  return (
    <li className="space-y-1.5 px-3 py-2.5">
      <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
        <AssetTypeChip type={edit.asset_type} />
        <span className="min-w-0 break-all font-mono text-[11px]">{edit.identifier}</span>
        {bounty && <BountyMark />}
        <span className="ml-auto text-xs">
          <InfoTip label={`Changed ${relative}`} content={formatAbsolute(edit.at)}>
            <time dateTime={edit.at} className="text-muted-foreground">
              {relative}
            </time>
          </InfoTip>
        </span>
      </div>
      {edit.fields.length === 0 ? (
        <p className="text-muted-foreground text-xs">Attributes changed</p>
      ) : (
        <ul className="space-y-0.5 pl-1">
          {edit.fields.map((change) => (
            <FieldChangeLine key={change.field} change={change} />
          ))}
        </ul>
      )}
    </li>
  );
});

// A list rather than a table: the change lines are the content and need the full width on a phone.
export function ChangedList({
  edits,
  bountyByKey,
  now,
}: {
  edits: readonly ScopeDiffEdit[];
  bountyByKey: ReadonlyMap<string, boolean>;
  now: number;
}) {
  return (
    <ul aria-label="Assets whose attributes changed in the window" className="divide-y">
      {withUniqueKeys(edits, (edit) => scopeKey(edit.asset_type, edit.identifier)).map(({ key, item: edit }) => (
        <ChangedItem
          key={key}
          edit={edit}
          bounty={bountyByKey.get(scopeKey(edit.asset_type, edit.identifier))}
          now={now}
        />
      ))}
    </ul>
  );
}
