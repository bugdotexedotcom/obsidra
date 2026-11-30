"use client";

import type * as React from "react";

import Link from "next/link";

import {
  ArrowUpRightIcon,
  ChevronRightIcon,
  ExternalLinkIcon,
  FileTextIcon,
  FlaskConicalIcon,
  RotateCcwIcon,
  ShieldAlertIcon,
  Trash2Icon,
} from "lucide-react";

import { ContentValue } from "@/components/content/content-value";
import { CopyButton } from "@/components/copy-button";
import { EvidenceViewer } from "@/components/evidence/evidence-viewer";
import { Markdown } from "@/components/markdown";
import { StatusBadge } from "@/components/status-badge";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
  AlertDialogTrigger,
} from "@/components/ui/alert-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Spinner } from "@/components/ui/spinner";
import { statusMeta, toneDot } from "@/lib/status";
import type { ActiveFindingRetest, Finding, FindingStatus, Severity } from "@/lib/types";
import { cn } from "@/lib/utils";

export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low"];

export const FINDING_STATUSES: FindingStatus[] = [
  "pending",
  "in_progress",
  "confirmed",
  "resolved",
  "fixed",
  "false_positive",
  "ignored",
  "duplicate",
  "risk_accepted",
];

export const UNASSIGNED_TASK = "__unassigned__";

// Inline edit buffer: name/category/severity of the expanded row.
export interface FindingEdit {
  name: string;
  vulnclass: string;
  severity: Severity;
}

export type FindingReport = { status: "loading" | "done" | "error"; text: string };

// Exploration node ids are only unique inside a task. Prefer the persisted
// finding id and otherwise namespace the node id by task so editing one group
// cannot update a similarly-named node in another expanded group.
export function findingRowKey(finding: Finding): string {
  if (finding.finding_id) return `finding:${finding.finding_id}`;
  return `node:${finding.task_id ?? UNASSIGNED_TASK}:${finding.id}`;
}

export function isSameFinding(left: Finding, right: Finding): boolean {
  return findingRowKey(left) === findingRowKey(right);
}

export function fmtTime(ts: string) {
  return new Date(ts).toLocaleString("en-US", {
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  });
}

interface FindingsTableProps {
  items: Finding[];
  selectedIds: Set<string>;
  onToggleSelected: (id: string, checked: boolean) => void;
  onToggleSelectedPage: (ids: string[], checked: boolean) => void;
  /** findingRowKey of the expanded row; null = all collapsed. */
  expandedKey: string | null;
  onToggleRow: (finding: Finding) => void;
  reports: Record<string, FindingReport>;
  edit: FindingEdit | null;
  onEditChange: React.Dispatch<React.SetStateAction<FindingEdit | null>>;
  saving: boolean;
  onSave: (finding: Finding) => void;
  onStatusChange: (finding: Finding, next: FindingStatus) => void;
  onRetest: (finding: Finding) => void;
  activeRetests: Record<string, ActiveFindingRetest>;
  onDeepen: (finding: Finding) => void;
  onDelete: (finding: Finding) => void;
  /** Accessibility label for the select-all box; flat and grouped views word it differently. */
  selectAllLabel?: string;
}

// FindingsTable is the findings list body. Flat and grouped-by-task views share one row renderer
// (select / expand / inline rename and status / retest / deepen / delete); only the container and paging differ.
// Rows are panels rather than table columns so long findings get the width they need at every breakpoint.
export function FindingsTable({
  items,
  selectedIds,
  onToggleSelected,
  onToggleSelectedPage,
  expandedKey,
  onToggleRow,
  reports,
  edit,
  onEditChange,
  saving,
  onSave,
  onStatusChange,
  onRetest,
  activeRetests,
  onDeepen,
  onDelete,
  selectAllLabel = "Select all on this page",
}: FindingsTableProps) {
  const selectableIds = items.map((finding) => finding.finding_id).filter((id): id is string => Boolean(id));
  const selectedCount = selectableIds.filter((id) => selectedIds.has(id)).length;
  let headerChecked: boolean | "indeterminate" = false;
  if (selectableIds.length > 0 && selectedCount === selectableIds.length) {
    headerChecked = true;
  } else if (selectedCount > 0) {
    headerChecked = "indeterminate";
  }

  return (
    <div className="flex flex-col">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1 border-border border-b bg-muted/20 px-3 py-2 sm:px-4">
        <div className="flex items-center gap-2.5">
          <Checkbox
            checked={headerChecked}
            disabled={selectableIds.length === 0}
            onCheckedChange={(checked) => onToggleSelectedPage(selectableIds, checked === true)}
            aria-label={selectAllLabel}
          />
          <span className="font-medium text-foreground text-xs">{selectAllLabel}</span>
        </div>
        <div className="flex items-center gap-3 text-muted-foreground text-xs tabular-nums" aria-live="polite">
          <span>
            {items.length} {items.length === 1 ? "finding" : "findings"}
          </span>
          {selectedCount > 0 && <span className="font-medium text-foreground">{selectedCount} selected</span>}
        </div>
      </div>

      {items.length === 0 ? (
        <div className="px-4 py-12 text-center text-muted-foreground text-sm">No matching findings.</div>
      ) : (
        <ul aria-label="Findings">
          {items.map((f) => {
            const rowKey = findingRowKey(f);
            const open = expandedKey === rowKey;
            const findingId = f.finding_id;
            const retest = findingId ? activeRetests[findingId] : undefined;
            const title = f.name || f.vulnclass || "Uncategorized";
            const status = statusMeta("finding", f.status);
            return (
              <li key={rowKey} className="border-border/70 border-b last:border-b-0">
                {/* biome-ignore lint/a11y/noStaticElementInteractions: the row click is a pointer shortcut; the chevron button is the keyboard control. */}
                {/* biome-ignore lint/a11y/useKeyWithClickEvents: the row click is a pointer shortcut; the chevron button is the keyboard control. */}
                <div
                  data-state={open ? "open" : "closed"}
                  className="grid cursor-pointer grid-cols-[auto_minmax(0,1fr)] items-start gap-x-3 gap-y-2 px-3 py-3.5 transition-colors hover:bg-muted/30 data-[state=open]:bg-muted/20 sm:px-4 lg:grid-cols-[auto_minmax(0,1fr)_auto]"
                  onClick={() => onToggleRow(f)}
                >
                  <div className="flex items-start gap-3 pt-0.5">
                    {findingId && (
                      <Checkbox
                        checked={selectedIds.has(findingId)}
                        onCheckedChange={(checked) => onToggleSelected(findingId, checked === true)}
                        onClick={(event) => event.stopPropagation()}
                        aria-label={`Select ${title}`}
                        className="mt-2"
                      />
                    )}
                    <Button
                      type="button"
                      size="icon"
                      variant="ghost"
                      aria-label={open ? "Collapse finding details" : "Expand finding details"}
                      aria-expanded={open}
                      onClick={(event) => {
                        event.stopPropagation();
                        onToggleRow(f);
                      }}
                      className="size-9 shrink-0 text-muted-foreground hover:text-foreground sm:size-8"
                    >
                      <ChevronRightIcon
                        className={cn("size-4 transition-transform", open && "rotate-90")}
                        aria-hidden="true"
                      />
                    </Button>
                  </div>

                  <div className="min-w-0">
                    <div className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1.5">
                      <StatusBadge domain="severity" value={f.severity} dot />
                      {findingId ? (
                        <Link
                          href={`/function/findings/detail?id=${findingId}`}
                          onClick={(event) => event.stopPropagation()}
                          title={title}
                          className="line-clamp-2 min-w-0 flex-1 basis-48 break-words rounded-sm font-semibold text-sm leading-snug hover:text-primary hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2 focus-visible:ring-offset-background"
                        >
                          {title}
                        </Link>
                      ) : (
                        <span className="line-clamp-2 min-w-0 flex-1 basis-48 break-words font-semibold text-sm leading-snug">
                          {title}
                        </span>
                      )}
                    </div>

                    {f.summary?.trim() && (
                      <p className="mt-1.5 line-clamp-2 break-words text-muted-foreground text-xs leading-relaxed">
                        {f.summary}
                      </p>
                    )}

                    <div className="mt-2 flex min-w-0 flex-wrap items-center gap-x-3 gap-y-1.5 text-muted-foreground text-xs">
                      {f.inherited && (
                        <Badge variant="outline" className="h-5 px-1.5 font-normal">
                          Inherited
                        </Badge>
                      )}
                      {f.assets && f.assets.length > 0 && (
                        <span className="flex min-w-0 flex-wrap items-center gap-1">
                          {f.assets.slice(0, 3).map((a) => (
                            <code
                              key={a.id}
                              className="max-w-[10rem] truncate rounded bg-muted px-1.5 py-0.5 font-mono text-[11px] sm:max-w-[14rem]"
                              title={`${a.type} · ${a.label}`}
                            >
                              {a.label}
                            </code>
                          ))}
                          {f.assets.length > 3 && <span className="tabular-nums">+{f.assets.length - 3}</span>}
                        </span>
                      )}
                      {f.task_id && (
                        <Link
                          href={`/function/tasks/detail?id=${f.task_id}`}
                          onClick={(event) => event.stopPropagation()}
                          title={f.task_description}
                          className="inline-flex min-w-0 max-w-[18rem] items-center gap-1 rounded-sm text-primary hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2 focus-visible:ring-offset-background"
                        >
                          <span className="truncate">{f.task_description}</span>
                          <ArrowUpRightIcon className="size-3 shrink-0" aria-hidden="true" />
                        </Link>
                      )}
                      <time dateTime={f.ts} className="tabular-nums" title={new Date(f.ts).toLocaleString("en-US")}>
                        {fmtTime(f.ts)}
                      </time>
                      {(f.traffic_count ?? 0) > 0 && (
                        <Badge variant="outline" className="h-5 px-1.5 font-normal">
                          Traffic evidence: {f.traffic_count}
                        </Badge>
                      )}
                    </div>
                  </div>

                  <div className="col-span-2 flex flex-wrap items-center gap-2 border-border/60 border-t pt-2.5 lg:col-span-1 lg:flex-col lg:items-end lg:gap-2 lg:border-t-0 lg:pt-0">
                    {findingId ? (
                      <Select value={f.status} onValueChange={(value) => onStatusChange(f, value as FindingStatus)}>
                        <SelectTrigger
                          size="sm"
                          aria-label={`Change status, currently ${status.label}`}
                          title="Change status"
                          onClick={(event) => event.stopPropagation()}
                          className="h-9 w-auto gap-1.5 border-border/70 px-2 font-medium text-foreground text-xs sm:h-8"
                        >
                          <span aria-hidden="true" className={cn("size-1.5 rounded-full", toneDot[status.tone])} />
                          <span>{status.label}</span>
                        </SelectTrigger>
                        <SelectContent position="popper" align="end">
                          {FINDING_STATUSES.map((st) => (
                            <SelectItem key={st} value={st}>
                              {statusMeta("finding", st).label}
                            </SelectItem>
                          ))}
                        </SelectContent>
                      </Select>
                    ) : (
                      <StatusBadge domain="finding" value={f.status} dot />
                    )}

                    <div
                      role="toolbar"
                      aria-label="Finding actions"
                      className="ml-auto flex items-center gap-1 lg:ml-0"
                    >
                      {findingId && (
                        <Button asChild size="icon" variant="ghost" className="size-9 text-muted-foreground sm:size-8">
                          <Link
                            href={`/function/findings/detail?id=${findingId}`}
                            aria-label="View finding details"
                            title="View finding details"
                            onClick={(event) => event.stopPropagation()}
                          >
                            <ExternalLinkIcon className="size-4" aria-hidden="true" />
                          </Link>
                        </Button>
                      )}
                      {retest ? (
                        <Button asChild size="icon" variant="ghost" className="size-9 text-muted-foreground sm:size-8">
                          <Link
                            href={`/chat?c=${retest.conversation_id}`}
                            aria-label="View the running retest session"
                            title="View the running retest session"
                            onClick={(event) => event.stopPropagation()}
                          >
                            <Spinner />
                          </Link>
                        </Button>
                      ) : null}
                      {!retest && findingId && !f.inherited ? (
                        <Button
                          type="button"
                          size="icon"
                          variant="ghost"
                          aria-label="Retest this finding in a separate session"
                          title="Retest this finding in a separate session"
                          onClick={(event) => {
                            event.stopPropagation();
                            onRetest(f);
                          }}
                          className="size-8 text-muted-foreground hover:text-foreground"
                        >
                          <RotateCcwIcon className="size-4" aria-hidden="true" />
                        </Button>
                      ) : null}
                      {findingId && f.task_id && (
                        <Button
                          type="button"
                          size="icon"
                          variant="ghost"
                          aria-label="Deepen this finding"
                          title="Deepen this finding"
                          onClick={(event) => {
                            event.stopPropagation();
                            onDeepen(f);
                          }}
                          className="size-8 text-muted-foreground hover:text-foreground"
                        >
                          <FlaskConicalIcon className="size-4" aria-hidden="true" />
                        </Button>
                      )}
                      {findingId && (
                        <AlertDialog>
                          <AlertDialogTrigger asChild>
                            <Button
                              type="button"
                              size="icon"
                              variant="ghost"
                              className="size-8 text-muted-foreground hover:text-destructive"
                              aria-label="Delete finding"
                              title="Delete finding"
                              onClick={(event) => event.stopPropagation()}
                            >
                              <Trash2Icon className="size-4" aria-hidden="true" />
                            </Button>
                          </AlertDialogTrigger>
                          <AlertDialogContent>
                            <AlertDialogHeader>
                              <AlertDialogTitle>Delete this finding?</AlertDialogTitle>
                              <AlertDialogDescription className="break-words">
                                "<span className="break-all">{title}</span>" will be permanently deleted and removed
                                from the findings list, the task findings tab, and the exploration graph. This cannot be
                                undone.
                              </AlertDialogDescription>
                            </AlertDialogHeader>
                            <AlertDialogFooter>
                              <AlertDialogCancel>Cancel</AlertDialogCancel>
                              <AlertDialogAction onClick={() => onDelete(f)}>Delete</AlertDialogAction>
                            </AlertDialogFooter>
                          </AlertDialogContent>
                        </AlertDialog>
                      )}
                    </div>
                  </div>
                </div>

                {open && (
                  <div className="px-3 pb-4 sm:px-4">
                    <div className="flex flex-col gap-3 rounded-lg border border-border bg-muted/20 p-3">
                      {/* Inline edit: name/category/severity, editable and saved (standalone finding rows only). */}
                      {f.finding_id && edit && (
                        <div className="flex flex-wrap items-end gap-3 rounded-md border bg-background px-3 py-2.5">
                          <div className="flex min-w-[12rem] flex-1 flex-col gap-1">
                            <Label className="text-muted-foreground text-xs">Finding name</Label>
                            <Input
                              value={edit.name}
                              onChange={(event) =>
                                onEditChange((state) => (state ? { ...state, name: event.target.value } : state))
                              }
                              placeholder="Readable title; blank falls back to the class"
                            />
                          </div>
                          <div className="flex min-w-[10rem] flex-col gap-1">
                            <Label className="text-muted-foreground text-xs">Category</Label>
                            <Input
                              value={edit.vulnclass}
                              onChange={(event) =>
                                onEditChange((state) => (state ? { ...state, vulnclass: event.target.value } : state))
                              }
                              placeholder="e.g. SQL Injection"
                            />
                          </div>
                          <div className="flex flex-col gap-1">
                            <Label className="text-muted-foreground text-xs">Severity</Label>
                            <Select
                              value={edit.severity}
                              onValueChange={(value) =>
                                onEditChange((state) => (state ? { ...state, severity: value as Severity } : state))
                              }
                            >
                              <SelectTrigger size="sm" aria-label="Edit severity" className="w-28">
                                <SelectValue />
                              </SelectTrigger>
                              <SelectContent>
                                {SEVERITIES.map((severity) => (
                                  <SelectItem key={severity} value={severity}>
                                    {statusMeta("severity", severity).label}
                                  </SelectItem>
                                ))}
                              </SelectContent>
                            </Select>
                          </div>
                          <Button size="sm" disabled={saving} onClick={() => onSave(f)}>
                            {saving ? "Saving..." : "Save"}
                          </Button>
                        </div>
                      )}
                      <div className="flex flex-wrap items-center gap-2 text-muted-foreground text-xs">
                        <ShieldAlertIcon className="size-3.5" aria-hidden="true" />
                        Evidence
                        {f.vulnclass && (
                          <span>
                            · Type:
                            <code className="rounded bg-muted px-1.5 py-0.5 font-mono">{f.vulnclass}</code>
                          </span>
                        )}
                        {f.param_id && <code className="rounded bg-muted px-1.5 py-0.5 font-mono">{f.param_id}</code>}
                        {f.assets && f.assets.length > 0 && (
                          <span className="flex flex-wrap items-center gap-1">
                            · Asset:
                            {f.assets.map((a) => (
                              <code key={a.id} className="rounded bg-muted px-1.5 py-0.5 font-mono" title={a.type}>
                                {a.label}
                              </code>
                            ))}
                          </span>
                        )}
                      </div>
                      <ContentValue
                        text={f.evidence}
                        label="Finding evidence"
                        vulnclass={f.vulnclass}
                        assets={f.assets}
                        compact
                      />

                      {/* Detailed report (Markdown): lazy-loaded by finding_id on expand, viewable without the detail page. */}
                      {f.finding_id && (
                        <div className="flex flex-col gap-1.5">
                          <div className="flex items-center justify-between gap-2 text-muted-foreground text-xs">
                            <span className="flex items-center gap-2">
                              <FileTextIcon className="size-3.5" aria-hidden="true" />
                              Detailed report
                            </span>
                            {reports[rowKey]?.status === "done" && reports[rowKey]?.text.trim() && (
                              <CopyButton
                                text={reports[rowKey]?.text}
                                successMessage="Detailed report copied"
                                variant="ghost"
                                className="h-6 px-2 text-xs"
                              />
                            )}
                          </div>
                          {(() => {
                            const report = reports[rowKey];
                            if (!report || report.status === "loading")
                              return <p className="text-muted-foreground text-xs">Loading...</p>;
                            if (report.status === "error")
                              return <p className="text-muted-foreground text-xs">Failed to load the report.</p>;
                            if (!report.text.trim())
                              return <p className="text-muted-foreground text-xs">No detailed report yet.</p>;
                            return (
                              // break-words inherits into paragraphs/lists; pre additionally needs
                              // whitespace-pre-wrap so code blocks wrap too, otherwise long code lines or URLs
                              // widen the row and force horizontal scroll.
                              <div className="min-w-0 break-words rounded-md border bg-background px-3 py-2 [&_pre]:whitespace-pre-wrap">
                                <Markdown text={report.text} />
                              </div>
                            );
                          })()}
                        </div>
                      )}
                    </div>
                  </div>
                )}
              </li>
            );
          })}
        </ul>
      )}
    </div>
  );
}
