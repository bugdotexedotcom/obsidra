import Link from "next/link";

import { FlameIcon, Loader2Icon } from "lucide-react";

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { emptyBoardMessage, ensureSentence, plural, progressPercent, progressText } from "@/lib/hunt-board";
import type { InsightStatus } from "@/lib/types";

/**
 * Shown when the board reports that no LLM profile can be used. The reason comes from the
 * server when it gave one; the board itself keeps working on HuntScore alone.
 */
export function LlmOffNotice({
  id,
  reason,
  onOpenSettings,
}: {
  id: string;
  reason: string | null;
  onOpenSettings: () => void;
}) {
  return (
    <div
      id={id}
      className="flex flex-col gap-3 rounded-xl border border-amber-500/25 bg-amber-500/10 p-3.5 sm:flex-row sm:items-center sm:justify-between"
    >
      <div className="min-w-0 space-y-0.5">
        <p className="font-medium text-sm">LLM insights are not available</p>
        <p className="max-w-2xl text-foreground/80 text-xs leading-relaxed">
          {ensureSentence(reason) ||
            "Add an LLM profile, or switch insights on, to get a verdict, first steps and risks for each program."}{" "}
          Until then the board ranks by HuntScore alone.
        </p>
      </div>
      <div className="flex shrink-0 flex-wrap gap-2">
        <Button size="sm" variant="outline" onClick={onOpenSettings}>
          Insight settings
        </Button>
        <Button asChild size="sm" variant="ghost">
          <Link href="/system/llm">Open LLM profiles</Link>
        </Button>
      </div>
    </div>
  );
}

/** Live progress of a running analysis. The text updates in place and is announced politely. */
export function AnalysisProgress({ status }: { status: InsightStatus }) {
  const percent = progressPercent(status);
  return (
    <div className="rounded-xl border border-[var(--signal-line)] bg-[var(--signal-soft)] p-3.5">
      <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1">
        <p className="flex items-center gap-2 font-medium text-sm">
          <Loader2Icon className="size-4 shrink-0 animate-spin text-[var(--signal)]" aria-hidden="true" />
          Analyzing programs
        </p>
        <p role="status" aria-live="polite" className="font-mono text-[11px] tabular-nums">
          {progressText(status)}
        </p>
      </div>
      <div
        role="progressbar"
        aria-label="Analysis progress"
        aria-valuemin={0}
        aria-valuemax={100}
        aria-valuenow={percent}
        className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-muted"
      >
        <div
          className="h-full rounded-full bg-[var(--signal)] transition-[width] duration-500"
          style={{ width: `${percent}%` }}
        />
      </div>
      {status.model && (
        <p className="mt-1.5 text-[10px] text-muted-foreground">
          Model {status.model}
          {status.profile ? ` on profile ${status.profile}` : ""}. Verdicts already stored stay visible until replaced.
        </p>
      )}
    </div>
  );
}

/** Shown after a run in which at least one program could not be analyzed. */
export function AnalysisFailedNotice({
  status,
  busy,
  onRetry,
}: {
  status: InsightStatus;
  busy: boolean;
  onRetry: () => void;
}) {
  return (
    <Alert variant="destructive" className="items-start">
      <AlertTitle>{plural(status.failed, "program")} could not be analyzed</AlertTitle>
      <AlertDescription>
        <span className="block">
          {ensureSentence(status.last_error) || "The model returned no usable answer."} Programs that failed keep their
          previous verdict, or none.
        </span>
        <div className="mt-2">
          <Button size="xs" variant="outline" onClick={onRetry} disabled={busy}>
            Retry analysis
          </Button>
        </div>
      </AlertDescription>
    </Alert>
  );
}

/** The honest empty board: nothing qualifies, and why. */
export function EmptyBoard({
  days,
  onWiden,
  quality,
  trackedPrograms,
}: {
  days: number;
  onWiden: () => void;
  quality?: Record<string, number>;
  trackedPrograms?: number;
}) {
  return (
    <Card>
      <CardContent className="flex flex-col gap-3 py-8 sm:items-center sm:text-center">
        <span className="flex size-8 items-center justify-center rounded-lg bg-muted text-muted-foreground">
          <FlameIcon className="size-4" aria-hidden="true" />
        </span>
        <div className="max-w-xl space-y-1.5">
          <p className="font-medium text-sm">Nothing new in this window</p>
          <p className="text-muted-foreground text-xs leading-relaxed">
            {emptyBoardMessage(days, quality, trackedPrograms)}
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          {days < 30 && (
            <Button size="sm" variant="outline" onClick={onWiden}>
              Show the last 30 days
            </Button>
          )}
          <Button asChild size="sm">
            <Link href="/function/programs">Open programs</Link>
          </Button>
        </div>
      </CardContent>
    </Card>
  );
}

/** The board request failed and no earlier result is on screen. */
export function BoardError({ onRetry }: { onRetry: () => void }) {
  return (
    <Card>
      <CardContent className="flex flex-col items-start gap-3 py-8">
        <p className="font-medium text-sm">The hunt board could not be read</p>
        <p className="max-w-lg text-muted-foreground text-xs leading-relaxed">
          The ranking request failed. Retry, and check the poll status on Programs if it keeps failing.
        </p>
        <div className="flex flex-wrap gap-2">
          <Button size="sm" onClick={onRetry}>
            Retry
          </Button>
          <Button asChild size="sm" variant="ghost">
            <Link href="/function/programs">Open programs</Link>
          </Button>
        </div>
      </CardContent>
    </Card>
  );
}
