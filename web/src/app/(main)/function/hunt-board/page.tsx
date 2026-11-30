"use client";

import * as React from "react";

import { Loader2Icon, RefreshCwIcon } from "lucide-react";
import { toast } from "sonner";

import { CountUp } from "@/components/fx/count-up";
import { Reveal } from "@/components/fx/reveal";
import { PageHeader } from "@/components/page-header";
import { Button } from "@/components/ui/button";
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Skeleton } from "@/components/ui/skeleton";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import { api } from "@/lib/api";
import {
  analyzeOutcomeText,
  baselineNote,
  llmRankAvailable,
  llmRankDisabledReason,
  rankDescription,
  runSummary,
} from "@/lib/hunt-board";
import type { InsightStatus, ProgramBoardResponse, ProgramBoardRow } from "@/lib/types";

import { BoardRowItem } from "./_components/board-row";
import { InsightSettings } from "./_components/insight-settings";
import { AnalysisFailedNotice, AnalysisProgress, BoardError, EmptyBoard, LlmOffNotice } from "./_components/notices";
import { ProvenanceLegend } from "./_components/provenance-legend";
import { type BoardRank, RankToggle } from "./_components/rank-toggle";
import { useInsightRun } from "./_components/use-insight-run";

const WINDOW_OPTIONS = [7, 14, 30] as const;
type WindowDays = (typeof WINDOW_OPTIONS)[number];
const BOARD_LIMIT = 50;

export default function HuntBoardPage() {
  const llmNoticeId = React.useId();
  const [days, setDays] = React.useState<WindowDays>(7);
  const [platform, setPlatform] = React.useState("all");
  // null follows the server: the model ordering once any verdict exists, the score before.
  const [rankChoice, setRankChoice] = React.useState<BoardRank | null>(null);
  // Set while the board arrives ordered by stored verdicts that cannot be chosen right now.
  const [scoreFallback, setScoreFallback] = React.useState(false);
  const requestedRank = rankChoice ?? (scoreFallback ? "score" : undefined);
  const [data, setData] = React.useState<ProgramBoardResponse | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [failed, setFailed] = React.useState(false);
  const [settingsOpen, setSettingsOpen] = React.useState(false);
  const [analyzing, setAnalyzing] = React.useState(false);
  const [busyRows, setBusyRows] = React.useState<ReadonlySet<number>>(() => new Set());
  // The last run seen ending in this session with at least one failure.
  const [failedRun, setFailedRun] = React.useState<InsightStatus | null>(null);
  const requestRef = React.useRef(0);

  const load = React.useCallback(() => {
    const request = ++requestRef.current;
    setLoading(true);
    api.programs
      .board({
        days,
        platform: platform === "all" ? undefined : platform,
        limit: BOARD_LIMIT,
        rank: requestedRank,
      })
      .then((result) => {
        if (request !== requestRef.current) return;
        setData(result);
        setFailed(false);
      })
      .catch((e: unknown) => {
        if (request !== requestRef.current) return;
        toast.error(`Failed to load the hunt board: ${(e as Error).message}`);
        setFailed(true);
      })
      .finally(() => {
        if (request === requestRef.current) setLoading(false);
      });
  }, [days, platform, requestedRank]);

  React.useEffect(() => {
    load();
  }, [load]);

  const handleSettled = React.useCallback(
    (status: InsightStatus) => {
      load();
      if (status.failed > 0) {
        setFailedRun(status);
        toast.error(runSummary(status));
      } else {
        setFailedRun(null);
        toast.success(runSummary(status));
      }
    },
    [load],
  );
  const { status, refresh: refreshStatus, markStarted } = useInsightRun(handleSettled);

  const rows = data?.rows ?? [];
  const llmReady = data?.insights_enabled === true;
  const running = status?.running === true;
  const llmAvailable = llmRankAvailable(data);
  const activeRank: BoardRank = data?.rank ?? "score";

  // Verdicts stored earlier can outlive the model that wrote them. When the board arrives
  // ordered by them but the model ordering cannot be chosen, fall back to the score so the
  // toggle and the order agree, and drop the fallback once a model is usable again.
  React.useEffect(() => {
    if (!data) return;
    if (data.insights_enabled) {
      if (scoreFallback) setScoreFallback(false);
    } else if (data.rank === "llm" && rankChoice === null) {
      setScoreFallback(true);
    }
  }, [data, rankChoice, scoreFallback]);

  const analyzeBoard = React.useCallback(async () => {
    setAnalyzing(true);
    setFailedRun(null);
    try {
      const result = await api.programs.analyzeBoard({ days, platform: platform === "all" ? undefined : platform });
      toast.info(analyzeOutcomeText(result));
      if (result.queued > 0 || result.started) markStarted();
    } catch (e: unknown) {
      toast.error(`Could not start the analysis: ${(e as Error).message}`);
    } finally {
      await refreshStatus();
      setAnalyzing(false);
    }
  }, [days, platform, markStarted, refreshStatus]);

  const analyzeRow = React.useCallback(
    async (row: ProgramBoardRow) => {
      setBusyRows((current) => new Set(current).add(row.id));
      try {
        await api.programs.generateInsight(row.id, days);
        toast.success(`Analyzed ${row.name}.`);
        load();
      } catch (e: unknown) {
        toast.error(`Could not analyze ${row.name}: ${(e as Error).message}`);
      } finally {
        setBusyRows((current) => {
          const next = new Set(current);
          next.delete(row.id);
          return next;
        });
      }
    },
    [days, load],
  );

  const refreshAll = () => {
    load();
    void refreshStatus();
  };

  const handleSettingsSaved = () => {
    load();
    void refreshStatus();
  };

  const canAnalyze = llmReady && rows.length > 0 && !running && !analyzing;
  const analyzeBusy = running || analyzing;

  let boardContent: React.ReactNode;
  if (loading && rows.length === 0) {
    boardContent = (
      <div className="space-y-2">
        {[0, 1, 2, 3].map((row) => (
          <Skeleton key={row} className="h-40 w-full" />
        ))}
      </div>
    );
  } else if (failed && rows.length === 0) {
    boardContent = <BoardError onRetry={load} />;
  } else if (rows.length === 0) {
    boardContent = (
      <EmptyBoard
        days={days}
        onWiden={() => setDays(30)}
        quality={data?.date_quality}
        trackedPrograms={data?.tracked_programs}
      />
    );
  } else {
    boardContent = (
      // Keyed on the window so switching tabs remounts the ranking and the
      // row stagger re-choreographs for the fresh order.
      <ul key={`${days}-${platform}`} className="flex flex-col gap-3">
        {rows.map((row, index) => (
          <BoardRowItem
            key={row.id}
            row={row}
            rank={index + 1}
            delay={Math.min(index, 8) * 40}
            days={data?.days ?? days}
            llmReady={llmReady}
            unavailableHintId={llmNoticeId}
            busy={busyRows.has(row.id)}
            onAnalyze={analyzeRow}
          />
        ))}
      </ul>
    );
  }

  return (
    <div className="flex flex-1 flex-col gap-4 md:gap-6">
      <Reveal delay={0}>
        <PageHeader
          size="compact"
          eyebrow="Assets / Hunt board"
          title="Hunt board"
          description="Fresh attack surface, ranked by what is worth hunting now."
          actions={
            <>
              <InsightSettings open={settingsOpen} onOpenChange={setSettingsOpen} onSaved={handleSettingsSaved} />
              <Button size="sm" variant="outline" onClick={refreshAll} disabled={loading}>
                <RefreshCwIcon className={loading ? "animate-spin" : undefined} aria-hidden="true" />
                Refresh
              </Button>
              <Button
                size="sm"
                onClick={() => void analyzeBoard()}
                disabled={!canAnalyze}
                aria-busy={analyzeBusy}
                aria-describedby={data && !llmReady ? llmNoticeId : undefined}
              >
                {analyzeBusy && <Loader2Icon className="animate-spin" aria-hidden="true" />}
                {analyzeBusy ? "Analyzing" : "Analyze with LLM"}
              </Button>
            </>
          }
        />
      </Reveal>

      <Reveal delay={60} className="flex flex-col gap-3">
        <div className="flex flex-wrap items-center gap-3">
          <ToggleGroup
            type="single"
            value={String(days)}
            onValueChange={(value) => {
              if (!value) return;
              const next = Number(value);
              if (next === 7 || next === 14 || next === 30) setDays(next);
            }}
            variant="outline"
            size="sm"
            spacing={0}
            aria-label="Hunt board window"
          >
            {WINDOW_OPTIONS.map((option) => (
              <ToggleGroupItem key={option} value={String(option)}>
                {option} days
              </ToggleGroupItem>
            ))}
          </ToggleGroup>
          <Select value={platform} onValueChange={setPlatform}>
            <SelectTrigger aria-label="Platform" className="w-[10.5rem]">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectGroup>
                <SelectItem value="all">All platforms</SelectItem>
                <SelectItem value="hackerone">HackerOne</SelectItem>
                <SelectItem value="hackenproof">HackenProof</SelectItem>
                <SelectItem value="bugcrowd">Bugcrowd</SelectItem>
              </SelectGroup>
            </SelectContent>
          </Select>
          <RankToggle
            value={activeRank}
            llmAvailable={llmAvailable}
            disabledReason={llmRankDisabledReason(data)}
            onChange={setRankChoice}
          />
          <span className="font-mono text-[10px] text-muted-foreground uppercase tracking-[0.1em]">
            {data?.total ?? rows.length} ranked
          </span>
        </div>
        <p className="max-w-3xl text-muted-foreground text-xs leading-relaxed">{rankDescription(activeRank, days)}</p>
        <ProvenanceLegend quality={data?.date_quality} />
      </Reveal>

      {data && !llmReady && (
        <LlmOffNotice
          id={llmNoticeId}
          reason={status && !status.enabled ? (status.last_error ?? null) : null}
          onOpenSettings={() => setSettingsOpen(true)}
        />
      )}
      {running && status && <AnalysisProgress status={status} />}
      {!running && failedRun && (
        <AnalysisFailedNotice status={failedRun} busy={analyzing} onRetry={() => void analyzeBoard()} />
      )}

      {boardContent}

      {data && rows.length > 0 && (
        <div className="space-y-1">
          <p className="flex items-center gap-1.5 font-mono text-[10px] text-muted-foreground uppercase tracking-[0.1em]">
            <CountUp value={data.total ?? rows.length} /> programs in the {data.days} day window
          </p>
          <p className="text-[10px] text-muted-foreground leading-relaxed">
            {baselineNote(platform, data.baseline, data.days)}
          </p>
        </div>
      )}
    </div>
  );
}
