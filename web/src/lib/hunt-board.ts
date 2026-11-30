import type { InsightStatus, ProgramBoardResponse, ProgramInsight } from "./types";

// Pure helpers for the hunt board: verdict presentation, asset ordering, progress and
// empty-state copy. Nothing here touches the DOM or the network, so every rule the page
// relies on can be tested with plain inputs.

export type VerdictTone = "emerald" | "cyan" | "slate" | "muted";

export interface VerdictMeta {
  label: string;
  tone: VerdictTone;
}

// A Map, not an object literal: a verdict string is model output and must never resolve
// to an inherited property such as "constructor".
const VERDICTS = new Map<string, VerdictMeta>([
  ["hunt_now", { label: "Hunt now", tone: "emerald" }],
  ["worth_a_look", { label: "Worth a look", tone: "cyan" }],
  ["low", { label: "Low", tone: "slate" }],
  ["skip", { label: "Skip", tone: "muted" }],
]);

function humanize(key: string): string {
  const text = key.replace(/[_-]+/g, " ").trim();
  return text ? text.charAt(0).toUpperCase() + text.slice(1) : "";
}

/** The badge text and tone of a verdict. The tone never stands alone: the label always renders. */
export function verdictMeta(verdict: string | null | undefined): VerdictMeta {
  const key = (verdict ?? "").trim().toLowerCase();
  return VERDICTS.get(key) ?? { label: humanize(key) || "Unrated", tone: "muted" };
}

const INTEREST_ORDER = ["high", "medium", "low"] as const;

/** Sort position of an interest level: high first, anything unrecognized last. */
export function interestRank(interest: string | null | undefined): number {
  const index = INTEREST_ORDER.indexOf((interest ?? "").trim().toLowerCase() as (typeof INTEREST_ORDER)[number]);
  return index === -1 ? INTEREST_ORDER.length : index;
}

/** A copy of the assets ordered high to low interest; equal levels keep the model's order. */
export function sortAssetsByInterest<T extends { interest: string }>(assets: readonly T[]): T[] {
  return assets
    .map((asset, index) => ({ asset, index }))
    .sort((a, b) => interestRank(a.asset.interest) - interestRank(b.asset.interest) || a.index - b.index)
    .map((entry) => entry.asset);
}

/** Screen reader wording for an interest level. */
export function interestLabel(interest: string | null | undefined): string {
  const key = (interest ?? "").trim().toLowerCase();
  return INTEREST_ORDER.includes(key as (typeof INTEREST_ORDER)[number]) ? `${key} interest` : "interest not rated";
}

/** Closes a server message with a period when it has no end punctuation, so it can lead a sentence. */
export function ensureSentence(text: string | null | undefined): string {
  const trimmed = (text ?? "").trim();
  if (!trimmed) return "";
  return /[.!?]$/.test(trimmed) ? trimmed : `${trimmed}.`;
}

export function plural(count: number, singular: string, pluralForm = `${singular}s`): string {
  return `${count} ${count === 1 ? singular : pluralForm}`;
}

type Progress = Pick<InsightStatus, "done" | "failed" | "queued">;

function progressTotals(status: Progress): { finished: number; total: number } {
  const done = Math.max(0, status.done || 0);
  const failed = Math.max(0, status.failed || 0);
  const queued = Math.max(0, status.queued || 0);
  return { finished: done + failed, total: done + failed + queued };
}

/** "N of M analyzed", with failures named so a stalled count is never mistaken for progress. */
export function progressText(status: Progress | null | undefined): string {
  if (!status) return "";
  const { finished, total } = progressTotals(status);
  if (total === 0) return "Nothing queued";
  const failed = Math.max(0, status.failed || 0);
  return `${finished} of ${total} analyzed${failed > 0 ? `, ${failed} failed` : ""}`;
}

/** Bar fill, as a whole percent from 0 to 100. */
export function progressPercent(status: Progress | null | undefined): number {
  if (!status) return 0;
  const { finished, total } = progressTotals(status);
  return total === 0 ? 0 : Math.min(100, Math.round((finished / total) * 100));
}

/** The toast text once a run has ended. */
export function runSummary(status: Pick<InsightStatus, "done" | "failed">): string {
  const done = Math.max(0, status.done || 0);
  const failed = Math.max(0, status.failed || 0);
  if (failed === 0) return `Analyzed ${plural(done, "program")}.`;
  if (done === 0) return `Analysis failed for ${plural(failed, "program")}.`;
  return `Analyzed ${done}, ${failed} failed.`;
}

/** The toast text after asking for an analysis run. */
export function analyzeOutcomeText(result: { started: boolean; queued: number }): string {
  if (result.queued > 0) return `Queued ${plural(result.queued, "program")} for analysis.`;
  if (result.started) return "An analysis is already running.";
  return "No program needs a new analysis. Every program on this board already has a current verdict.";
}

type RankInput = Pick<ProgramBoardResponse, "insights_enabled"> & { rows: ReadonlyArray<{ insight?: unknown }> };

/** The LLM ordering needs a usable model and at least one verdict on the board. */
export function llmRankAvailable(data: RankInput | null | undefined): boolean {
  return !!data && data.insights_enabled === true && data.rows.some((row) => !!row.insight);
}

/** Why the LLM ordering is unavailable, or null when it is available. */
export function llmRankDisabledReason(data: RankInput | null | undefined): string | null {
  if (!data) return "The board is still loading.";
  if (data.insights_enabled !== true) {
    return "LLM insights are off or no LLM profile is usable. Turn them on in the insight settings to rank by LLM priority.";
  }
  if (!data.rows.some((row) => !!row.insight)) {
    return "No program on this board has an LLM verdict yet. Run Analyze with LLM first.";
  }
  return null;
}

/** One line under the controls saying how the current ordering works. */
export function rankDescription(rank: "llm" | "score", days: number): string {
  const lead = `Open programs with assets added in the last ${days} days.`;
  if (rank === "llm") {
    return `${lead} Programs with a current LLM verdict come first, best priority first; the rest follow by HuntScore.`;
  }
  return `${lead} Ordered by HuntScore.`;
}

/** The empty board message. Assets that existed before tracking began never count as new. */
export function emptyBoardMessage(days: number, quality?: Record<string, number>, trackedPrograms?: number): string {
  if (trackedPrograms === 0) {
    return `No program is tracked yet, so there is nothing to rank. Add platform credentials on the Programs page and run a poll.`;
  }
  const dated =
    (quality?.platform ?? 0) + (quality?.observed ?? 0) + (quality?.history ?? 0) + (quality?.history_bound ?? 0);
  const undated = (quality?.launch ?? 0) + (quality?.baseline ?? 0) + (quality?.unknown ?? 0);
  if (dated === 0 && undated > 0) {
    // The honest case: we hold the programs but the platform gave no dates, so "nothing
    // new" is unknowable rather than true. Say which is which.
    return `The platform publishes no per-asset date for these ${undated} assets, so "new" cannot be measured yet. Assets added from now on are dated when they are first seen.`;
  }
  return `No open program has added assets in the last ${days} days. Assets that existed when tracking began are not counted as new.`;
}

/** Compact relative time, in the form the rest of the Programs pages use. */
export function relativeTime(
  iso: string | null | undefined,
  now: number = Date.now(),
  fallback = "no change recorded",
): string {
  if (!iso) return fallback;
  const ms = now - new Date(iso).getTime();
  if (!Number.isFinite(ms)) return fallback;
  const seconds = Math.max(0, Math.floor(ms / 1000));
  if (seconds < 60) return `${seconds}s ago`;
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${hours}h ago`;
  return `${Math.floor(hours / 24)}d ago`;
}

/** "Analyzed 2h ago by model-name"; the model is left out when the record has none. */
export function insightByline(
  insight: Pick<ProgramInsight, "generated_at" | "model">,
  now: number = Date.now(),
): string {
  const age = relativeTime(insight.generated_at, now, "at an unknown time");
  const model = (insight.model ?? "").trim();
  return model ? `Analyzed ${age} by ${model}` : `Analyzed ${age}`;
}

/** Notice text for an outdated verdict, or null when the verdict is current. */
export function staleNote(
  insight: Pick<ProgramInsight, "stale" | "generated_at">,
  now: number = Date.now(),
): string | null {
  if (!insight.stale) return null;
  return `Outdated: generated ${relativeTime(insight.generated_at, now, "at an unknown time")}, and the program changed since.`;
}

export type SeverityTone = "critical" | "high" | "medium" | "low" | "none";

const SEVERITY_TONES = new Map<string, SeverityTone>([
  ["critical", "critical"],
  ["high", "high"],
  ["medium", "medium"],
  ["low", "low"],
]);

/** Maps a platform severity word to the dot color family; unknown values read as no severity. */
export function severityTone(severity: string | null | undefined): SeverityTone {
  return SEVERITY_TONES.get((severity ?? "").trim().toLowerCase()) ?? "none";
}

/**
 * Where an asset's "added" date came from, and how much weight it deserves. One table feeds
 * both the per-asset tooltip (addedSourceNote) and the legend under the board, so the two can
 * never disagree about what "observed" means.
 *
 * The order is the strength of the claim: a date the platform itself reports beats one derived
 * from its version history, which beats our first sighting, which beats a program-launch bound.
 */
export const DATE_SOURCES: readonly { source: string; label: string; note: string }[] = [
  { source: "platform", label: "Platform", note: "Date reported by the platform itself." },
  {
    source: "history",
    label: "Version history",
    note: "Dated from the platform's own change log for that scope entry.",
  },
  {
    source: "history_bound",
    label: "History bound",
    note: "The program's newest change is older than the window, so this entry was added no later than that change.",
  },
  {
    source: "observed",
    label: "First seen",
    note: "First seen by this instance on a later poll, so the real date may be earlier.",
  },
  { source: "launch", label: "Program launch", note: "Dated at the program's launch, so the asset may be newer." },
  { source: "baseline", label: "Baseline", note: "Part of the baseline captured when the program was first indexed." },
  { source: "readded", label: "Re-added", note: "Left the listing and came back; the original date is unknown." },
];

const ADDED_SOURCE_NOTES = new Map<string, string>(DATE_SOURCES.map((entry) => [entry.source, entry.note]));

/** How reliable an asset's added time is, by where it came from. */
export function addedSourceNote(source: string | null | undefined): string {
  return ADDED_SOURCE_NOTES.get((source ?? "").trim().toLowerCase()) ?? "Added date source unknown";
}

/** One line of the provenance legend: the source, what it means and how many scope rows use it. */
export interface DateSourceLegendRow {
  source: string;
  label: string;
  note: string;
  count: number;
}

/**
 * The legend rows, with counts when the board reported a date-quality breakdown. Sources with
 * no rows are dropped (a legend listing seven sources when only two are in use is noise), and an
 * unrecognized source is kept under its raw name rather than hidden: data we cannot explain is
 * exactly what an operator needs to see.
 */
export function dateQualityLegend(quality: Record<string, number> | null | undefined): DateSourceLegendRow[] {
  const counts = quality ?? {};
  const rows: DateSourceLegendRow[] = DATE_SOURCES.map((entry) => ({
    ...entry,
    count: Math.max(0, Math.round(counts[entry.source] ?? 0)),
  }));
  const known = new Set(DATE_SOURCES.map((entry) => entry.source));
  for (const [source, count] of Object.entries(counts)) {
    const key = source.trim().toLowerCase();
    if (!key || known.has(key)) continue;
    rows.push({
      source: key,
      label: key,
      note: "Unrecognized source; treat the date as unverified.",
      count: Math.max(0, Math.round(count || 0)),
    });
  }
  const used = rows.filter((row) => row.count > 0);
  return used.length > 0 ? used : rows.filter((row) => row.source === "platform" || row.source === "observed");
}

/** "N scope entries" for the legend, singular when it is one. */
export function dateSourceCount(count: number): string {
  return plural(Math.max(0, count), "scope entry", "scope entries");
}

/** The footnote under the board: how scores were compared. Numbers only for a single platform. */
export function baselineNote(platform: string, baseline: ProgramBoardResponse["baseline"], days: number): string {
  const intro = "Each program is scored against the median of its own platform.";
  if (!platform || platform === "all") return intro;
  const bounty =
    baseline.median_avg_bounty > 0
      ? `$${Math.round(baseline.median_avg_bounty).toLocaleString("en-US")} average bounty`
      : "no average bounty baseline";
  return `${intro} On this platform the median is ${baseline.median_fresh_scope} new assets in ${days} days and ${bounty}. A median of 0 means too few programs have that figure yet.`;
}
