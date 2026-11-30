import type { NewAsset, NewAssetGroup, Program, ProgramCounts } from "./types";

// first_seen_at is when this instance read a row, not when the row appeared. Asset labels use
// the server's real added_at; a program is new through its launch date, or through first_seen_at
// only when the program is explicitly not a baseline one.

/** Windows the "What's new" panel can look back over. */
export const NEW_SINCE_OPTIONS = ["24h", "7d", "30d"] as const;
export type NewSince = (typeof NEW_SINCE_OPTIONS)[number];

export const DEFAULT_NEW_SINCE: NewSince = "24h";
export const NEW_SINCE_STORAGE_KEY = "obsidra.programs.new.since";

/** Programs the panel asks for. The response says how many more exist, so a cap is never silent. */
export const NEW_GROUPS_FETCH_LIMIT = 60;
/** Groups shown before "Show all". */
export const NEW_GROUP_LIMIT = 12;
/** Asset chips shown per group. */
export const NEW_GROUP_CHIPS = 6;

export const NEW_ASSETS_BASELINE_NOTE = "Assets that existed when tracking began are not counted as new.";

const DAY_MS = 24 * 60 * 60 * 1000;
const NEW_PROGRAM_WINDOW_MS = 7 * DAY_MS;
// Browser and server clocks drift apart, so a stamp a few minutes ahead still counts as just now.
const CLOCK_SKEW_MS = 5 * 60 * 1000;

/** The slice of Storage the helpers use, so tests can pass a plain object. */
export interface StorageLike {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
}

export function isNewSince(value: unknown): value is NewSince {
  return typeof value === "string" && (NEW_SINCE_OPTIONS as readonly string[]).includes(value);
}

export function parseNewSince(raw: unknown): NewSince {
  return isNewSince(raw) ? raw : DEFAULT_NEW_SINCE;
}

export function readNewSince(storage: StorageLike | null | undefined): NewSince {
  if (!storage) return DEFAULT_NEW_SINCE;
  try {
    return parseNewSince(storage.getItem(NEW_SINCE_STORAGE_KEY));
  } catch {
    return DEFAULT_NEW_SINCE;
  }
}

export function saveNewSince(storage: StorageLike | null | undefined, since: NewSince): void {
  if (!storage) return;
  try {
    storage.setItem(NEW_SINCE_STORAGE_KEY, since);
  } catch {
    // Storage can be blocked (private mode, quota); the choice then lasts for this visit only.
  }
}

const SINCE_LABELS: Record<NewSince, string> = { "24h": "24 hours", "7d": "7 days", "30d": "30 days" };

export function newSinceLabel(since: NewSince): string {
  return SINCE_LABELS[since];
}

export function plural(n: number, one: string, many = `${one}s`): string {
  return `${n} ${n === 1 ? one : many}`;
}

export function newAssetsEmptyMessage(since: NewSince, bountyOnly: boolean): string {
  return `No new ${bountyOnly ? "bounty eligible assets" : "assets"} in the last ${newSinceLabel(since)}.`;
}

export function newAssetsHeadline(totalAssets: number, totalPrograms: number): string {
  return `${plural(totalAssets, "new asset")} in ${plural(totalPrograms, "program")}`;
}

/** Null when every program the window has was returned. */
export function newAssetsCapNote(returned: number, totalPrograms: number): string | null {
  if (totalPrograms <= returned) return null;
  return `Showing the ${returned} programs with the newest assets, out of ${totalPrograms}.`;
}

function timeOf(iso: string | null | undefined): number {
  const time = Date.parse(iso ?? "");
  return Number.isFinite(time) ? time : 0;
}

function asList<T>(value: readonly T[] | null | undefined): readonly T[] {
  // Go serializes an empty slice as null, so a list can arrive missing.
  return value ?? [];
}

export type SeverityTone = "critical" | "high" | "medium" | "low" | "none";

const SEVERITY_RANK: Record<SeverityTone, number> = { critical: 4, high: 3, medium: 2, low: 1, none: 0 };

/** Same four tones the program detail page uses; an asset with no listed severity stays neutral. */
export function severityTone(severity?: string | null): SeverityTone {
  const key = (severity ?? "").trim().toLowerCase();
  if (key === "critical" || key === "high" || key === "medium" || key === "low") return key;
  return "none";
}

// Dots are 600 in light mode and 400 in dark so each keeps 3:1 against its card.
export const SEVERITY_DOT: Record<SeverityTone, string> = {
  critical: "bg-rose-600 dark:bg-rose-400",
  high: "bg-orange-600 dark:bg-orange-400",
  medium: "bg-amber-600 dark:bg-amber-400",
  low: "bg-slate-500 dark:bg-slate-400",
  none: "border border-muted-foreground bg-transparent",
};

export const SEVERITY_TEXT: Record<SeverityTone, string> = {
  critical: "text-rose-700 dark:text-rose-400",
  high: "text-orange-700 dark:text-orange-400",
  medium: "text-amber-700 dark:text-amber-400",
  low: "text-slate-700 dark:text-slate-400",
  none: "text-muted-foreground",
};

/** Short label shown beside the dot so severity never depends on hue alone. */
export const SEVERITY_SHORT: Record<SeverityTone, string> = {
  critical: "crit",
  high: "high",
  medium: "med",
  low: "low",
  none: "",
};

export function severityPhrase(tone: SeverityTone): string {
  return tone === "none" ? "no severity listed" : `${tone} severity`;
}

// Hunters scan for payable, high impact assets first, so a capped chip row leads with those.
function byInterest(a: NewAsset, b: NewAsset): number {
  return (
    Number(b.eligible_for_bounty) - Number(a.eligible_for_bounty) ||
    SEVERITY_RANK[severityTone(b.max_severity)] - SEVERITY_RANK[severityTone(a.max_severity)] ||
    timeOf(b.added_at) - timeOf(a.added_at) ||
    a.identifier.localeCompare(b.identifier)
  );
}

/** Newest program first. The API already sorts this way; sorting again keeps the order if it ever changes. */
export function orderNewAssetGroups(groups: readonly NewAssetGroup[] | null | undefined): NewAssetGroup[] {
  return [...asList(groups)].sort(
    (a, b) =>
      timeOf(b.newest_at) - timeOf(a.newest_at) ||
      b.count - a.count ||
      a.name.localeCompare(b.name) ||
      a.program_id - b.program_id,
  );
}

export interface NewGroupView {
  chips: NewAsset[];
  /** Real adds in the window that have no chip. count can exceed the assets the API lists. */
  more: number;
}

export function describeNewGroup(group: NewAssetGroup, maxChips = NEW_GROUP_CHIPS): NewGroupView {
  const chips = [...asList(group.assets)].sort(byInterest).slice(0, Math.max(0, maxChips));
  return { chips, more: Math.max(0, group.count - chips.length) };
}

export function visibleNewGroups<T>(
  groups: readonly T[],
  expanded: boolean,
  limit = NEW_GROUP_LIMIT,
): { shown: T[]; hidden: number } {
  if (expanded || groups.length <= limit) return { shown: [...groups], hidden: 0 };
  return { shown: groups.slice(0, limit), hidden: groups.length - limit };
}

const ADDED_SOURCE_LABELS: Record<string, string> = {
  platform: "date from the platform",
  launch: "dated to the program launch",
  observed: "first seen by this instance",
  readded: "left the scope and came back",
  baseline: "age unknown",
};

export function addedSourceLabel(source?: string | null): string {
  return ADDED_SOURCE_LABELS[source ?? ""] ?? "source unknown";
}

/** Milliseconds since the stamp, or null when it does not parse. */
export function ageMs(iso: string | null | undefined, now: number): number | null {
  const time = Date.parse(iso ?? "");
  return Number.isFinite(time) ? now - time : null;
}

/** Local date and time for tooltips, the same way the rest of the Programs page prints them. */
export function formatAbsolute(iso: string | null | undefined): string {
  const time = Date.parse(iso ?? "");
  return Number.isFinite(time) ? new Date(time).toLocaleString("en-US") : "n/a";
}

export function formatAge(iso: string | null | undefined, now: number): string {
  const age = ageMs(iso, now);
  if (age === null) return "unknown";
  const seconds = Math.max(0, Math.floor(age / 1000));
  if (seconds < 60) return `${seconds}s ago`;
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${hours}h ago`;
  return `${Math.floor(hours / 24)}d ago`;
}

/** True when the stamp is at most a day old, the same live threshold the Last change column uses. */
export function isWithinDay(iso: string | null | undefined, now: number): boolean {
  const age = ageMs(iso, now);
  return age !== null && age >= -CLOCK_SKEW_MS && age <= DAY_MS;
}

function insideNewWindow(iso: string | null | undefined, now: number): boolean {
  const age = ageMs(iso, now);
  return age !== null && age >= -CLOCK_SKEW_MS && age <= NEW_PROGRAM_WINDOW_MS;
}

export type NewProgramReason = "launched" | "discovered";

/**
 * Why a program counts as newly announced, or null. A launch date inside seven days always counts.
 * Discovery by this instance counts only when the program is explicitly not a baseline program: an
 * absent flag is unknown, so it never stands in for proof.
 */
export function programNewReason(
  program: Pick<Program, "baseline" | "first_seen_at" | "started_accepting_at">,
  now: number,
): NewProgramReason | null {
  if (insideNewWindow(program.started_accepting_at, now)) return "launched";
  if (program.baseline === false && insideNewWindow(program.first_seen_at, now)) return "discovered";
  return null;
}

export function isNewlyAnnounced(
  program: Pick<Program, "baseline" | "first_seen_at" | "started_accepting_at">,
  now: number,
): boolean {
  return programNewReason(program, now) !== null;
}

export type SummaryTone = "new" | "changed";

export interface SummaryItem {
  key: string;
  label: string;
  /** Null renders as n/a: a missing number is never shown as zero. */
  value: number | null;
  hint?: string;
  /** Set only above zero, so colour always means something happened. */
  tone?: SummaryTone;
}

function count(value: number | null | undefined): number | null {
  return typeof value === "number" && Number.isFinite(value) && value >= 0 ? value : null;
}

function inWindow(value: number | null, window: string): string | undefined {
  return value === null ? undefined : `${value} in ${window}`;
}

function stateHint(paused: number | null, closed: number | null): string | undefined {
  const parts: string[] = [];
  if (paused !== null && paused > 0) parts.push(`${paused} paused`);
  if (closed !== null && closed > 0) parts.push(`${closed} closed`);
  return parts.length > 0 ? parts.join(", ") : undefined;
}

function toneWhenAbove(value: number | null, tone: SummaryTone): SummaryTone | undefined {
  return value !== null && value > 0 ? tone : undefined;
}

/** Numbers for the summary strip. Zeros stay in the list: 0 new assets is a result, not an absence. */
export function summaryItems(counts: ProgramCounts): SummaryItem[] {
  const privateCount = count(counts.private);
  const newPrograms7d = count(counts.new_programs_7d);
  const newAssets24h = count(counts.fresh_scope_24h);
  const changed24h = count(counts.changed_24h);
  const items: SummaryItem[] = [
    {
      key: "programs",
      label: "Programs",
      value: count(counts.total),
      hint: privateCount !== null && privateCount > 0 ? `${privateCount} private` : undefined,
    },
    {
      key: "open",
      label: "Open",
      value: count(counts.open),
      hint: stateHint(count(counts.paused), count(counts.closed)),
    },
    {
      key: "new-programs",
      label: "New programs / 7d",
      value: newPrograms7d,
      hint: inWindow(count(counts.new_programs_24h), "24h"),
      tone: toneWhenAbove(newPrograms7d, "new"),
    },
    {
      key: "new-assets",
      label: "New assets / 24h",
      value: newAssets24h,
      hint: inWindow(count(counts.fresh_scope_7d), "7d"),
      tone: toneWhenAbove(newAssets24h, "new"),
    },
    { key: "changed", label: "Changed / 24h", value: changed24h, tone: toneWhenAbove(changed24h, "changed") },
  ];
  // HackerOne's hacker API has no invitation feed, so the count is always 0 there.
  // Showing it unconditionally would read as a broken metric.
  const invites = count(counts.invites);
  if (invites !== null && invites > 0) items.push({ key: "invites", label: "Invites", value: invites });
  return items;
}
