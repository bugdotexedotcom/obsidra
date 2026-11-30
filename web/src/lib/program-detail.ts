import type {
  ProgramBountyRow,
  ProgramBountyTable,
  ProgramScopeEntry,
  ProgramScopeFieldChange,
  ProgramScopeLike,
  ProgramTextDiffSegment,
  ScopeAddedSource,
  ScopeDiffEntry,
} from "./types";

// Lib modules only use type imports from each other: the node test runner loads
// them as TypeScript without a bundler, so a value import needs a file extension
// that tsc rejects.

/* ---------------------------------------------------------------- windows */

export const SINCE_WINDOWS = ["24h", "7d", "30d"] as const;
export type SinceWindow = (typeof SINCE_WINDOWS)[number];
export const DEFAULT_SINCE: SinceWindow = "7d";

export const SCOPE_VIEWS = ["all", "new", "removed", "changed"] as const;
export type ScopeView = (typeof SCOPE_VIEWS)[number];

const HOUR_MS = 60 * 60 * 1000;
const DAY_MS = 24 * HOUR_MS;

export function isSinceWindow(value: unknown): value is SinceWindow {
  return typeof value === "string" && (SINCE_WINDOWS as readonly string[]).includes(value);
}

export function isScopeView(value: unknown): value is ScopeView {
  return typeof value === "string" && (SCOPE_VIEWS as readonly string[]).includes(value);
}

function parseSince(since: string): { amount: number; unit: "hour" | "day" } | null {
  const match = /^(\d{1,4})([hd])$/i.exec(since.trim());
  if (!match) return null;
  const amount = Number(match[1]);
  if (amount <= 0) return null;
  return { amount, unit: match[2].toLowerCase() === "h" ? "hour" : "day" };
}

export function sinceToMs(since: string): number | null {
  const parsed = parseSince(since);
  if (!parsed) return null;
  return parsed.amount * (parsed.unit === "hour" ? HOUR_MS : DAY_MS);
}

export function sinceCutoff(since: string, now: number): number | null {
  const ms = sinceToMs(since);
  return ms === null ? null : now - ms;
}

export function sinceLabel(since: string): string {
  const parsed = parseSince(since);
  if (!parsed) return since;
  return `${parsed.amount} ${parsed.unit}${parsed.amount === 1 ? "" : "s"}`;
}

/* ------------------------------------------------------------- formatting */

export function parseTimestamp(iso: string | null | undefined): number | null {
  if (!iso) return null;
  const ms = Date.parse(iso);
  return Number.isFinite(ms) ? ms : null;
}

export function formatCount(value: number): string {
  return value.toLocaleString("en-US");
}

export function pluralize(count: number, singular: string, plural = `${singular}s`): string {
  return count === 1 ? singular : plural;
}

export function formatRelative(iso: string | null | undefined, now: number, fallback = "never"): string {
  const ms = parseTimestamp(iso);
  if (ms === null) return fallback;
  const seconds = Math.floor(Math.max(0, now - ms) / 1000);
  if (seconds < 10) return "just now";
  if (seconds < 60) return `${seconds}s ago`;
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${hours}h ago`;
  const days = Math.floor(hours / 24);
  if (days < 60) return `${days}d ago`;
  const months = Math.floor(days / 30);
  if (months < 24) return `${months}mo ago`;
  return `${Math.floor(days / 365)}y ago`;
}

export function formatAbsolute(iso: string | null | undefined, timeZone?: string): string {
  const ms = parseTimestamp(iso);
  if (ms === null) return "n/a";
  return new Date(ms).toLocaleString("en-US", timeZone ? { timeZone } : undefined);
}

const clockFormatters = new Map<string, Intl.DateTimeFormat>();

/** 24-hour wall clock time, for rows that already sit under a day header. */
export function formatClock(iso: string | null | undefined, timeZone?: string): string {
  const ms = parseTimestamp(iso);
  if (ms === null) return "n/a";
  const id = timeZone ?? "";
  let formatter = clockFormatters.get(id);
  if (!formatter) {
    formatter = new Intl.DateTimeFormat("en-GB", { hour: "2-digit", minute: "2-digit", hourCycle: "h23", timeZone });
    clockFormatters.set(id, formatter);
  }
  return formatter.format(new Date(ms));
}

/* -------------------------------------------------------------- freshness */

/**
 * The display class of one scope entry for a window.
 * - new: really added (platform, launch or observed) inside the window.
 * - readded: left the listing and came back inside the window.
 * - earlier: has a known add time that is older than the window.
 * - before_tracking: existed when tracking began, so its real age is unknown.
 */
export type ScopeFreshnessKey = "new" | "readded" | "earlier" | "before_tracking";

export interface ScopeFreshness {
  labelKey: ScopeFreshnessKey;
  /** Added or re-added inside the window. */
  isNew: boolean;
  isReadded: boolean;
  addedAtMs: number | null;
  source: ScopeAddedSource | null;
  sourceText: string;
}

export const BEFORE_TRACKING_LABEL = "Before tracking";
export const BEFORE_TRACKING_TEXT = "Present when tracking began. Its real age is unknown.";

const ADDED_SOURCE_TEXT: Record<ScopeAddedSource, string> = {
  platform: "Dated by the platform",
  observed: "Detected by this instance",
  launch: "Since program launch, a lower bound",
  readded: "Re-added after removal",
  baseline: BEFORE_TRACKING_TEXT,
};

export function addedSourceText(source: ScopeAddedSource | null | undefined): string {
  if (!source) return "Source not recorded";
  return ADDED_SOURCE_TEXT[source] ?? "Source not recorded";
}

/**
 * Classifies an entry from added_at and added_source only. first_seen_at is when this instance read
 * the entry, so it never decides whether something is new.
 */
export function classifyScopeEntry(
  entry: { added_at?: string | null; added_source?: ScopeAddedSource },
  since: string,
  now: number,
): ScopeFreshness {
  const source = entry.added_source ?? null;
  const addedAtMs = parseTimestamp(entry.added_at);
  if (source === "baseline" || addedAtMs === null) {
    return {
      labelKey: "before_tracking",
      isNew: false,
      isReadded: false,
      addedAtMs: null,
      source,
      sourceText: BEFORE_TRACKING_TEXT,
    };
  }
  const cutoff = sinceCutoff(since, now);
  const inWindow = cutoff !== null && addedAtMs >= cutoff;
  const isReadded = inWindow && source === "readded";
  let labelKey: ScopeFreshnessKey = "earlier";
  if (isReadded) labelKey = "readded";
  else if (inWindow) labelKey = "new";
  return { labelKey, isNew: inWindow, isReadded, addedAtMs, source, sourceText: addedSourceText(source) };
}

export function newScopeEntries<T extends { added_at?: string | null; added_source?: ScopeAddedSource }>(
  entries: readonly T[],
  since: string,
  now: number,
): T[] {
  const scored: { entry: T; at: number }[] = [];
  for (const entry of entries) {
    const freshness = classifyScopeEntry(entry, since, now);
    if (freshness.isNew && freshness.addedAtMs !== null) scored.push({ entry, at: freshness.addedAtMs });
  }
  scored.sort((a, b) => b.at - a.at);
  return scored.map((item) => item.entry);
}

export function removedScopeInWindow<T extends { removed_at?: string | null }>(
  entries: readonly T[],
  since: string,
  now: number,
): T[] {
  const cutoff = sinceCutoff(since, now);
  if (cutoff === null) return [];
  const scored: { entry: T; at: number }[] = [];
  for (const entry of entries) {
    const at = parseTimestamp(entry.removed_at);
    if (at !== null && at >= cutoff) scored.push({ entry, at });
  }
  scored.sort((a, b) => b.at - a.at);
  return scored.map((item) => item.entry);
}

export function scopeKey(assetType: string, identifier: string): string {
  return `${assetType}\u0000${identifier}`;
}

/** React keys for a list that may repeat an item: the second occurrence gets a suffix instead of a clash. */
export function withUniqueKeys<T>(items: readonly T[], keyOf: (item: T) => string): { key: string; item: T }[] {
  const seen = new Map<string, number>();
  return items.map((item) => {
    const base = keyOf(item);
    const count = seen.get(base) ?? 0;
    seen.set(base, count + 1);
    return { key: count === 0 ? base : `${base}#${count}`, item };
  });
}

export interface RemovedRow {
  key: string;
  assetType: string;
  identifier: string;
  maxSeverity?: string;
  bounty: boolean;
  submission: boolean;
  removedAt: string;
  addedAt: string | null;
  addedSource: ScopeAddedSource | undefined;
}

function sortByRemovedDesc(rows: RemovedRow[]): RemovedRow[] {
  const at = (row: RemovedRow) => parseTimestamp(row.removedAt) ?? 0;
  return rows.sort((a, b) => at(b) - at(a));
}

/**
 * The window diff is the authority for removals: it is net, uncapped, and its count matches the
 * strip. The 30 day removed list is capped at 100 and not net, so it is only the fallback when there
 * is no diff, and otherwise supplies what the diff does not carry (add time and source).
 */
export function buildRemovedRows(
  diffRemoved: readonly ScopeDiffEntry[] | null,
  removedScope: readonly ProgramScopeEntry[],
  since: string,
  now: number,
): RemovedRow[] {
  if (!diffRemoved) {
    return removedScopeInWindow(removedScope, since, now).map((entry) => ({
      key: String(entry.id),
      assetType: entry.asset_type,
      identifier: entry.identifier,
      maxSeverity: entry.max_severity,
      bounty: entry.eligible_for_bounty,
      submission: entry.eligible_for_submission,
      removedAt: entry.removed_at ?? "",
      addedAt: entry.added_at ?? null,
      addedSource: entry.added_source,
    }));
  }
  const known = new Map<string, ProgramScopeEntry>();
  for (const entry of removedScope) known.set(scopeKey(entry.asset_type, entry.identifier), entry);
  return sortByRemovedDesc(
    withUniqueKeys(diffRemoved, (entry) => scopeKey(entry.asset_type, entry.identifier)).map(({ key, item: entry }) => {
      const match = known.get(scopeKey(entry.asset_type, entry.identifier));
      const platformAt = parseTimestamp(entry.platform_at) === null ? undefined : entry.platform_at;
      return {
        key,
        assetType: entry.asset_type,
        identifier: entry.identifier,
        maxSeverity: entry.max_severity ?? match?.max_severity,
        bounty: entry.eligible_for_bounty,
        submission: entry.eligible_for_submission,
        removedAt: platformAt ?? entry.at,
        addedAt: match?.added_at ?? null,
        addedSource: match?.added_source,
      };
    }),
  );
}

export function matchesScopeFilter(
  row: { assetType: string; identifier: string; severity?: string | null; bounty: boolean },
  search: string,
  bountyOnly: boolean,
): boolean {
  if (bountyOnly && !row.bounty) return false;
  const needle = search.trim().toLowerCase();
  if (!needle) return true;
  return (
    row.identifier.toLowerCase().includes(needle) ||
    row.assetType.toLowerCase().includes(needle) ||
    (row.severity ?? "").toLowerCase().includes(needle)
  );
}

export function filterScopeEntries<
  T extends { asset_type: string; identifier: string; max_severity?: string | null; eligible_for_bounty: boolean },
>(entries: readonly T[], search: string, bountyOnly: boolean): T[] {
  if (!search.trim() && !bountyOnly) return entries.slice();
  return entries.filter((entry) =>
    matchesScopeFilter(
      {
        assetType: entry.asset_type,
        identifier: entry.identifier,
        severity: entry.max_severity,
        bounty: entry.eligible_for_bounty,
      },
      search,
      bountyOnly,
    ),
  );
}

export function listCountLine(input: { headline: string; base: number; matched: number; shown: number }): string {
  let line = input.headline;
  if (input.matched !== input.base) line += `, ${formatCount(input.matched)} match`;
  if (input.shown < input.matched) line += `, showing ${formatCount(input.shown)}`;
  return line;
}

/* ---------------------------------------------------------- day grouping */

export interface DayGroup<T> {
  key: string;
  /** Unique across the list even when events with out of order times split one day into two groups. */
  id: string;
  label: string;
  events: T[];
}

const dayKeyFormatters = new Map<string, Intl.DateTimeFormat>();
const dayLabelFormat = new Intl.DateTimeFormat("en-US", {
  timeZone: "UTC",
  weekday: "short",
  month: "short",
  day: "numeric",
});
const dayLabelFormatWithYear = new Intl.DateTimeFormat("en-US", {
  timeZone: "UTC",
  weekday: "short",
  month: "short",
  day: "numeric",
  year: "numeric",
});

/** Calendar day (YYYY-MM-DD) of an instant in the given IANA zone, or the viewer's zone when omitted. */
export function dayKey(ms: number, timeZone?: string): string {
  const id = timeZone ?? "";
  let formatter = dayKeyFormatters.get(id);
  if (!formatter) {
    formatter = new Intl.DateTimeFormat("en-CA", { timeZone, year: "numeric", month: "2-digit", day: "2-digit" });
    dayKeyFormatters.set(id, formatter);
  }
  const parts = formatter.formatToParts(new Date(ms));
  const pick = (type: string) => parts.find((part) => part.type === type)?.value ?? "";
  return `${pick("year")}-${pick("month")}-${pick("day")}`;
}

function dayKeyToUtc(key: string): Date {
  const [year, month, day] = key.split("-").map(Number);
  return new Date(Date.UTC(year, month - 1, day));
}

// Yesterday is calendar arithmetic on the day key. Subtracting 24 hours lands on
// the same date on the 25 hour day a DST change leaves behind.
function shiftDayKey(key: string, days: number): string {
  const date = dayKeyToUtc(key);
  date.setUTCDate(date.getUTCDate() + days);
  return date.toISOString().slice(0, 10);
}

function dayLabel(key: string, todayKey: string): string {
  if (key === todayKey) return "Today";
  if (key === shiftDayKey(todayKey, -1)) return "Yesterday";
  const format = key.slice(0, 4) === todayKey.slice(0, 4) ? dayLabelFormat : dayLabelFormatWithYear;
  return format.format(dayKeyToUtc(key));
}

const UNKNOWN_DAY = "unknown";

// `now` is injected so the Today and Yesterday labels are deterministic.
export function groupEventsByDay<T extends { occurred_at: string }>(
  events: readonly T[],
  now: number,
  timeZone?: string,
): DayGroup<T>[] {
  const todayKey = dayKey(now, timeZone);
  const groups: DayGroup<T>[] = [];
  const seen = new Map<string, number>();
  for (const event of events) {
    const ms = parseTimestamp(event.occurred_at);
    const key = ms === null ? UNKNOWN_DAY : dayKey(ms, timeZone);
    const last = groups.at(-1);
    if (last && last.key === key) {
      last.events.push(event);
      continue;
    }
    const occurrence = (seen.get(key) ?? 0) + 1;
    seen.set(key, occurrence);
    groups.push({
      key,
      id: occurrence === 1 ? key : `${key}#${occurrence}`,
      label: key === UNKNOWN_DAY ? "Date unknown" : dayLabel(key, todayKey),
      events: [event],
    });
  }
  return groups;
}

/* ------------------------------------------------------------ event kinds */

export const EVENT_FILTERS = ["all", "scope", "policy", "bounty", "state"] as const;
export type EventFilter = (typeof EVENT_FILTERS)[number];

export const EVENT_FILTER_LABELS: Record<EventFilter, string> = {
  all: "All",
  scope: "Scope",
  policy: "Policy",
  bounty: "Bounty",
  state: "State",
};

/** The chip an event kind belongs to. Unknown kinds belong to no chip and show under All only. */
export function eventFilterOf(kind: string): Exclude<EventFilter, "all"> | null {
  switch (kind) {
    case "scope_changed":
    case "scope_baselined":
      return "scope";
    case "policy_changed":
      return "policy";
    case "bounty_changed":
      return "bounty";
    case "launched":
    case "paused":
    case "reopened":
    case "first_seen":
    case "invited":
      return "state";
    default:
      return null;
  }
}

export function matchesEventFilter(kind: string, filter: EventFilter): boolean {
  return filter === "all" || eventFilterOf(kind) === filter;
}

/* ------------------------------------------------------- payload parsing */

export function asRecord(value: unknown): Record<string, unknown> | null {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return null;
  return value as Record<string, unknown>;
}

export function asString(value: unknown): string | null {
  return typeof value === "string" ? value : null;
}

export function asNumber(value: unknown): number | null {
  return typeof value === "number" && Number.isFinite(value) ? value : null;
}

export function toScopeLike(value: unknown): ProgramScopeLike | null {
  const record = asRecord(value);
  if (!record) return null;
  const assetType = asString(record.asset_type);
  const identifier = asString(record.identifier);
  if (!assetType || !identifier) return null;
  return {
    asset_type: assetType,
    identifier,
    eligible_for_bounty: record.eligible_for_bounty === true,
    max_severity: asString(record.max_severity) ?? undefined,
  };
}

function toScopeList(value: unknown): ProgramScopeLike[] {
  if (!Array.isArray(value)) return [];
  const out: ProgramScopeLike[] = [];
  for (const raw of value) {
    const entry = toScopeLike(raw);
    if (entry) out.push(entry);
  }
  return out;
}

export interface ParsedTextDiff {
  segments: ProgramTextDiffSegment[];
  added: number;
  removed: number;
}

export function parseTextDiff(payload: Record<string, unknown>): ParsedTextDiff | null {
  const diff = asRecord(payload.diff);
  if (!diff || !Array.isArray(diff.segments)) return null;
  const segments: ProgramTextDiffSegment[] = [];
  for (const raw of diff.segments) {
    const record = asRecord(raw);
    const op = record?.op;
    const text = record ? asString(record.text) : null;
    if (text === null || (op !== "equal" && op !== "insert" && op !== "delete")) continue;
    segments.push({ op, text });
  }
  if (segments.length === 0) return null;
  return {
    segments,
    added: asNumber(diff.added) ?? asNumber(payload.added) ?? 0,
    removed: asNumber(diff.removed) ?? asNumber(payload.removed) ?? 0,
  };
}

export interface ParsedScopeEdit {
  key: string;
  item: ProgramScopeLike | null;
  fields: ProgramScopeFieldChange[];
}

export interface ParsedScopeChange {
  added: ProgramScopeLike[];
  readded: ProgramScopeLike[];
  removed: ProgramScopeLike[];
  edited: ParsedScopeEdit[];
  /** From the payload counts, never below the number of entries actually listed. */
  counts: { added: number; readded: number; removed: number; edited: number };
}

function toFieldChanges(value: unknown): ProgramScopeFieldChange[] {
  if (!Array.isArray(value)) return [];
  const out: ProgramScopeFieldChange[] = [];
  for (const raw of value) {
    const record = asRecord(raw);
    const field = record ? asString(record.field) : null;
    if (!record || !field) continue;
    out.push({ field, from: asString(record.from) ?? undefined, to: asString(record.to) ?? undefined });
  }
  return out;
}

function toEditList(value: unknown): ParsedScopeEdit[] {
  if (!Array.isArray(value)) return [];
  const out: ParsedScopeEdit[] = [];
  for (const raw of value) {
    const record = asRecord(raw);
    if (!record) continue;
    const item = toScopeLike(record.item);
    const key = asString(record.key) ?? (item ? scopeKey(item.asset_type, item.identifier) : `edit-${out.length}`);
    out.push({ key, item, fields: toFieldChanges(record.fields) });
  }
  return out;
}

// Events recorded before re-adds were tracked carry no readded list.
export function parseScopeChanged(payload: Record<string, unknown>): ParsedScopeChange {
  const added = toScopeList(payload.added);
  const readded = toScopeList(payload.readded);
  const removed = toScopeList(payload.removed);
  const edited = toEditList(payload.edited);
  return {
    added,
    readded,
    removed,
    edited,
    counts: {
      added: Math.max(asNumber(payload.added_count) ?? 0, added.length),
      readded: Math.max(asNumber(payload.readded_count) ?? 0, readded.length),
      removed: Math.max(asNumber(payload.removed_count) ?? 0, removed.length),
      edited: Math.max(asNumber(payload.edited_count) ?? 0, edited.length),
    },
  };
}

export interface ParsedScopeBaseline {
  total: number;
  bountyEligible: number;
  byType: { type: string; count: number }[];
}

export function parseScopeBaselined(payload: Record<string, unknown>): ParsedScopeBaseline | null {
  const total = asNumber(payload.total);
  if (total === null) return null;
  const byType: { type: string; count: number }[] = [];
  const raw = asRecord(payload.by_type);
  if (raw) {
    for (const [type, count] of Object.entries(raw)) {
      const n = asNumber(count);
      if (n !== null && n > 0) byType.push({ type, count: n });
    }
  }
  byType.sort((a, b) => b.count - a.count || a.type.localeCompare(b.type));
  return { total, bountyEligible: asNumber(payload.bounty_eligible) ?? 0, byType };
}

export function scopeBaselineHeadline(total: number, bountyEligible: number): string {
  return `Scope baseline: ${formatCount(total)} ${pluralize(total, "asset")} (${formatCount(bountyEligible)} bounty eligible)`;
}

/**
 * Wording for a first_seen event. A baseline event means tracking started on a program that was
 * already listed; otherwise the program really appeared. Older events carry no flag, so they keep
 * the summary the server wrote.
 */
export function firstSeenHeadline(
  event: { baseline?: boolean; summary: string },
  payload: Record<string, unknown> | null,
): string {
  const flag = typeof payload?.baseline === "boolean" ? payload.baseline : event.baseline;
  if (flag === true) return "Tracking started";
  if (flag === false) return "New program discovered";
  return event.summary;
}

/* --------------------------------------------------------------- bounties */

export interface BountyAmount {
  low: number;
  high: number;
}

export type BountyDirection = "up" | "down" | "same" | "added" | "removed" | "text";

export interface BountyRowChange {
  severity: string;
  before: BountyAmount | null;
  after: BountyAmount | null;
  beforeText: string;
  afterText: string;
  direction: BountyDirection;
  /** The upper end of a range is compared first; the lower end only when the upper end did not move. */
  bound: "upper" | "lower";
  delta: number | null;
  percent: number | null;
  deltaText: string;
  percentText: string;
}

// A table that names no currency is formatted as USD, like every other payout on the page.
const DEFAULT_CURRENCY = "USD";
const SEVERITY_ORDER = ["critical", "high", "medium", "low", "none"];
const moneyFormatters = new Map<string, Intl.NumberFormat>();

function finiteNumber(value: unknown): number | null {
  return typeof value === "number" && Number.isFinite(value) ? value : null;
}

export function formatMoney(value: number, currency?: string | null): string {
  const code = currency && /^[A-Za-z]{3}$/.test(currency) ? currency.toUpperCase() : DEFAULT_CURRENCY;
  let formatter = moneyFormatters.get(code);
  if (!formatter) {
    formatter = new Intl.NumberFormat("en-US", { style: "currency", currency: code, maximumFractionDigits: 0 });
    moneyFormatters.set(code, formatter);
  }
  return formatter.format(value);
}

// The backend omits a zero min, so a range with no lower end is "up to" its max.
export function bountyAmountOf(row: ProgramBountyRow | undefined): BountyAmount | null {
  if (!row) return null;
  const min = finiteNumber(row.min);
  const max = finiteNumber(row.max);
  const amount = finiteNumber(row.amount);
  if (row.range && ((max ?? 0) > 0 || (min ?? 0) > 0)) {
    const low = Math.max(0, min ?? 0);
    return { low, high: Math.max(low, max ?? low) };
  }
  if (amount !== null && amount > 0) return { low: amount, high: amount };
  return null;
}

// Ranges use a spaced hyphen, never a dash glyph.
export function formatBountyAmount(row: ProgramBountyRow | undefined, currency?: string | null): string {
  const amount = bountyAmountOf(row);
  if (!amount) return row?.label?.trim() || "n/a";
  if (amount.low === amount.high) return formatMoney(amount.high, currency);
  if (amount.low === 0) return `up to ${formatMoney(amount.high, currency)}`;
  return `${formatMoney(amount.low, currency)} - ${formatMoney(amount.high, currency)}`;
}

export function formatPercent(percent: number): string {
  const rounded = Math.round(Math.abs(percent) * 10) / 10;
  return `${percent < 0 ? "-" : "+"}${rounded}%`;
}

function formatSignedMoney(delta: number, currency?: string | null): string {
  return `${delta < 0 ? "-" : "+"}${formatMoney(Math.abs(delta), currency)}`;
}

function severityKey(severity: string): string {
  return severity.trim().toLowerCase();
}

function compareBounty(
  beforeRow: ProgramBountyRow | undefined,
  afterRow: ProgramBountyRow | undefined,
  before: BountyAmount | null,
  after: BountyAmount | null,
  beforeText: string,
  afterText: string,
): Pick<BountyRowChange, "direction" | "bound" | "delta" | "percent"> {
  if (!beforeRow && afterRow) return { direction: "added", bound: "upper", delta: null, percent: null };
  if (beforeRow && !afterRow) return { direction: "removed", bound: "upper", delta: null, percent: null };
  if (!before && after) return { direction: "added", bound: "upper", delta: null, percent: null };
  if (before && !after) return { direction: "removed", bound: "upper", delta: null, percent: null };
  if (!before || !after) {
    return { direction: beforeText === afterText ? "same" : "text", bound: "upper", delta: null, percent: null };
  }
  let from = before.high;
  let to = after.high;
  let bound: "upper" | "lower" = "upper";
  if (from === to && before.low !== after.low) {
    from = before.low;
    to = after.low;
    bound = "lower";
  }
  const delta = to - from;
  const percent = from > 0 ? (delta / from) * 100 : null;
  let direction: BountyDirection = "same";
  if (delta > 0) direction = "up";
  else if (delta < 0) direction = "down";
  return { direction, bound, delta, percent };
}

/**
 * Row by row comparison of two bounty tables, critical first. Returns null when either side is
 * missing, which is the case for events recorded before the table before was stored; the caller then
 * falls back to the text diff.
 */
export function bountyRowChanges(
  before: ProgramBountyTable | null | undefined,
  after: ProgramBountyTable | null | undefined,
): BountyRowChange[] | null {
  if (!before || !after) return null;
  const currency = after.currency ?? before.currency;
  const beforeRows = new Map<string, ProgramBountyRow>();
  for (const row of before.rows ?? []) beforeRows.set(severityKey(row.severity), row);
  const afterRows = new Map<string, ProgramBountyRow>();
  for (const row of after.rows ?? []) afterRows.set(severityKey(row.severity), row);

  const keys = [...afterRows.keys()];
  for (const key of beforeRows.keys()) if (!afterRows.has(key)) keys.push(key);
  const rank = (key: string) => {
    const index = SEVERITY_ORDER.indexOf(key);
    return index === -1 ? SEVERITY_ORDER.length : index;
  };
  keys.sort((a, b) => rank(a) - rank(b));

  return keys.map((key) => {
    const beforeRow = beforeRows.get(key);
    const afterRow = afterRows.get(key);
    const beforeAmount = bountyAmountOf(beforeRow);
    const afterAmount = bountyAmountOf(afterRow);
    const beforeText = beforeRow ? formatBountyAmount(beforeRow, currency) : "not listed";
    const afterText = afterRow ? formatBountyAmount(afterRow, currency) : "not listed";
    const result = compareBounty(beforeRow, afterRow, beforeAmount, afterAmount, beforeText, afterText);
    return {
      severity: (afterRow?.severity ?? beforeRow?.severity ?? key).trim() || "unspecified",
      before: beforeAmount,
      after: afterAmount,
      beforeText,
      afterText,
      ...result,
      deltaText: result.delta === null ? "" : formatSignedMoney(result.delta, currency),
      percentText: result.percent === null ? "" : formatPercent(result.percent),
    };
  });
}

function asBountyTable(value: unknown): ProgramBountyTable | null {
  const record = asRecord(value);
  if (!record) return null;
  const rows: ProgramBountyRow[] = [];
  if (Array.isArray(record.rows)) {
    for (const raw of record.rows) {
      const row = asRecord(raw);
      const severity = row ? asString(row.severity) : null;
      if (!row || severity === null) continue;
      rows.push({
        severity,
        range: row.range === true,
        min: asNumber(row.min) ?? undefined,
        max: asNumber(row.max) ?? undefined,
        amount: asNumber(row.amount) ?? undefined,
        label: asString(row.label) ?? undefined,
      });
    }
  }
  return { currency: asString(record.currency) ?? undefined, use_range: record.use_range === true, rows };
}

export interface ParsedBountyChange {
  /** Null for old events without a stored before table. */
  rows: BountyRowChange[] | null;
}

export function parseBountyChanged(payload: Record<string, unknown>): ParsedBountyChange {
  return { rows: bountyRowChanges(asBountyTable(payload.before), asBountyTable(payload.table)) };
}
