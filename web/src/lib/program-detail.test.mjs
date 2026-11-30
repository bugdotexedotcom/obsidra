import {
  addedSourceText,
  bountyAmountOf,
  bountyRowChanges,
  buildRemovedRows,
  classifyScopeEntry,
  dayKey,
  eventFilterOf,
  filterScopeEntries,
  firstSeenHeadline,
  formatBountyAmount,
  formatClock,
  formatMoney,
  formatPercent,
  formatRelative,
  groupEventsByDay,
  isScopeView,
  isSinceWindow,
  listCountLine,
  matchesEventFilter,
  matchesScopeFilter,
  newScopeEntries,
  parseBountyChanged,
  parseScopeBaselined,
  parseScopeChanged,
  parseTextDiff,
  removedScopeInWindow,
  scopeBaselineHeadline,
  scopeKey,
  sinceCutoff,
  sinceLabel,
  sinceToMs,
  withUniqueKeys,
} from "./program-detail.ts";
import assert from "node:assert/strict";
import test from "node:test";

const NOW = Date.parse("2026-11-19T12:00:00Z");
const DAY = 24 * 60 * 60 * 1000;
const ago = (ms) => new Date(NOW - ms).toISOString();

/* ---------------------------------------------------------------- windows */

test("since windows parse to milliseconds", () => {
  assert.equal(sinceToMs("24h"), DAY);
  assert.equal(sinceToMs("7d"), 7 * DAY);
  assert.equal(sinceToMs("30d"), 30 * DAY);
  assert.equal(sinceToMs(" 7D "), 7 * DAY);
});

test("since parsing rejects anything that is not a positive hour or day count", () => {
  for (const bad of ["", "0d", "7w", "d", "-7d", "7", "7 days", "1.5d"]) {
    assert.equal(sinceToMs(bad), null, `"${bad}" must not parse`);
  }
});

test("since cutoff is the window start, and null for an unknown window", () => {
  assert.equal(sinceCutoff("7d", NOW), NOW - 7 * DAY);
  assert.equal(sinceCutoff("24h", NOW), NOW - DAY);
  assert.equal(sinceCutoff("soon", NOW), null);
});

test("since labels read as plain durations", () => {
  assert.equal(sinceLabel("24h"), "24 hours");
  assert.equal(sinceLabel("7d"), "7 days");
  assert.equal(sinceLabel("1d"), "1 day");
  assert.equal(sinceLabel("1h"), "1 hour");
  assert.equal(sinceLabel("2026-11-01T00:00:00Z"), "2026-11-01T00:00:00Z");
});

test("only the three offered windows are valid stored preferences", () => {
  assert.equal(isSinceWindow("24h"), true);
  assert.equal(isSinceWindow("7d"), true);
  assert.equal(isSinceWindow("30d"), true);
  assert.equal(isSinceWindow("14d"), false);
  assert.equal(isSinceWindow(null), false);
  assert.equal(isSinceWindow(7), false);
});

/* -------------------------------------------------------------- freshness */

test("an asset dated by the platform inside the window is new", () => {
  const result = classifyScopeEntry({ added_at: ago(2 * DAY), added_source: "platform" }, "7d", NOW);
  assert.equal(result.labelKey, "new");
  assert.equal(result.isNew, true);
  assert.equal(result.isReadded, false);
  assert.equal(result.source, "platform");
  assert.equal(result.sourceText, "Dated by the platform");
  assert.equal(result.addedAtMs, NOW - 2 * DAY);
});

test("the same add is new or earlier depending on the chosen window", () => {
  const entry = { added_at: ago(8 * DAY), added_source: "observed" };
  assert.equal(classifyScopeEntry(entry, "7d", NOW).labelKey, "earlier");
  assert.equal(classifyScopeEntry(entry, "7d", NOW).isNew, false);
  assert.equal(classifyScopeEntry(entry, "30d", NOW).labelKey, "new");
  assert.equal(classifyScopeEntry(entry, "30d", NOW).isNew, true);
  assert.equal(classifyScopeEntry(entry, "24h", NOW).isNew, false);
});

test("a launch dated asset is new inside the window and says it is a lower bound", () => {
  const result = classifyScopeEntry({ added_at: ago(DAY / 2), added_source: "launch" }, "24h", NOW);
  assert.equal(result.isNew, true);
  assert.equal(result.sourceText, "Since program launch, a lower bound");
});

test("a re-added asset inside the window is new and flagged re-added", () => {
  const result = classifyScopeEntry({ added_at: ago(DAY), added_source: "readded" }, "7d", NOW);
  assert.equal(result.labelKey, "readded");
  assert.equal(result.isNew, true);
  assert.equal(result.isReadded, true);
  assert.equal(result.sourceText, "Re-added after removal");
});

test("a re-add older than the window is an ordinary earlier asset", () => {
  const result = classifyScopeEntry({ added_at: ago(20 * DAY), added_source: "readded" }, "7d", NOW);
  assert.equal(result.labelKey, "earlier");
  assert.equal(result.isNew, false);
  assert.equal(result.isReadded, false);
});

test("baseline assets are never new, whatever else the entry says", () => {
  const nullAge = classifyScopeEntry({ added_at: null, added_source: "baseline" }, "30d", NOW);
  assert.equal(nullAge.labelKey, "before_tracking");
  assert.equal(nullAge.isNew, false);
  assert.equal(nullAge.addedAtMs, null);
  assert.equal(nullAge.sourceText, "Present when tracking began. Its real age is unknown.");

  const contradictory = classifyScopeEntry({ added_at: ago(60 * 1000), added_source: "baseline" }, "24h", NOW);
  assert.equal(contradictory.labelKey, "before_tracking");
  assert.equal(contradictory.isNew, false);
});

test("freshness ignores first_seen_at, which is only when this instance read the entry", () => {
  const entry = { first_seen_at: ago(60 * 1000), added_at: null, added_source: "baseline" };
  assert.equal(classifyScopeEntry(entry, "24h", NOW).isNew, false);
  const undated = { first_seen_at: ago(60 * 1000) };
  assert.equal(classifyScopeEntry(undated, "24h", NOW).labelKey, "before_tracking");
  assert.equal(classifyScopeEntry(undated, "24h", NOW).isNew, false);
});

test("an unreadable add time or an unknown window never produces a new asset", () => {
  assert.equal(classifyScopeEntry({ added_at: "not a date", added_source: "platform" }, "7d", NOW).isNew, false);
  assert.equal(classifyScopeEntry({ added_at: ago(DAY), added_source: "platform" }, "soon", NOW).isNew, false);
});

test("added source text covers every source and a missing one", () => {
  assert.equal(addedSourceText("platform"), "Dated by the platform");
  assert.equal(addedSourceText("observed"), "Detected by this instance");
  assert.equal(addedSourceText("launch"), "Since program launch, a lower bound");
  assert.equal(addedSourceText("readded"), "Re-added after removal");
  assert.equal(addedSourceText("baseline"), "Present when tracking began. Its real age is unknown.");
  assert.equal(addedSourceText(undefined), "Source not recorded");
});

test("new entries are the real adds inside the window, newest first", () => {
  const entries = [
    { id: 1, added_at: ago(3 * DAY), added_source: "platform" },
    { id: 2, added_at: null, added_source: "baseline" },
    { id: 3, added_at: ago(DAY / 2), added_source: "observed" },
    { id: 4, added_at: ago(40 * DAY), added_source: "platform" },
    { id: 5, added_at: ago(2 * DAY), added_source: "readded" },
  ];
  assert.deepEqual(
    newScopeEntries(entries, "7d", NOW).map((entry) => entry.id),
    [3, 5, 1],
  );
  assert.deepEqual(
    newScopeEntries(entries, "24h", NOW).map((entry) => entry.id),
    [3],
  );
});

test("an add exactly at the window start still counts as new", () => {
  const edge = { added_at: ago(7 * DAY), added_source: "platform" };
  assert.equal(classifyScopeEntry(edge, "7d", NOW).isNew, true);
  assert.equal(classifyScopeEntry({ ...edge, added_at: ago(7 * DAY + 1) }, "7d", NOW).isNew, false);
});

test("removed entries are windowed by their removal time, newest first", () => {
  const entries = [
    { id: 1, removed_at: ago(2 * DAY) },
    { id: 2, removed_at: ago(10 * DAY) },
    { id: 3, removed_at: ago(DAY / 4) },
    { id: 4, removed_at: null },
  ];
  assert.deepEqual(
    removedScopeInWindow(entries, "7d", NOW).map((entry) => entry.id),
    [3, 1],
  );
  assert.deepEqual(
    removedScopeInWindow(entries, "30d", NOW).map((entry) => entry.id),
    [3, 1, 2],
  );
  assert.deepEqual(removedScopeInWindow(entries, "nope", NOW), []);
});

const removedEntry = (id, identifier, removedAgo, extra = {}) => ({
  id,
  asset_type: "URL",
  identifier,
  eligible_for_bounty: true,
  eligible_for_submission: true,
  first_seen_at: ago(50 * DAY),
  removed_at: ago(removedAgo),
  ...extra,
});

const diffRemoved = (identifier, atAgo, extra = {}) => ({
  asset_type: "URL",
  identifier,
  eligible_for_bounty: false,
  eligible_for_submission: true,
  at: ago(atAgo),
  ...extra,
});

test("before the diff loads, removed rows come from the 30 day list inside the window", () => {
  const rows = buildRemovedRows(
    null,
    [removedEntry(1, "old.example.com", 10 * DAY), removedEntry(2, "recent.example.com", 2 * DAY)],
    "7d",
    NOW,
  );
  assert.deepEqual(
    rows.map((row) => row.identifier),
    ["recent.example.com"],
  );
  assert.equal(rows[0].key, "2");
  assert.equal(rows[0].removedAt, ago(2 * DAY));
});

test("once the diff loads it decides which assets were removed in the window", () => {
  const rows = buildRemovedRows(
    [diffRemoved("a.example.com", 3 * DAY), diffRemoved("b.example.com", DAY, { eligible_for_bounty: true })],
    [removedEntry(1, "a.example.com", 3 * DAY, { added_at: ago(40 * DAY), added_source: "platform" })],
    "7d",
    NOW,
  );
  assert.deepEqual(
    rows.map((row) => row.identifier),
    ["b.example.com", "a.example.com"],
  );
  const known = rows.find((row) => row.identifier === "a.example.com");
  assert.equal(known.addedAt, ago(40 * DAY));
  assert.equal(known.addedSource, "platform");
  const unknown = rows.find((row) => row.identifier === "b.example.com");
  assert.equal(unknown.addedAt, null);
  assert.equal(unknown.addedSource, undefined);
  assert.equal(unknown.bounty, true);
});

test("a diff with more removals than the capped list still lists every one", () => {
  const many = Array.from({ length: 130 }, (_, index) => diffRemoved(`h${index}.example.com`, DAY + index * 1000));
  const rows = buildRemovedRows(many, [removedEntry(1, "h0.example.com", DAY)], "30d", NOW);
  assert.equal(rows.length, 130);
});

test("a removal prefers the platform timestamp and an unreadable one falls back to the observed time", () => {
  const rows = buildRemovedRows(
    [
      diffRemoved("platform.example.com", DAY, { platform_at: ago(5 * DAY) }),
      diffRemoved("broken.example.com", 2 * DAY, { platform_at: "garbage" }),
    ],
    [],
    "7d",
    NOW,
  );
  assert.equal(rows.find((row) => row.identifier === "platform.example.com").removedAt, ago(5 * DAY));
  assert.equal(rows.find((row) => row.identifier === "broken.example.com").removedAt, ago(2 * DAY));
});

test("repeated items get unique keys and the first keeps its plain key", () => {
  const keyed = withUniqueKeys(["a", "b", "a", "a"], (item) => item);
  assert.deepEqual(
    keyed.map((entry) => entry.key),
    ["a", "b", "a#1", "a#2"],
  );
  assert.deepEqual(
    keyed.map((entry) => entry.item),
    ["a", "b", "a", "a"],
  );
});

test("a diff that repeats a removed asset still yields unique row keys", () => {
  const rows = buildRemovedRows(
    [diffRemoved("dup.example.com", DAY), diffRemoved("dup.example.com", 2 * DAY)],
    [],
    "7d",
    NOW,
  );
  assert.equal(new Set(rows.map((row) => row.key)).size, 2);
});

test("scope keys separate asset type from identifier", () => {
  assert.notEqual(scopeKey("URL", "a.com"), scopeKey("URL a", ".com"));
  assert.equal(scopeKey("URL", "a.com"), scopeKey("URL", "a.com"));
});

/* ----------------------------------------------------- filters and counts */

const SCOPE = [
  { asset_type: "URL", identifier: "api.example.com", max_severity: "critical", eligible_for_bounty: true },
  { asset_type: "URL", identifier: "blog.example.com", max_severity: "low", eligible_for_bounty: false },
  { asset_type: "WILDCARD", identifier: "*.example.org", eligible_for_bounty: true },
  { asset_type: "ANDROID", identifier: "com.example.app", max_severity: "high", eligible_for_bounty: false },
];

test("scope filtering matches identifier, type and severity", () => {
  assert.equal(filterScopeEntries(SCOPE, "", false).length, 4);
  assert.deepEqual(
    filterScopeEntries(SCOPE, "  API ", false).map((entry) => entry.identifier),
    ["api.example.com"],
  );
  assert.deepEqual(
    filterScopeEntries(SCOPE, "wildcard", false).map((entry) => entry.identifier),
    ["*.example.org"],
  );
  assert.deepEqual(
    filterScopeEntries(SCOPE, "high", false).map((entry) => entry.identifier),
    ["com.example.app"],
  );
});

test("bounty only combines with the search", () => {
  assert.deepEqual(
    filterScopeEntries(SCOPE, "", true).map((entry) => entry.identifier),
    ["api.example.com", "*.example.org"],
  );
  assert.deepEqual(
    filterScopeEntries(SCOPE, "example.org", true).map((entry) => entry.identifier),
    ["*.example.org"],
  );
  assert.deepEqual(filterScopeEntries(SCOPE, "blog", true), []);
});

test("any view's rows go through the same search and bounty rules", () => {
  const row = { assetType: "URL", identifier: "Api.Example.com", severity: "High", bounty: false };
  assert.equal(matchesScopeFilter(row, "", false), true);
  assert.equal(matchesScopeFilter(row, " api ", false), true);
  assert.equal(matchesScopeFilter(row, "HIGH", false), true);
  assert.equal(matchesScopeFilter(row, "url", false), true);
  assert.equal(matchesScopeFilter(row, "nope", false), false);
  assert.equal(matchesScopeFilter(row, "", true), false);
  assert.equal(matchesScopeFilter({ ...row, bounty: true, severity: null }, "api", true), true);
});

test("only the four scope views are valid", () => {
  for (const view of ["all", "new", "removed", "changed"]) assert.equal(isScopeView(view), true, view);
  assert.equal(isScopeView("diff"), false);
  assert.equal(isScopeView(undefined), false);
});

test("filtering returns a copy so callers can sort it", () => {
  const out = filterScopeEntries(SCOPE, "", false);
  assert.notEqual(out, SCOPE);
});

test("the count line stays accurate as filters and the row cap change", () => {
  const headline = "10,000 in scope, 2,311 bounty eligible";
  assert.equal(listCountLine({ headline, base: 10000, matched: 10000, shown: 10000 }), headline);
  assert.equal(
    listCountLine({ headline, base: 10000, matched: 10000, shown: 200 }),
    "10,000 in scope, 2,311 bounty eligible, showing 200",
  );
  assert.equal(
    listCountLine({ headline, base: 10000, matched: 1204, shown: 200 }),
    "10,000 in scope, 2,311 bounty eligible, 1,204 match, showing 200",
  );
  assert.equal(
    listCountLine({ headline, base: 10000, matched: 12, shown: 12 }),
    "10,000 in scope, 2,311 bounty eligible, 12 match",
  );
});

/* ------------------------------------------------------------ formatting */

test("relative times scale from seconds to years", () => {
  const at = (seconds) => ago(seconds * 1000);
  assert.equal(formatRelative(at(3), NOW), "just now");
  assert.equal(formatRelative(at(30), NOW), "30s ago");
  assert.equal(formatRelative(at(59 * 60), NOW), "59m ago");
  assert.equal(formatRelative(at(3 * 3600), NOW), "3h ago");
  assert.equal(formatRelative(at(5 * 86400), NOW), "5d ago");
  assert.equal(formatRelative(at(61 * 86400), NOW), "2mo ago");
  assert.equal(formatRelative(at(800 * 86400), NOW), "2y ago");
});

test("relative times tolerate clock skew and missing values", () => {
  assert.equal(formatRelative(new Date(NOW + 60 * 1000).toISOString(), NOW), "just now");
  assert.equal(formatRelative(null, NOW), "never");
  assert.equal(formatRelative(undefined, NOW, "n/a"), "n/a");
  assert.equal(formatRelative("garbage", NOW, "n/a"), "n/a");
});

test("clock times are 24 hour and follow the requested zone", () => {
  assert.equal(formatClock("2026-11-19T09:05:00Z", "UTC"), "09:05");
  assert.equal(formatClock("2026-11-19T09:05:00Z", "Asia/Tokyo"), "18:05");
  assert.equal(formatClock("nope", "UTC"), "n/a");
});

/* ---------------------------------------------------------- day grouping */

const at = (iso) => ({ occurred_at: iso });

test("events group by day with Today and Yesterday labels", () => {
  const groups = groupEventsByDay(
    [
      at("2026-11-19T09:30:00Z"),
      at("2026-11-19T01:00:00Z"),
      at("2026-11-18T23:59:00Z"),
      at("2026-11-14T10:00:00Z"),
      at("2025-12-31T23:00:00Z"),
    ],
    NOW,
    "UTC",
  );
  assert.deepEqual(
    groups.map((group) => [group.key, group.label, group.events.length]),
    [
      ["2026-11-19", "Today", 2],
      ["2026-11-18", "Yesterday", 1],
      ["2026-11-14", "Sat, Nov 14", 1],
      ["2025-12-31", "Wed, Dec 31, 2025", 1],
    ],
  );
});

test("day grouping follows the zone, not the instant", () => {
  const events = [at("2026-11-19T20:00:00Z"), at("2026-11-19T10:00:00Z")];
  const tokyoNow = Date.parse("2026-11-20T01:00:00Z");
  assert.deepEqual(
    groupEventsByDay(events, tokyoNow, "Asia/Tokyo").map((group) => [group.label, group.events.length]),
    [
      ["Today", 1],
      ["Yesterday", 1],
    ],
  );
  assert.deepEqual(
    groupEventsByDay(events, tokyoNow, "UTC").map((group) => [group.label, group.events.length]),
    [["Yesterday", 2]],
  );
});

test("yesterday survives the 25 hour day a DST change leaves behind", () => {
  const zone = "America/Los_Angeles";
  const lateOnLongDay = Date.parse("2026-11-02T07:30:00Z");
  const groups = groupEventsByDay([at("2026-11-01T07:30:00Z"), at("2026-10-31T19:00:00Z")], lateOnLongDay, zone);
  assert.deepEqual(
    groups.map((group) => [group.key, group.label]),
    [
      ["2026-11-01", "Today"],
      ["2026-10-31", "Yesterday"],
    ],
  );
});

test("grouping is consecutive, keeps order, and isolates unreadable times", () => {
  const groups = groupEventsByDay([at("2026-11-19T09:00:00Z"), at("garbage"), at("2026-11-19T08:00:00Z")], NOW, "UTC");
  assert.deepEqual(
    groups.map((group) => [group.label, group.events.length]),
    [
      ["Today", 1],
      ["Date unknown", 1],
      ["Today", 1],
    ],
  );
  assert.deepEqual(groupEventsByDay([], NOW, "UTC"), []);
});

test("a day split by an out of order event keeps unique group ids", () => {
  const groups = groupEventsByDay(
    [at("2026-11-19T09:00:00Z"), at("2026-11-18T09:00:00Z"), at("2026-11-19T08:00:00Z"), at("2026-11-19T07:00:00Z")],
    NOW,
    "UTC",
  );
  assert.deepEqual(
    groups.map((group) => [group.key, group.id, group.events.length]),
    [
      ["2026-11-19", "2026-11-19", 1],
      ["2026-11-18", "2026-11-18", 1],
      ["2026-11-19", "2026-11-19#2", 2],
    ],
  );
  assert.equal(new Set(groups.map((group) => group.id)).size, groups.length);
});

test("day keys use the calendar day of the zone", () => {
  assert.equal(dayKey(Date.parse("2026-11-19T23:30:00Z"), "UTC"), "2026-11-19");
  assert.equal(dayKey(Date.parse("2026-11-19T23:30:00Z"), "Asia/Tokyo"), "2026-11-20");
  assert.equal(dayKey(Date.parse("2026-11-19T02:30:00Z"), "America/Los_Angeles"), "2026-11-18");
});

/* ------------------------------------------------------------ event kinds */

test("event kinds map to the history filter chips", () => {
  assert.equal(eventFilterOf("scope_changed"), "scope");
  assert.equal(eventFilterOf("scope_baselined"), "scope");
  assert.equal(eventFilterOf("policy_changed"), "policy");
  assert.equal(eventFilterOf("bounty_changed"), "bounty");
  for (const kind of ["launched", "paused", "reopened", "first_seen", "invited"]) {
    assert.equal(eventFilterOf(kind), "state", kind);
  }
  assert.equal(eventFilterOf("something_new"), null);
});

test("the All chip matches every kind, other chips only their own", () => {
  assert.equal(matchesEventFilter("something_new", "all"), true);
  assert.equal(matchesEventFilter("something_new", "scope"), false);
  assert.equal(matchesEventFilter("paused", "state"), true);
  assert.equal(matchesEventFilter("paused", "bounty"), false);
  assert.equal(matchesEventFilter("scope_baselined", "scope"), true);
});

/* ------------------------------------------------------- history payloads */

test("a scope payload lists added, re-added, removed and edited assets", () => {
  const parsed = parseScopeChanged({
    added: [{ asset_type: "URL", identifier: "a.example.com", eligible_for_bounty: true, max_severity: "high" }],
    readded: [{ asset_type: "URL", identifier: "b.example.com", eligible_for_bounty: false }],
    removed: [{ asset_type: "URL", identifier: "c.example.com", eligible_for_bounty: false }],
    edited: [
      {
        kind: "scope_edited",
        key: "URL|d.example.com",
        item: { asset_type: "URL", identifier: "d.example.com", eligible_for_bounty: true },
        fields: [{ field: "max severity", from: "high", to: "critical" }, { field: "instruction" }],
      },
    ],
    added_count: 1,
    readded_count: 1,
    removed_count: 1,
    edited_count: 1,
  });
  assert.equal(parsed.added[0].identifier, "a.example.com");
  assert.equal(parsed.added[0].max_severity, "high");
  assert.equal(parsed.readded[0].identifier, "b.example.com");
  assert.equal(parsed.removed[0].identifier, "c.example.com");
  assert.equal(parsed.edited[0].key, "URL|d.example.com");
  assert.deepEqual(parsed.edited[0].fields, [
    { field: "max severity", from: "high", to: "critical" },
    { field: "instruction", from: undefined, to: undefined },
  ]);
  assert.deepEqual(parsed.counts, { added: 1, readded: 1, removed: 1, edited: 1 });
});

test("events recorded before re-adds were tracked still parse", () => {
  const parsed = parseScopeChanged({
    added: [{ asset_type: "URL", identifier: "a.example.com", eligible_for_bounty: true }],
    removed: [],
    edited: [],
    added_count: 1,
    removed_count: 0,
    edited_count: 0,
  });
  assert.deepEqual(parsed.readded, []);
  assert.deepEqual(parsed.counts, { added: 1, readded: 0, removed: 0, edited: 0 });
});

test("payload counts may exceed the listed assets but never undercount them", () => {
  const parsed = parseScopeChanged({
    added: [
      { asset_type: "URL", identifier: "a", eligible_for_bounty: true },
      { asset_type: "URL", identifier: "b", eligible_for_bounty: true },
    ],
    added_count: 250,
    removed: [{ asset_type: "URL", identifier: "x", eligible_for_bounty: false }],
    removed_count: 0,
  });
  assert.equal(parsed.counts.added, 250);
  assert.equal(parsed.counts.removed, 1);
});

test("malformed scope entries are skipped instead of throwing", () => {
  const parsed = parseScopeChanged({
    added: [null, 7, { asset_type: "URL" }, { identifier: "only" }, { asset_type: "URL", identifier: "ok" }],
    edited: [null, { key: "k", item: null, fields: "nope" }],
  });
  assert.equal(parsed.added.length, 1);
  assert.equal(parsed.added[0].eligible_for_bounty, false);
  assert.equal(parsed.edited.length, 1);
  assert.deepEqual(parsed.edited[0].fields, []);
  assert.deepEqual(parseScopeChanged({}).counts, { added: 0, readded: 0, removed: 0, edited: 0 });
});

test("a text diff keeps valid segments and the word counts", () => {
  const parsed = parseTextDiff({
    diff: {
      segments: [
        { op: "equal", text: "Rewards " },
        { op: "insert", text: "doubled" },
        { op: "delete", text: "unchanged" },
        { op: "sideways", text: "ignored" },
        { op: "equal" },
        null,
      ],
      added: 1,
      removed: 1,
    },
  });
  assert.deepEqual(parsed, {
    segments: [
      { op: "equal", text: "Rewards " },
      { op: "insert", text: "doubled" },
      { op: "delete", text: "unchanged" },
    ],
    added: 1,
    removed: 1,
  });
});

test("a text diff falls back to the payload counts and is null without segments", () => {
  const parsed = parseTextDiff({ diff: { segments: [{ op: "insert", text: "x" }] }, added: 4, removed: 2 });
  assert.equal(parsed.added, 4);
  assert.equal(parsed.removed, 2);
  assert.equal(parseTextDiff({ diff: { segments: [] } }), null);
  assert.equal(parseTextDiff({}), null);
  assert.equal(parseTextDiff({ diff: "nope" }), null);
});

test("a scope baseline reads its totals and orders the type chips by size", () => {
  const parsed = parseScopeBaselined({
    total: 34,
    bounty_eligible: 12,
    by_type: { WILDCARD: 4, URL: 20, ANDROID: 4, OTHER: 0 },
  });
  assert.deepEqual(parsed, {
    total: 34,
    bountyEligible: 12,
    byType: [
      { type: "URL", count: 20 },
      { type: "ANDROID", count: 4 },
      { type: "WILDCARD", count: 4 },
    ],
  });
  assert.equal(parseScopeBaselined({ bounty_eligible: 3 }), null);
});

test("the baseline headline counts assets and bounty eligible assets", () => {
  assert.equal(scopeBaselineHeadline(34, 12), "Scope baseline: 34 assets (12 bounty eligible)");
  assert.equal(scopeBaselineHeadline(1, 0), "Scope baseline: 1 asset (0 bounty eligible)");
  assert.equal(scopeBaselineHeadline(1500, 1200), "Scope baseline: 1,500 assets (1,200 bounty eligible)");
});

test("first seen wording separates tracking started from a real discovery", () => {
  const summary = "Program first seen on hackerone";
  assert.equal(firstSeenHeadline({ summary }, { baseline: true }), "Tracking started");
  assert.equal(firstSeenHeadline({ summary }, { baseline: false }), "New program discovered");
  assert.equal(firstSeenHeadline({ summary, baseline: true }, null), "Tracking started");
  assert.equal(firstSeenHeadline({ summary, baseline: false }, {}), "New program discovered");
  assert.equal(firstSeenHeadline({ summary }, { handle: "x" }), summary);
  assert.equal(firstSeenHeadline({ summary, baseline: true }, { baseline: false }), "New program discovered");
});

/* --------------------------------------------------------------- bounties */

test("bounty amounts read ranges, fixed amounts and unlisted rows", () => {
  assert.deepEqual(bountyAmountOf({ severity: "low", range: true, min: 100, max: 500 }), { low: 100, high: 500 });
  assert.deepEqual(bountyAmountOf({ severity: "low", amount: 250 }), { low: 250, high: 250 });
  assert.deepEqual(bountyAmountOf({ severity: "low", range: true, max: 5000 }), { low: 0, high: 5000 });
  assert.equal(bountyAmountOf({ severity: "low", label: "Not listed" }), null);
  assert.equal(bountyAmountOf(undefined), null);
});

test("bounty amounts format with a hyphen, never a dash glyph", () => {
  assert.equal(formatBountyAmount({ severity: "low", range: true, min: 100, max: 500 }, "usd"), "$100 - $500");
  assert.equal(formatBountyAmount({ severity: "low", range: true, max: 5000 }, "usd"), "up to $5,000");
  assert.equal(formatBountyAmount({ severity: "low", amount: 250 }, "usd"), "$250");
  assert.equal(formatBountyAmount({ severity: "low", label: " Varies " }, "usd"), "Varies");
  assert.equal(formatBountyAmount({ severity: "low" }, "usd"), "n/a");
  assert.ok(!/[\u2013\u2014\u2212]/.test(formatBountyAmount({ severity: "x", range: true, min: 1, max: 2 })));
});

test("money honours the table currency and falls back to USD", () => {
  assert.equal(formatMoney(2500, "usd"), "$2,500");
  assert.equal(formatMoney(2500, "EUR"), "\u20ac2,500");
  assert.equal(formatMoney(2500), "$2,500");
  assert.equal(formatMoney(2500, "not a code"), "$2,500");
});

test("percent changes carry a sign and at most one decimal", () => {
  assert.equal(formatPercent(25), "+25%");
  assert.equal(formatPercent(-12.5), "-12.5%");
  assert.equal(formatPercent(33.333), "+33.3%");
  assert.equal(formatPercent(-0.04), "-0%");
});

const BEFORE = {
  currency: "usd",
  rows: [
    { severity: "low", range: true, min: 100, max: 500 },
    { severity: "critical", range: true, min: 2000, max: 5000 },
    { severity: "high", amount: 1000 },
    { severity: "medium", amount: 400 },
  ],
};
const AFTER = {
  currency: "usd",
  rows: [
    { severity: "low", range: true, min: 150, max: 500 },
    { severity: "critical", range: true, min: 2000, max: 6000 },
    { severity: "high", amount: 900 },
    { severity: "medium", amount: 400 },
    { severity: "none", amount: 50 },
  ],
};

test("bounty rows compare critical first with direction, delta and percent", () => {
  const rows = bountyRowChanges(BEFORE, AFTER);
  assert.deepEqual(
    rows.map((row) => row.severity),
    ["critical", "high", "medium", "low", "none"],
  );

  const critical = rows[0];
  assert.equal(critical.direction, "up");
  assert.equal(critical.bound, "upper");
  assert.equal(critical.delta, 1000);
  assert.equal(critical.percent, 20);
  assert.equal(critical.beforeText, "$2,000 - $5,000");
  assert.equal(critical.afterText, "$2,000 - $6,000");
  assert.equal(critical.deltaText, "+$1,000");
  assert.equal(critical.percentText, "+20%");

  const high = rows[1];
  assert.equal(high.direction, "down");
  assert.equal(high.delta, -100);
  assert.equal(high.percent, -10);
  assert.equal(high.deltaText, "-$100");
  assert.equal(high.percentText, "-10%");
});

test("an unchanged payout is marked same and carries no delta text", () => {
  const medium = bountyRowChanges(BEFORE, AFTER)[2];
  assert.equal(medium.direction, "same");
  assert.equal(medium.delta, 0);
  assert.equal(medium.percent, 0);
});

test("a range whose only the floor moved compares the lower end", () => {
  const low = bountyRowChanges(BEFORE, AFTER)[3];
  assert.equal(low.direction, "up");
  assert.equal(low.bound, "lower");
  assert.equal(low.delta, 50);
  assert.equal(low.percent, 50);
});

test("rows that appear or disappear are added or removed, with no percent", () => {
  const rows = bountyRowChanges(BEFORE, AFTER);
  const added = rows[4];
  assert.equal(added.direction, "added");
  assert.equal(added.beforeText, "not listed");
  assert.equal(added.afterText, "$50");
  assert.equal(added.percent, null);
  assert.equal(added.percentText, "");

  const gone = bountyRowChanges(AFTER, BEFORE).find((row) => row.severity === "none");
  assert.equal(gone.direction, "removed");
  assert.equal(gone.afterText, "not listed");
});

test("a payout that gains or loses its amount reads as added or removed", () => {
  const rows = bountyRowChanges(
    {
      rows: [
        { severity: "low", label: "Not listed" },
        { severity: "high", amount: 800 },
      ],
    },
    {
      rows: [
        { severity: "low", amount: 100 },
        { severity: "high", label: "Not listed" },
      ],
    },
  );
  assert.equal(rows.find((row) => row.severity === "low").direction, "added");
  assert.equal(rows.find((row) => row.severity === "high").direction, "removed");
});

test("label only rows compare their text", () => {
  const rows = bountyRowChanges(
    { rows: [{ severity: "low", label: "Varies" }] },
    { rows: [{ severity: "low", label: "Case by case" }] },
  );
  assert.equal(rows[0].direction, "text");
  const same = bountyRowChanges(
    { rows: [{ severity: "low", label: "Varies" }] },
    { rows: [{ severity: "low", label: "Varies" }] },
  );
  assert.equal(same[0].direction, "same");
});

test("a table that had no rows shows every row as added", () => {
  const rows = bountyRowChanges({}, { rows: [{ severity: "high", amount: 500 }] });
  assert.equal(rows.length, 1);
  assert.equal(rows[0].direction, "added");
});

test("without a before table there is nothing to compare", () => {
  assert.equal(bountyRowChanges(undefined, AFTER), null);
  assert.equal(bountyRowChanges(null, AFTER), null);
  assert.equal(bountyRowChanges(BEFORE, undefined), null);
});

test("a bounty payload parses into rows, and old payloads fall back to null", () => {
  const withBefore = parseBountyChanged({
    diff: { segments: [], added: 1, removed: 1 },
    before: { currency: "usd", rows: [{ severity: "high", amount: 1000 }] },
    table: { currency: "usd", rows: [{ severity: "high", amount: 1500 }] },
  });
  assert.equal(withBefore.rows.length, 1);
  assert.equal(withBefore.rows[0].percentText, "+50%");

  const legacy = parseBountyChanged({
    diff: { segments: [], added: 1, removed: 1 },
    table: { currency: "usd", rows: [{ severity: "high", amount: 1500 }] },
  });
  assert.equal(legacy.rows, null);
  assert.equal(parseBountyChanged({}).rows, null);
  assert.equal(parseBountyChanged({ before: "junk", table: 4 }).rows, null);
});
