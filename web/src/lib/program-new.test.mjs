import {
  addedSourceLabel,
  DEFAULT_NEW_SINCE,
  describeNewGroup,
  formatAbsolute,
  formatAge,
  isNewlyAnnounced,
  isWithinDay,
  NEW_ASSETS_BASELINE_NOTE,
  NEW_GROUP_CHIPS,
  NEW_GROUP_LIMIT,
  NEW_SINCE_OPTIONS,
  NEW_SINCE_STORAGE_KEY,
  newAssetsCapNote,
  newAssetsEmptyMessage,
  newAssetsHeadline,
  orderNewAssetGroups,
  parseNewSince,
  plural,
  programNewReason,
  readNewSince,
  SEVERITY_DOT,
  SEVERITY_SHORT,
  SEVERITY_TEXT,
  saveNewSince,
  severityPhrase,
  severityTone,
  summaryItems,
  visibleNewGroups,
} from "./program-new.ts";
import assert from "node:assert/strict";
import test from "node:test";

const NOW = Date.parse("2026-11-19T12:00:00Z");
const HOUR = 60 * 60 * 1000;
const DAY = 24 * HOUR;

function iso(msAgo) {
  return new Date(NOW - msAgo).toISOString();
}

function asset(overrides = {}) {
  return {
    id: 1,
    asset_type: "URL",
    identifier: "app.example.com",
    max_severity: "high",
    eligible_for_bounty: false,
    added_at: iso(HOUR),
    added_source: "observed",
    ...overrides,
  };
}

function group(overrides = {}) {
  return {
    program_id: 1,
    handle: "example",
    name: "Example",
    platform: "hackerone",
    submission_state: "open",
    offers_bounties: true,
    count: 1,
    bounty_count: 0,
    newest_at: iso(HOUR),
    assets: [asset()],
    ...overrides,
  };
}

function memoryStorage(initial = {}) {
  const data = new Map(Object.entries(initial));
  return {
    getItem: (key) => (data.has(key) ? data.get(key) : null),
    setItem: (key, value) => {
      data.set(key, value);
    },
  };
}

test("since options keep a stable order and default to the shortest window", () => {
  assert.deepEqual([...NEW_SINCE_OPTIONS], ["24h", "7d", "30d"]);
  assert.equal(DEFAULT_NEW_SINCE, "24h");
});

test("since parsing accepts only the three windows", () => {
  assert.equal(parseNewSince("24h"), "24h");
  assert.equal(parseNewSince("7d"), "7d");
  assert.equal(parseNewSince("30d"), "30d");
  assert.equal(parseNewSince("90d"), "24h");
  assert.equal(parseNewSince(""), "24h");
  assert.equal(parseNewSince(null), "24h");
  assert.equal(parseNewSince(undefined), "24h");
  assert.equal(parseNewSince(7), "24h");
});

test("since choice survives a reload through storage", () => {
  const storage = memoryStorage();
  assert.equal(readNewSince(storage), "24h");
  saveNewSince(storage, "30d");
  assert.equal(storage.getItem(NEW_SINCE_STORAGE_KEY), "30d");
  assert.equal(readNewSince(storage), "30d");
});

test("a corrupt stored since falls back to the default", () => {
  assert.equal(readNewSince(memoryStorage({ [NEW_SINCE_STORAGE_KEY]: "forever" })), "24h");
});

test("blocked or missing storage never throws", () => {
  const blocked = {
    getItem: () => {
      throw new Error("denied");
    },
    setItem: () => {
      throw new Error("denied");
    },
  };
  assert.equal(readNewSince(blocked), "24h");
  assert.doesNotThrow(() => saveNewSince(blocked, "7d"));
  assert.equal(readNewSince(null), "24h");
  assert.doesNotThrow(() => saveNewSince(undefined, "7d"));
});

test("empty and headline copy is honest about the window and the filter", () => {
  assert.equal(newAssetsEmptyMessage("24h", false), "No new assets in the last 24 hours.");
  assert.equal(newAssetsEmptyMessage("7d", false), "No new assets in the last 7 days.");
  assert.equal(newAssetsEmptyMessage("30d", true), "No new bounty eligible assets in the last 30 days.");
  assert.equal(NEW_ASSETS_BASELINE_NOTE, "Assets that existed when tracking began are not counted as new.");
  assert.equal(newAssetsHeadline(37, 12), "37 new assets in 12 programs");
  assert.equal(newAssetsHeadline(1, 1), "1 new asset in 1 program");
  assert.equal(plural(0, "program"), "0 programs");
});

test("a capped result says so, a complete one stays silent", () => {
  assert.equal(newAssetsCapNote(60, 60), null);
  assert.equal(newAssetsCapNote(12, 9), null);
  assert.equal(newAssetsCapNote(60, 85), "Showing the 60 programs with the newest assets, out of 85.");
});

test("groups order newest first, then by size, then by name", () => {
  const groups = [
    group({ program_id: 1, name: "Old", newest_at: iso(5 * HOUR), count: 9 }),
    group({ program_id: 2, name: "Zeta", newest_at: iso(HOUR), count: 1 }),
    group({ program_id: 3, name: "Alpha", newest_at: iso(HOUR), count: 1 }),
    group({ program_id: 4, name: "Big", newest_at: iso(HOUR), count: 4 }),
  ];
  const snapshot = groups.map((entry) => entry.program_id);
  assert.deepEqual(
    orderNewAssetGroups(groups).map((entry) => entry.program_id),
    [4, 3, 2, 1],
  );
  assert.deepEqual(
    groups.map((entry) => entry.program_id),
    snapshot,
  );
});

test("a missing group list orders to an empty list", () => {
  assert.deepEqual(orderNewAssetGroups(null), []);
  assert.deepEqual(orderNewAssetGroups(undefined), []);
});

test("chips lead with payable, severe and recent assets and cap at six", () => {
  const assets = [
    asset({ id: 1, identifier: "low-paid.example.com", max_severity: "low", eligible_for_bounty: true }),
    asset({ id: 2, identifier: "crit-unpaid.example.com", max_severity: "critical", eligible_for_bounty: false }),
    asset({ id: 3, identifier: "crit-paid.example.com", max_severity: "critical", eligible_for_bounty: true }),
    asset({ id: 4, identifier: "none-unpaid.example.com", max_severity: undefined }),
    asset({ id: 5, identifier: "high-unpaid.example.com", max_severity: "high" }),
    asset({ id: 6, identifier: "med-unpaid.example.com", max_severity: "medium" }),
    asset({ id: 7, identifier: "low-unpaid.example.com", max_severity: "low" }),
    asset({ id: 8, identifier: "high-paid.example.com", max_severity: "high", eligible_for_bounty: true }),
  ];
  const view = describeNewGroup(group({ count: 8, assets }));
  assert.equal(NEW_GROUP_CHIPS, 6);
  assert.deepEqual(
    view.chips.map((chip) => chip.identifier),
    [
      "crit-paid.example.com",
      "high-paid.example.com",
      "low-paid.example.com",
      "crit-unpaid.example.com",
      "high-unpaid.example.com",
      "med-unpaid.example.com",
    ],
  );
  assert.equal(view.more, 2);
});

test("the more count comes from the real add count, not from the listed assets", () => {
  const assets = Array.from({ length: 8 }, (_, index) => asset({ id: index, identifier: `host-${index}.example.com` }));
  const view = describeNewGroup(group({ count: 30, assets }));
  assert.equal(view.chips.length, 6);
  assert.equal(view.more, 24);
});

test("a group that fits its chips has nothing more, and a null asset list is safe", () => {
  assert.equal(describeNewGroup(group({ count: 1, assets: [asset()] })).more, 0);
  const empty = describeNewGroup(group({ count: 3, assets: null }));
  assert.deepEqual(empty.chips, []);
  assert.equal(empty.more, 3);
  assert.equal(describeNewGroup(group({ count: 1, assets: [asset()] }), 0).chips.length, 0);
});

test("within one tier the newer asset comes first", () => {
  const view = describeNewGroup(
    group({
      count: 2,
      assets: [
        asset({ id: 1, identifier: "older.example.com", added_at: iso(5 * HOUR) }),
        asset({ id: 2, identifier: "newer.example.com", added_at: iso(HOUR) }),
      ],
    }),
  );
  assert.deepEqual(
    view.chips.map((chip) => chip.identifier),
    ["newer.example.com", "older.example.com"],
  );
});

test("the group list is capped at twelve until it is expanded", () => {
  const groups = Array.from({ length: 30 }, (_, index) => index);
  assert.equal(NEW_GROUP_LIMIT, 12);
  const collapsed = visibleNewGroups(groups, false);
  assert.equal(collapsed.shown.length, 12);
  assert.equal(collapsed.hidden, 18);
  const expanded = visibleNewGroups(groups, true);
  assert.equal(expanded.shown.length, 30);
  assert.equal(expanded.hidden, 0);
  const small = visibleNewGroups([1, 2, 3], false);
  assert.equal(small.shown.length, 3);
  assert.equal(small.hidden, 0);
  assert.equal(
    visibleNewGroups(
      Array.from({ length: 12 }, (_, index) => index),
      false,
    ).hidden,
    0,
  );
});

test("severity tones reuse the detail page vocabulary and never invent a low", () => {
  assert.equal(severityTone("critical"), "critical");
  assert.equal(severityTone(" High "), "high");
  assert.equal(severityTone("MEDIUM"), "medium");
  assert.equal(severityTone("low"), "low");
  assert.equal(severityTone("none"), "none");
  assert.equal(severityTone(""), "none");
  assert.equal(severityTone(null), "none");
  assert.equal(severityTone(undefined), "none");
  assert.equal(severityTone("catastrophic"), "none");
  for (const tone of ["critical", "high", "medium", "low", "none"]) {
    assert.ok(SEVERITY_DOT[tone], `dot class for ${tone}`);
    assert.ok(SEVERITY_TEXT[tone], `text class for ${tone}`);
  }
  assert.match(SEVERITY_TEXT.critical, /rose/);
  assert.match(SEVERITY_TEXT.high, /orange/);
  assert.match(SEVERITY_TEXT.medium, /amber/);
  assert.match(SEVERITY_TEXT.low, /slate/);
  assert.equal(SEVERITY_SHORT.none, "");
  assert.equal(severityPhrase("high"), "high severity");
  assert.equal(severityPhrase("none"), "no severity listed");
});

test("an asset source reads as plain words", () => {
  assert.equal(addedSourceLabel("observed"), "first seen by this instance");
  assert.equal(addedSourceLabel("platform"), "date from the platform");
  assert.equal(addedSourceLabel("launch"), "dated to the program launch");
  assert.equal(addedSourceLabel("readded"), "left the scope and came back");
  assert.equal(addedSourceLabel("baseline"), "age unknown");
  assert.equal(addedSourceLabel(undefined), "source unknown");
  assert.equal(addedSourceLabel("mystery"), "source unknown");
});

test("ages round down and never go negative", () => {
  assert.equal(formatAge(iso(12 * 1000), NOW), "12s ago");
  assert.equal(formatAge(iso(4 * 60 * 1000 + 30 * 1000), NOW), "4m ago");
  assert.equal(formatAge(iso(3 * HOUR + 59 * 60 * 1000), NOW), "3h ago");
  assert.equal(formatAge(iso(2 * DAY + 5 * HOUR), NOW), "2d ago");
  assert.equal(formatAge(iso(-30 * 1000), NOW), "0s ago");
  assert.equal(formatAge("not a date", NOW), "unknown");
  assert.equal(formatAge(null, NOW), "unknown");
  assert.equal(formatAge(undefined, NOW), "unknown");
});

test("an absolute stamp is n/a when it does not parse", () => {
  assert.equal(formatAbsolute("not a date"), "n/a");
  assert.equal(formatAbsolute(null), "n/a");
  assert.match(formatAbsolute("2026-11-19T12:00:00Z"), /2026/);
});

test("the live threshold is one day with a little clock slack", () => {
  assert.equal(isWithinDay(iso(23 * HOUR), NOW), true);
  assert.equal(isWithinDay(iso(25 * HOUR), NOW), false);
  assert.equal(isWithinDay(iso(-2 * 60 * 1000), NOW), true);
  assert.equal(isWithinDay(iso(-HOUR), NOW), false);
  assert.equal(isWithinDay(null, NOW), false);
});

test("a baseline program is not new just because this instance read it recently", () => {
  const program = { baseline: true, first_seen_at: iso(HOUR), started_accepting_at: null };
  assert.equal(isNewlyAnnounced(program, NOW), false);
  assert.equal(programNewReason(program, NOW), null);
});

test("a program discovered after indexing counts as new for seven days", () => {
  const fresh = { baseline: false, first_seen_at: iso(3 * DAY), started_accepting_at: null };
  assert.equal(isNewlyAnnounced(fresh, NOW), true);
  assert.equal(programNewReason(fresh, NOW), "discovered");
  const stale = { baseline: false, first_seen_at: iso(8 * DAY), started_accepting_at: null };
  assert.equal(isNewlyAnnounced(stale, NOW), false);
});

test("an absent baseline flag is treated as unknown, never as new", () => {
  const program = { first_seen_at: iso(HOUR), started_accepting_at: null };
  assert.equal(isNewlyAnnounced(program, NOW), false);
});

test("a launch inside seven days counts even for a baseline program", () => {
  const launched = { baseline: true, first_seen_at: iso(60 * DAY), started_accepting_at: iso(2 * DAY) };
  assert.equal(isNewlyAnnounced(launched, NOW), true);
  assert.equal(programNewReason(launched, NOW), "launched");
  const longAgo = { baseline: true, first_seen_at: iso(60 * DAY), started_accepting_at: iso(40 * DAY) };
  assert.equal(isNewlyAnnounced(longAgo, NOW), false);
});

test("a launch date in the future is not a launch yet", () => {
  const scheduled = { baseline: false, first_seen_at: iso(60 * DAY), started_accepting_at: iso(-3 * DAY) };
  assert.equal(isNewlyAnnounced(scheduled, NOW), false);
});

test("clock drift of a few minutes does not hide a program found just now", () => {
  const program = { baseline: false, first_seen_at: iso(-2 * 60 * 1000), started_accepting_at: null };
  assert.equal(isNewlyAnnounced(program, NOW), true);
});

test("unparseable dates never produce a new program", () => {
  const program = { baseline: false, first_seen_at: "garbage", started_accepting_at: "also garbage" };
  assert.equal(isNewlyAnnounced(program, NOW), false);
});

function counts(overrides = {}) {
  return {
    total: 0,
    private: 0,
    invites: 0,
    open: 0,
    paused: 0,
    closed: 0,
    new_programs_24h: 0,
    new_programs_7d: 0,
    changed_24h: 0,
    fresh_scope_24h: 0,
    fresh_scope_7d: 0,
    ...overrides,
  };
}

test("the summary strip keeps every metric when everything is zero", () => {
  const items = summaryItems(counts());
  assert.deepEqual(
    items.map((item) => item.label),
    ["Programs", "Open", "New programs / 7d", "New assets / 24h", "Changed / 24h"],
  );
  assert.deepEqual(
    items.map((item) => item.value),
    [0, 0, 0, 0, 0],
  );
  assert.ok(items.every((item) => item.tone === undefined));
  assert.equal(items[2].hint, "0 in 24h");
  assert.equal(items[3].hint, "0 in 7d");
});

test("the summary strip pairs each window with the other one as a hint", () => {
  const items = summaryItems(
    counts({
      total: 247,
      private: 5,
      open: 212,
      paused: 4,
      closed: 31,
      new_programs_24h: 1,
      new_programs_7d: 3,
      changed_24h: 9,
      fresh_scope_24h: 12,
      fresh_scope_7d: 40,
    }),
  );
  const byKey = Object.fromEntries(items.map((item) => [item.key, item]));
  assert.equal(byKey.programs.value, 247);
  assert.equal(byKey.programs.hint, "5 private");
  assert.equal(byKey.open.value, 212);
  assert.equal(byKey.open.hint, "4 paused, 31 closed");
  assert.equal(byKey["new-programs"].value, 3);
  assert.equal(byKey["new-programs"].hint, "1 in 24h");
  assert.equal(byKey["new-programs"].tone, "new");
  assert.equal(byKey["new-assets"].value, 12);
  assert.equal(byKey["new-assets"].hint, "40 in 7d");
  assert.equal(byKey["new-assets"].tone, "new");
  assert.equal(byKey.changed.value, 9);
  assert.equal(byKey.changed.tone, "changed");
});

test("invites only appear when there are some", () => {
  assert.equal(
    summaryItems(counts()).some((item) => item.key === "invites"),
    false,
  );
  const withInvites = summaryItems(counts({ invites: 2 }));
  assert.equal(withInvites.at(-1).key, "invites");
  assert.equal(withInvites.at(-1).value, 2);
});

test("a count the server did not send is n/a, not zero", () => {
  const items = summaryItems({ total: 10 });
  const byKey = Object.fromEntries(items.map((item) => [item.key, item]));
  assert.equal(byKey.programs.value, 10);
  assert.equal(byKey["new-assets"].value, null);
  assert.equal(byKey["new-assets"].hint, undefined);
  assert.equal(byKey["new-assets"].tone, undefined);
});
