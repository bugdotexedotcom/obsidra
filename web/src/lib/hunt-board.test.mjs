import {
  addedSourceNote,
  analyzeOutcomeText,
  baselineNote,
  dateQualityLegend,
  dateSourceCount,
  emptyBoardMessage,
  ensureSentence,
  insightByline,
  interestLabel,
  interestRank,
  llmRankAvailable,
  llmRankDisabledReason,
  plural,
  progressPercent,
  progressText,
  rankDescription,
  relativeTime,
  runSummary,
  severityTone,
  sortAssetsByInterest,
  staleNote,
  verdictMeta,
} from "./hunt-board.ts";
import assert from "node:assert/strict";
import test from "node:test";

const EM_DASH = "\u2014";
const EN_DASH = "\u2013";

const NOW = Date.parse("2026-11-19T12:00:00Z");
const ago = (ms) => new Date(NOW - ms).toISOString();
const SECOND = 1000;
const MINUTE = 60 * SECOND;
const HOUR = 60 * MINUTE;
const DAY = 24 * HOUR;

test("every verdict maps to a label and a tone, and the label always exists", () => {
  assert.deepEqual(verdictMeta("hunt_now"), { label: "Hunt now", tone: "emerald" });
  assert.deepEqual(verdictMeta("worth_a_look"), { label: "Worth a look", tone: "cyan" });
  assert.deepEqual(verdictMeta("low"), { label: "Low", tone: "slate" });
  assert.deepEqual(verdictMeta("skip"), { label: "Skip", tone: "muted" });
});

test("verdict lookup tolerates case and padding", () => {
  assert.equal(verdictMeta("  HUNT_NOW ").label, "Hunt now");
});

test("an unknown, empty or missing verdict reads as muted with a readable label", () => {
  assert.deepEqual(verdictMeta("under_review"), { label: "Under review", tone: "muted" });
  assert.deepEqual(verdictMeta(""), { label: "Unrated", tone: "muted" });
  assert.deepEqual(verdictMeta(null), { label: "Unrated", tone: "muted" });
  assert.deepEqual(verdictMeta(undefined), { label: "Unrated", tone: "muted" });
});

test("a verdict string never resolves to an inherited object property", () => {
  for (const hostile of ["constructor", "__proto__", "toString", "hasOwnProperty"]) {
    const meta = verdictMeta(hostile);
    assert.equal(meta.tone, "muted", hostile);
    assert.equal(typeof meta.label, "string", hostile);
  }
});

test("interest ranks high before medium before low and unknown last", () => {
  assert.equal(interestRank("high"), 0);
  assert.equal(interestRank("medium"), 1);
  assert.equal(interestRank("low"), 2);
  assert.equal(interestRank("critical"), 3);
  assert.equal(interestRank(""), 3);
  assert.equal(interestRank(null), 3);
  assert.equal(interestRank(" HIGH "), 0);
});

test("assets sort by interest, keep the model's order within a level, and the input is untouched", () => {
  const input = [
    { identifier: "a", interest: "low" },
    { identifier: "b", interest: "high" },
    { identifier: "c", interest: "medium" },
    { identifier: "d", interest: "high" },
    { identifier: "e", interest: "weird" },
    { identifier: "f", interest: "low" },
  ];
  const snapshot = structuredClone(input);
  const sorted = sortAssetsByInterest(input);
  assert.deepEqual(
    sorted.map((a) => a.identifier),
    ["b", "d", "c", "a", "f", "e"],
  );
  assert.deepEqual(input, snapshot);
  assert.notEqual(sorted, input);
  assert.deepEqual(sortAssetsByInterest([]), []);
});

test("interest labels are spoken, with a fallback for unrated assets", () => {
  assert.equal(interestLabel("high"), "high interest");
  assert.equal(interestLabel("Medium"), "medium interest");
  assert.equal(interestLabel("nonsense"), "interest not rated");
  assert.equal(interestLabel(undefined), "interest not rated");
});

test("a server message is closed with a period only when it has none", () => {
  assert.equal(ensureSentence("The model returned an unusable answer"), "The model returned an unusable answer.");
  assert.equal(ensureSentence("Already closed."), "Already closed.");
  assert.equal(ensureSentence("Really?"), "Really?");
  assert.equal(ensureSentence("  padded  "), "padded.");
  assert.equal(ensureSentence(""), "");
  assert.equal(ensureSentence(null), "");
  assert.equal(ensureSentence(undefined), "");
});

test("plural picks the form by count", () => {
  assert.equal(plural(1, "program"), "1 program");
  assert.equal(plural(0, "program"), "0 programs");
  assert.equal(plural(12, "program"), "12 programs");
  assert.equal(plural(2, "entry", "entries"), "2 entries");
});

test("progress reads as N of M analyzed and names failures", () => {
  assert.equal(progressText({ done: 3, failed: 0, queued: 9 }), "3 of 12 analyzed");
  assert.equal(progressText({ done: 5, failed: 2, queued: 5 }), "7 of 12 analyzed, 2 failed");
  assert.equal(progressText({ done: 12, failed: 0, queued: 0 }), "12 of 12 analyzed");
  assert.equal(progressText({ done: 0, failed: 0, queued: 0 }), "Nothing queued");
  assert.equal(progressText(null), "");
  assert.equal(progressText(undefined), "");
});

test("progress is safe against negative or missing counters", () => {
  assert.equal(progressText({ done: -4, failed: Number.NaN, queued: 2 }), "0 of 2 analyzed");
  assert.equal(progressPercent({ done: -4, failed: 0, queued: 2 }), 0);
});

test("progress percent is a whole number from 0 to 100", () => {
  assert.equal(progressPercent({ done: 3, failed: 0, queued: 9 }), 25);
  assert.equal(progressPercent({ done: 1, failed: 0, queued: 2 }), 33);
  assert.equal(progressPercent({ done: 12, failed: 0, queued: 0 }), 100);
  assert.equal(progressPercent({ done: 0, failed: 0, queued: 0 }), 0);
  assert.equal(progressPercent(null), 0);
});

test("the end of a run is summarized honestly", () => {
  assert.equal(runSummary({ done: 1, failed: 0 }), "Analyzed 1 program.");
  assert.equal(runSummary({ done: 11, failed: 0 }), "Analyzed 11 programs.");
  assert.equal(runSummary({ done: 0, failed: 3 }), "Analysis failed for 3 programs.");
  assert.equal(runSummary({ done: 8, failed: 2 }), "Analyzed 8, 2 failed.");
});

test("the outcome of asking for an analysis names what happened", () => {
  assert.equal(analyzeOutcomeText({ started: true, queued: 5 }), "Queued 5 programs for analysis.");
  assert.equal(analyzeOutcomeText({ started: true, queued: 1 }), "Queued 1 program for analysis.");
  assert.equal(analyzeOutcomeText({ started: true, queued: 0 }), "An analysis is already running.");
  assert.match(analyzeOutcomeText({ started: false, queued: 0 }), /already has a current verdict/);
});

test("the LLM ranking needs a usable model and at least one verdict on the board", () => {
  const withVerdict = { insights_enabled: true, rows: [{}, { insight: { priority: 80 } }] };
  assert.equal(llmRankAvailable(withVerdict), true);
  assert.equal(llmRankDisabledReason(withVerdict), null);

  const off = { insights_enabled: false, rows: [{ insight: { priority: 80 } }] };
  assert.equal(llmRankAvailable(off), false);
  assert.match(llmRankDisabledReason(off), /insight settings/);

  const none = { insights_enabled: true, rows: [{}, { insight: null }] };
  assert.equal(llmRankAvailable(none), false);
  assert.match(llmRankDisabledReason(none), /Run Analyze with LLM first/);

  assert.equal(llmRankAvailable({ insights_enabled: true, rows: [] }), false);
  assert.equal(llmRankAvailable(null), false);
  assert.match(llmRankDisabledReason(null), /still loading/);
});

test("the ordering description matches the active rank", () => {
  assert.match(rankDescription("llm", 14), /last 14 days.*current LLM verdict come first.*HuntScore/);
  assert.equal(
    rankDescription("score", 7),
    "Open programs with assets added in the last 7 days. Ordered by HuntScore.",
  );
});

test("the empty board message is the documented sentence for the window", () => {
  assert.equal(
    emptyBoardMessage(7),
    "No open program has added assets in the last 7 days. Assets that existed when tracking began are not counted as new.",
  );
  assert.match(emptyBoardMessage(30), /last 30 days/);
});

test("relative time reads in seconds, minutes, hours and days", () => {
  assert.equal(relativeTime(ago(5 * SECOND), NOW), "5s ago");
  assert.equal(relativeTime(ago(59 * SECOND), NOW), "59s ago");
  assert.equal(relativeTime(ago(MINUTE), NOW), "1m ago");
  assert.equal(relativeTime(ago(59 * MINUTE), NOW), "59m ago");
  assert.equal(relativeTime(ago(3 * HOUR + 20 * MINUTE), NOW), "3h ago");
  assert.equal(relativeTime(ago(23 * HOUR), NOW), "23h ago");
  assert.equal(relativeTime(ago(2 * DAY), NOW), "2d ago");
  assert.equal(relativeTime(ago(45 * DAY), NOW), "45d ago");
});

test("relative time never goes negative and falls back for unreadable input", () => {
  assert.equal(relativeTime(new Date(NOW + 5 * MINUTE).toISOString(), NOW), "0s ago");
  assert.equal(relativeTime(null, NOW), "no change recorded");
  assert.equal(relativeTime(undefined, NOW, "never"), "never");
  assert.equal(relativeTime("not a date", NOW, "unknown"), "unknown");
  assert.equal(relativeTime("", NOW, "unknown"), "unknown");
});

test("the byline says when and by which model, and leaves out a missing model", () => {
  assert.equal(
    insightByline({ generated_at: ago(2 * HOUR), model: "deepseek-flash-latest" }, NOW),
    "Analyzed 2h ago by deepseek-flash-latest",
  );
  assert.equal(insightByline({ generated_at: ago(2 * HOUR), model: "" }, NOW), "Analyzed 2h ago");
  assert.equal(insightByline({ generated_at: "garbage", model: "m" }, NOW), "Analyzed at an unknown time by m");
});

test("a stale verdict gets an outdated notice and a current one gets none", () => {
  assert.equal(staleNote({ stale: false, generated_at: ago(HOUR) }, NOW), null);
  assert.equal(
    staleNote({ stale: true, generated_at: ago(2 * DAY) }, NOW),
    "Outdated: generated 2d ago, and the program changed since.",
  );
  assert.match(staleNote({ stale: true, generated_at: "" }, NOW), /generated at an unknown time/);
});

test("severity words map to a color family and anything else means none", () => {
  assert.equal(severityTone("critical"), "critical");
  assert.equal(severityTone(" High "), "high");
  assert.equal(severityTone("MEDIUM"), "medium");
  assert.equal(severityTone("low"), "low");
  assert.equal(severityTone("none"), "none");
  assert.equal(severityTone(""), "none");
  assert.equal(severityTone(undefined), "none");
});

test("every asset date source has an honest note", () => {
  assert.match(addedSourceNote("platform"), /reported by the platform/);
  assert.match(addedSourceNote("launch"), /may be newer/);
  assert.match(addedSourceNote("observed"), /later poll/);
  assert.match(addedSourceNote("readded"), /came back/);
  assert.match(addedSourceNote("baseline"), /baseline/i);
  assert.match(addedSourceNote("history"), /change log/i);
  assert.match(addedSourceNote("history_bound"), /no later than/i);
  assert.match(addedSourceNote(undefined), /unknown/);
});

test("the provenance legend lists only the sources in use, with their meaning", () => {
  const legend = dateQualityLegend({ platform: 42, observed: 7, history: 3 });
  assert.deepEqual(
    legend.map((row) => [row.source, row.count]),
    [
      ["platform", 42],
      ["history", 3],
      ["observed", 7],
    ],
  );
  for (const row of legend) {
    assert.ok(row.label && row.note, `legend row ${row.source} needs a label and an explanation`);
  }
  // An unrecognized source is shown, not hidden: unexplained dates are what an operator must see.
  const odd = dateQualityLegend({ weird: 2 });
  assert.equal(odd[0].source, "weird");
  assert.match(odd[0].note, /unverified/i);
  // Without a breakdown the legend still explains the two sources every board relies on.
  const bare = dateQualityLegend(undefined);
  assert.deepEqual(
    bare.map((row) => row.source),
    ["platform", "observed"],
  );
  // Negative or garbage counts never render as a negative number.
  assert.equal(dateQualityLegend({ platform: -5 })[0].count, 0);
  assert.equal(dateSourceCount(1), "1 scope entry");
  assert.equal(dateSourceCount(4), "4 scope entries");
});

test("the baseline footnote shows medians only for a single platform", () => {
  const baseline = { median_fresh_scope: 3, median_avg_bounty: 1234.4 };
  const all = baselineNote("all", baseline, 7);
  assert.equal(all, "Each program is scored against the median of its own platform.");
  assert.equal(baselineNote("", baseline, 7), all);

  const single = baselineNote("hackerone", baseline, 14);
  assert.match(single, /median is 3 new assets in 14 days and \$1,234 average bounty/);
  assert.match(
    baselineNote("hackerone", { median_fresh_scope: 0, median_avg_bounty: 0 }, 7),
    /no average bounty baseline/,
  );
});

test("no helper writes an em dash or an en dash", () => {
  const texts = [
    verdictMeta("hunt_now").label,
    verdictMeta("some_unknown_value").label,
    progressText({ done: 1, failed: 1, queued: 1 }),
    runSummary({ done: 1, failed: 1 }),
    analyzeOutcomeText({ started: false, queued: 0 }),
    llmRankDisabledReason(null),
    llmRankDisabledReason({ insights_enabled: false, rows: [] }),
    llmRankDisabledReason({ insights_enabled: true, rows: [] }),
    rankDescription("llm", 7),
    rankDescription("score", 7),
    emptyBoardMessage(7),
    insightByline({ generated_at: ago(HOUR), model: "m" }, NOW),
    staleNote({ stale: true, generated_at: ago(HOUR) }, NOW),
    addedSourceNote("platform"),
    addedSourceNote("launch"),
    addedSourceNote("observed"),
    addedSourceNote("readded"),
    addedSourceNote("nope"),
    baselineNote("hackerone", { median_fresh_scope: 2, median_avg_bounty: 500 }, 7),
    baselineNote("all", { median_fresh_scope: 2, median_avg_bounty: 500 }, 7),
    interestLabel("high"),
  ];
  for (const text of texts) {
    assert.ok(!text.includes(EM_DASH), text);
    assert.ok(!text.includes(EN_DASH), text);
  }
});
