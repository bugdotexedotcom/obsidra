import { programExternalUrl, scopeDiffMarkdown, scopeTableMarkdown } from "./program-copy.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("scope table copies as a Markdown table with the visible columns", () => {
  const markdown = scopeTableMarkdown([
    {
      id: 1,
      asset_type: "URL",
      identifier: "api.example.com",
      eligible_for_bounty: true,
      eligible_for_submission: true,
      max_severity: "critical",
      first_seen_at: "2026-11-19T07:00:00Z",
    },
  ]);

  const lines = markdown.split("\n");
  assert.equal(lines[0], "| Asset type | Identifier | Max severity | Bounty | Submission | First seen |");
  assert.equal(lines[1], "| --- | --- | --- | --- | --- | --- |");
  assert.equal(lines[2], "| URL | api.example.com | critical | yes | yes | 2026-11-19 |");
  assert.equal(lines.length, 3);
});

test("scope table escapes pipes and folds multiline values", () => {
  const markdown = scopeTableMarkdown([
    {
      id: 2,
      asset_type: "OTHER",
      identifier: "one|two\nthree",
      eligible_for_bounty: false,
      eligible_for_submission: false,
      first_seen_at: "2026-11-18T10:00:00Z",
    },
  ]);

  assert.ok(markdown.includes("| OTHER | one\\|two<br>three | none | no | no | 2026-11-18 |"));
});

test("empty scope produces no Markdown and disables copying", () => {
  assert.equal(scopeTableMarkdown([]), "");
});

test("program external links follow their platform", () => {
  assert.equal(programExternalUrl({ platform: "hackerone", handle: "security" }), "https://hackerone.com/security");
  assert.equal(
    programExternalUrl({ platform: "hackenproof", handle: "avalanche-bridge" }),
    "https://hackenproof.com/programs/avalanche-bridge",
  );
});

test("the added column shows the real add day, never the day this instance first read the entry", () => {
  const base = {
    asset_type: "URL",
    identifier: "api.example.com",
    eligible_for_bounty: true,
    eligible_for_submission: true,
    max_severity: "high",
    first_seen_at: "2026-11-19T07:00:00Z",
  };
  const markdown = scopeTableMarkdown(
    [
      { ...base, id: 1, added_at: "2026-11-12T09:30:00Z", added_source: "platform" },
      { ...base, id: 2, identifier: "old.example.com", added_at: null, added_source: "baseline" },
      { ...base, id: 3, identifier: "undated.example.com" },
    ],
    { added: true },
  );
  const lines = markdown.split("\n");
  assert.equal(lines[0], "| Asset type | Identifier | Max severity | Bounty | Submission | Added |");
  assert.equal(lines[2], "| URL | api.example.com | high | yes | yes | 2026-11-12 |");
  assert.equal(lines[3], "| URL | old.example.com | high | yes | yes | before tracking |");
  assert.equal(lines[4], "| URL | undated.example.com | high | yes | yes | before tracking |");
  assert.ok(!markdown.includes("2026-11-19"));
});

const DIFF = {
  since: "2026-11-12T10:00:00Z",
  until: "2026-11-19T10:00:00Z",
  counts: { added: 2, readded: 1, removed: 1, edited: 1 },
  added: [
    {
      asset_type: "URL",
      identifier: "api.example.com",
      max_severity: "critical",
      eligible_for_bounty: true,
      eligible_for_submission: true,
      at: "2026-11-18T14:05:40Z",
    },
    {
      asset_type: "WILDCARD",
      identifier: "*.example.org",
      eligible_for_bounty: false,
      eligible_for_submission: true,
      at: "2026-11-18T15:00:00Z",
      platform_at: "2026-11-17T08:30:00Z",
    },
  ],
  readded: [
    {
      asset_type: "URL",
      identifier: "back.example.com",
      max_severity: "low",
      eligible_for_bounty: true,
      eligible_for_submission: true,
      at: "2026-11-16T01:00:00Z",
    },
  ],
  removed: [
    {
      asset_type: "URL",
      identifier: "gone|pipe.example.com",
      eligible_for_bounty: false,
      eligible_for_submission: false,
      at: "2026-11-15T12:00:00Z",
    },
  ],
  edited: [
    {
      asset_type: "URL",
      identifier: "edit.example.com",
      at: "2026-11-14T09:00:00Z",
      fields: [
        { field: "max severity", from: "high", to: "critical" },
        { field: "instruction", to: "Use the staging key" },
      ],
    },
  ],
};

test("scope diff Markdown titles the window and lists each section", () => {
  const markdown = scopeDiffMarkdown({ programName: "Acme Corp", windowLabel: "last 7 days", diff: DIFF });
  const lines = markdown.split("\n");
  assert.equal(lines[0], "## Scope changes for Acme Corp, last 7 days");
  assert.equal(lines[2], "Window: 2026-11-12 10:00 UTC to 2026-11-19 10:00 UTC.");

  const headings = lines.filter((line) => line.startsWith("### "));
  assert.deepEqual(headings, ["### Added (2)", "### Re-added (1)", "### Removed (1)", "### Edited (1)"]);

  assert.ok(markdown.includes("| Asset type | Identifier | Max severity | Bounty | Added (UTC) |"));
  assert.ok(markdown.includes("| URL | api.example.com | critical | yes | 2026-11-18 14:05 |"));
  assert.ok(markdown.includes("| Asset type | Identifier | Max severity | Bounty | Re-added (UTC) |"));
  assert.ok(markdown.includes("| Asset type | Identifier | Max severity | Bounty | Removed (UTC) |"));
});

test("scope diff Markdown prefers the platform timestamp over the observed one", () => {
  const markdown = scopeDiffMarkdown({ programName: "Acme", windowLabel: "last 7 days", diff: DIFF });
  assert.ok(markdown.includes("| WILDCARD | *.example.org | none | no | 2026-11-17 08:30 |"));
  assert.ok(!markdown.includes("2026-11-18 15:00"));
});

test("scope diff Markdown escapes table cells and folds missing values", () => {
  const markdown = scopeDiffMarkdown({ programName: "Acme", windowLabel: "last 7 days", diff: DIFF });
  assert.ok(markdown.includes("| URL | gone\\|pipe.example.com | none | no | 2026-11-15 12:00 |"));
});

test("scope diff Markdown writes edits as field changes with the old and new value", () => {
  const markdown = scopeDiffMarkdown({ programName: "Acme", windowLabel: "last 7 days", diff: DIFF });
  assert.ok(
    markdown.includes(
      "- `edit.example.com` (URL), 2026-11-14 09:00 UTC: max severity: high to critical; instruction: (none) to Use the staging key",
    ),
  );
});

test("scope diff Markdown only prints sections that have entries", () => {
  const markdown = scopeDiffMarkdown({
    programName: "Acme",
    windowLabel: "last 24 hours",
    diff: { ...DIFF, counts: { added: 0, readded: 0, removed: 1, edited: 0 }, added: [], readded: [], edited: [] },
  });
  const headings = markdown.split("\n").filter((line) => line.startsWith("### "));
  assert.deepEqual(headings, ["### Removed (1)"]);
  assert.ok(markdown.startsWith("## Scope changes for Acme, last 24 hours"));
});

test("an empty scope diff produces no Markdown and disables copying", () => {
  const diff = {
    since: DIFF.since,
    until: DIFF.until,
    counts: { added: 0, readded: 0, removed: 0, edited: 0 },
    added: [],
    readded: [],
    removed: [],
    edited: [],
  };
  assert.equal(scopeDiffMarkdown({ programName: "Acme", windowLabel: "last 7 days", diff }), "");
});

test("scope diff Markdown says when a capped list is only part of the change", () => {
  const markdown = scopeDiffMarkdown({
    programName: "Acme",
    windowLabel: "last 30 days",
    diff: { ...DIFF, counts: { added: 250, readded: 1, removed: 1, edited: 1 } },
  });
  assert.ok(markdown.includes("### Added (showing 2 of 250)"));
});

test("scope diff Markdown shortens very long field values and keeps code spans intact", () => {
  const long = "word ".repeat(80);
  const markdown = scopeDiffMarkdown({
    programName: "  Acme\n Corp ",
    windowLabel: "last 7 days",
    diff: {
      ...DIFF,
      added: [],
      readded: [],
      removed: [],
      counts: { added: 0, readded: 0, removed: 0, edited: 1 },
      edited: [
        {
          asset_type: "OTHER",
          identifier: "tick`id",
          at: "2026-11-14T09:00:00Z",
          fields: [{ field: "instruction", from: long, to: "short" }],
        },
      ],
    },
  });
  assert.ok(markdown.startsWith("## Scope changes for Acme Corp, last 7 days"));
  assert.ok(markdown.includes("``tick`id`` (OTHER)"));
  assert.ok(markdown.includes("..."));
  assert.ok(!markdown.includes("word ".repeat(40)));
});

test("scope diff Markdown without readable window times omits the window line", () => {
  const markdown = scopeDiffMarkdown({
    programName: "Acme",
    windowLabel: "last 7 days",
    diff: { ...DIFF, since: "", until: "nope" },
  });
  assert.ok(!markdown.includes("Window:"));
});
