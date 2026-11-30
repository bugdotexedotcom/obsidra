import { formatElapsed, generatingElapsed } from "./session-generating.ts";
import assert from "node:assert/strict";
import test from "node:test";

const at = (iso) => Date.parse(iso);
const now = at("2026-11-21T18:30:00Z");

test("formatElapsed covers seconds, minutes and hours without negative values", () => {
  assert.equal(formatElapsed(0), "0s");
  assert.equal(formatElapsed(12_000), "12s");
  assert.equal(formatElapsed(130_000), "2m 10s");
  assert.equal(formatElapsed(3_900_000), "1h 05m");
  assert.equal(formatElapsed(-5_000), "0s");
});

test("generatingElapsed only reports while the latest activity is a model call in progress", () => {
  assert.equal(generatingElapsed(undefined, now), null);
  assert.equal(generatingElapsed({ kind: "tool_use", ts: "2026-11-21T18:29:30Z" }, now), null);
  assert.equal(generatingElapsed({ kind: "usage", ts: "2026-11-21T18:29:30Z" }, now), null);
  assert.equal(generatingElapsed({ kind: "generating", ts: "2026-11-21T18:29:30Z" }, now), "30s");
  assert.equal(generatingElapsed({ kind: "generating", ts: "2026-11-21T18:28:00Z" }, now), "2m 00s");
});

test("a malformed timestamp degrades to no status instead of NaN", () => {
  assert.equal(generatingElapsed({ kind: "generating", ts: "not-a-date" }, now), null);
  assert.equal(generatingElapsed({ kind: "generating", ts: "" }, now), null);
});
