import { labelKey, labelText } from "./program-labels.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("labelKey normalizes missing platform values instead of throwing", () => {
  assert.equal(labelKey(null), "");
  assert.equal(labelKey(undefined), "");
  assert.equal(labelKey(""), "");
  assert.equal(labelKey("   "), "");
  assert.equal(labelKey(" OPEN "), "open");
  assert.equal(labelKey("Paused"), "paused");
});

test("labelText falls back to a readable placeholder", () => {
  assert.equal(labelText(null), "unknown");
  assert.equal(labelText(undefined), "unknown");
  assert.equal(labelText("  Critical "), "critical");
  assert.equal(labelText(null, "none"), "none");
});
