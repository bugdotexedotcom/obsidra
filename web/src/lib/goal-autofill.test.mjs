import {
  canGenerateGoal,
  composeGoalFromPreview,
  composeIncludedGoals,
  shouldGenerateGoal,
  splitGeneratedGoal,
} from "./goal-autofill.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("composeGoalFromPreview joins goals one per line and drops blanks", () => {
  assert.equal(composeGoalFromPreview([]), "");
  assert.equal(composeGoalFromPreview(null), "");
  assert.equal(composeGoalFromPreview(undefined), "");
  assert.equal(
    composeGoalFromPreview([
      { text: "  Find the admin panel  " },
      { text: "" },
      { text: "Escalate to a database read", vulnclass: "sqli" },
    ]),
    "Find the admin panel\nEscalate to a database read",
  );
});

test("composeGoalFromPreview writes the program rules after the goals", () => {
  assert.equal(composeGoalFromPreview([{ text: "Test the API" }], []), "Test the API");
  assert.equal(
    composeGoalFromPreview(
      [{ text: "Test the API" }, { text: "Test the tenant" }],
      ["Only listed assets", "Rewards P1/P2 only", "  "],
    ),
    "Test the API\nTest the tenant\n\nProgram rules (acceptance):\n- Only listed assets\n- Rewards P1/P2 only",
  );
});

test("shouldGenerateGoal fills an empty or auto-filled goal, never a typed one", () => {
  assert.equal(shouldGenerateGoal("target.com", "", false), true);
  assert.equal(shouldGenerateGoal("target.com", "", true), true);
  assert.equal(shouldGenerateGoal("target.com", "typed by the operator", false), false);
  assert.equal(shouldGenerateGoal("target.com", "generated", true, "other.test"), true);
  assert.equal(shouldGenerateGoal("target.com", "generated", true, "target.com"), false);
  assert.equal(shouldGenerateGoal("target.com", "generated", true), true);
  assert.equal(shouldGenerateGoal("   ", "", false), false);
  assert.equal(shouldGenerateGoal("", "generated", true), false);
});

test("canGenerateGoal needs a description and no run in flight", () => {
  assert.equal(canGenerateGoal("target.com", false), true);
  assert.equal(canGenerateGoal("   ", false), false);
  assert.equal(canGenerateGoal("target.com", true), false);
});

test("splitGeneratedGoal round-trips goals and the rules block", () => {
  const text =
    "Test the API\nTest the tenant\n\nProgram rules (acceptance):\n- Only listed assets\n- Rewards P1/P2 only";
  assert.deepEqual(splitGeneratedGoal(text), {
    goals: ["Test the API", "Test the tenant"],
    rules: ["Only listed assets", "Rewards P1/P2 only"],
  });
  assert.deepEqual(splitGeneratedGoal("just one goal"), { goals: ["just one goal"], rules: [] });
  assert.deepEqual(splitGeneratedGoal(""), { goals: [], rules: [] });
});

test("composeIncludedGoals drops excluded goals but keeps the rules", () => {
  const items = [
    { text: "Keep this", included: true },
    { text: "Drop this", included: false },
    { text: "  ", included: true },
  ];
  assert.equal(composeIncludedGoals(items, []), "Keep this");
  assert.equal(composeIncludedGoals(items, ["Rule one"]), "Keep this\n\nProgram rules (acceptance):\n- Rule one");
  assert.equal(composeIncludedGoals([], ["Rule one"]), "Program rules (acceptance):\n- Rule one");
});
