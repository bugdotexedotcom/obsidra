// Goal auto-fill for the New Task form: the description is read and its goals fill the Goal
// box; a targets-only description gets the backend's default hunt goal.

export interface GoalPreviewItem {
  text: string;
  vulnclass?: string;
}

/**
 * Joins preview goals into the Goal textarea value: one goal per line, then the program's
 * reward/eligibility rules as a block (one per line, prefixed with "- "), so the acceptance bar
 * travels with the goals into the task instead of being lost between preview and creation.
 */
export function composeGoalFromPreview(
  items: GoalPreviewItem[] | null | undefined,
  rules: string[] | null | undefined = [],
): string {
  const lines = (items ?? []).map((item) => (item?.text ?? "").trim()).filter(Boolean);
  const ruleLines = (rules ?? []).map((rule) => (rule ?? "").trim()).filter(Boolean);
  if (ruleLines.length) {
    if (lines.length) lines.push("");
    lines.push("Program rules (acceptance):", ...ruleLines.map((rule) => `- ${rule}`));
  }
  return lines.join("\n");
}

/** Whether a description change should regenerate the goal: empty or auto-filled, never typed. */
export function shouldGenerateGoal(
  description: string,
  goal: string,
  goalIsAutoFilled: boolean,
  sourceDescription = "",
): boolean {
  if (!description.trim()) return false;
  if (!goal.trim()) return true;
  if (!goalIsAutoFilled) return false;
  // Same description: a blur must not spend another model call.
  return sourceDescription.trim() !== description.trim();
}

/** Whether the explicit Regenerate action may run: a description exists and no goal call is in flight. */
export function canGenerateGoal(description: string, generating: boolean): boolean {
  return description.trim() !== "" && !generating;
}

/** Splits a generated Goal text back into its goal lines and the rules block. */
export function splitGeneratedGoal(text: string): { goals: string[]; rules: string[] } {
  const marker = "Program rules (acceptance):";
  const at = text.indexOf(marker);
  const goalPart = at >= 0 ? text.slice(0, at) : text;
  const rulePart = at >= 0 ? text.slice(at + marker.length) : "";
  const goals = goalPart
    .split("\n")
    .map((line) => line.trim())
    .filter(Boolean);
  const rules = rulePart
    .split("\n")
    .map((line) => line.trim())
    .filter(Boolean)
    .map((line) => (line.startsWith("- ") ? line.slice(2).trim() : line))
    .filter(Boolean);
  return { goals, rules };
}

export interface GoalLine {
  text: string;
  included: boolean;
}

/** Goal text for the current list state: excluded lines disappear from the Goal box, rules stay. */
export function composeIncludedGoals(items: GoalLine[] | null | undefined, rules: string[] | null | undefined): string {
  const goals = (items ?? []).filter((item) => item.included && item.text.trim()).map((item) => ({ text: item.text }));
  return composeGoalFromPreview(goals, rules);
}
