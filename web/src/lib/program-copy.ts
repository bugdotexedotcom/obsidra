import type { Program, ProgramScopeEntry, ScopeDiff, ScopeDiffEdit, ScopeDiffEntry } from "./types";

/** Return the program's public page on its own platform. */
export function programExternalUrl(program: Pick<Program, "platform" | "handle">): string {
  const handle = encodeURIComponent(program.handle);
  if (program.platform === "hackenproof") {
    return `https://hackenproof.com/programs/${handle}`;
  }
  if (program.platform === "bugcrowd") {
    return `https://bugcrowd.com/engagements/${handle}`;
  }
  return `https://hackerone.com/${handle}`;
}

function markdownCell(value: string): string {
  return value
    .replace(/\\/g, "\\\\")
    .replace(/\|/g, "\\|")
    .replace(/\r\n?|\n/g, "<br>");
}

function addedCell(entry: ProgramScopeEntry): string {
  if (entry.added_source === "baseline") return "before tracking";
  const ms = entry.added_at ? Date.parse(entry.added_at) : Number.NaN;
  if (!Number.isFinite(ms)) return "before tracking";
  return new Date(ms).toISOString().slice(0, 10);
}

/**
 * Render the visible scope rows as a Markdown table suitable for pasting into notes or a report.
 * `added` swaps the last column from the day this instance first read the entry to the day it was
 * really added, which is the date a reader of the paste should rely on.
 */
export function scopeTableMarkdown(entries: ProgramScopeEntry[], options?: { added?: boolean }): string {
  if (entries.length === 0) return "";
  const added = options?.added === true;
  const lines = [
    `| Asset type | Identifier | Max severity | Bounty | Submission | ${added ? "Added" : "First seen"} |`,
    "| --- | --- | --- | --- | --- | --- |",
  ];
  for (const entry of entries) {
    const severity = entry.max_severity?.trim() || "none";
    const lastColumn = added ? addedCell(entry) : entry.first_seen_at.slice(0, 10) || "unknown";
    lines.push(
      `| ${markdownCell(entry.asset_type)} | ${markdownCell(entry.identifier)} | ${markdownCell(severity)} | ${entry.eligible_for_bounty ? "yes" : "no"} | ${entry.eligible_for_submission ? "yes" : "no"} | ${markdownCell(lastColumn)} |`,
    );
  }
  return lines.join("\n");
}

function utcStamp(iso: string | null | undefined): string {
  const ms = iso ? Date.parse(iso) : Number.NaN;
  if (!Number.isFinite(ms)) return "unknown";
  return new Date(ms).toISOString().slice(0, 16).replace("T", " ");
}

// The platform's own timestamp is the real one; the observed time is only when this instance noticed.
function changeStamp(entry: ScopeDiffEntry): string {
  const platform = utcStamp(entry.platform_at);
  return platform === "unknown" ? utcStamp(entry.at) : platform;
}

function codeSpan(value: string): string {
  const flat = value.replace(/\r\n?|\n/g, " ");
  const longestRun = Math.max(0, ...(flat.match(/`+/g) ?? []).map((run) => run.length));
  const fence = "`".repeat(longestRun + 1);
  const pad = flat.startsWith("`") || flat.endsWith("`") ? " " : "";
  return `${fence}${pad}${flat}${pad}${fence}`;
}

const MAX_FIELD_TEXT = 160;

function fieldText(value: string | undefined): string {
  const flat = (value ?? "").replace(/\s+/g, " ").trim();
  if (!flat) return "(none)";
  return flat.length > MAX_FIELD_TEXT ? `${flat.slice(0, MAX_FIELD_TEXT)}...` : flat;
}

function sectionTitle(heading: string, listed: number, counted: number): string {
  return counted > listed ? `### ${heading} (showing ${listed} of ${counted})` : `### ${heading} (${listed})`;
}

function entriesSection(heading: string, timeHeader: string, entries: ScopeDiffEntry[], counted: number): string[] {
  const lines = [
    sectionTitle(heading, entries.length, counted),
    "",
    `| Asset type | Identifier | Max severity | Bounty | ${timeHeader} (UTC) |`,
    "| --- | --- | --- | --- | --- |",
  ];
  for (const entry of entries) {
    const severity = entry.max_severity?.trim() || "none";
    lines.push(
      `| ${markdownCell(entry.asset_type)} | ${markdownCell(entry.identifier)} | ${markdownCell(severity)} | ${entry.eligible_for_bounty ? "yes" : "no"} | ${changeStamp(entry)} |`,
    );
  }
  return lines;
}

function editedSection(edits: ScopeDiffEdit[], counted: number): string[] {
  const lines = [sectionTitle("Edited", edits.length, counted), ""];
  for (const edit of edits) {
    const changes = edit.fields
      .map((field) => `${field.field}: ${fieldText(field.from)} to ${fieldText(field.to)}`)
      .join("; ");
    lines.push(
      `- ${codeSpan(edit.identifier)} (${edit.asset_type}), ${utcStamp(edit.at)} UTC: ${changes || "attributes changed"}`,
    );
  }
  return lines;
}

export interface ScopeDiffMarkdownInput {
  programName: string;
  windowLabel: string;
  diff: ScopeDiff;
}

// Returns "" when nothing changed so the copy button stays disabled.
export function scopeDiffMarkdown({ programName, windowLabel, diff }: ScopeDiffMarkdownInput): string {
  const sections: string[][] = [];
  if (diff.added.length > 0) {
    sections.push(entriesSection("Added", "Added", diff.added, diff.counts.added));
  }
  if (diff.readded.length > 0) {
    sections.push(entriesSection("Re-added", "Re-added", diff.readded, diff.counts.readded));
  }
  if (diff.removed.length > 0) {
    sections.push(entriesSection("Removed", "Removed", diff.removed, diff.counts.removed));
  }
  if (diff.edited.length > 0) {
    sections.push(editedSection(diff.edited, diff.counts.edited));
  }
  if (sections.length === 0) return "";

  const name = programName.replace(/\s+/g, " ").trim() || "this program";
  const header = [`## Scope changes for ${name}, ${windowLabel}`];
  const since = utcStamp(diff.since);
  const until = utcStamp(diff.until);
  if (since !== "unknown" && until !== "unknown") {
    header.push("", `Window: ${since} UTC to ${until} UTC.`);
  }
  return [header.join("\n"), ...sections.map((lines) => lines.join("\n"))].join("\n\n");
}
