import assert from "node:assert/strict";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative } from "node:path";
import { describe, it } from "node:test";

const SRC = new URL("../../", import.meta.url).pathname;

/** Files allowed to contain raw markup because they render literal source, not payloads. */
const ALLOWED_RAW = new Set(["markdown.tsx"]);

/** The dispatcher layer owns rendering decisions; screens must not bypass it. */
const DISPATCHER_FILES = /^components\/(content|evidence)\//;

function walk(dir) {
  const out = [];
  for (const entry of readdirSync(dir)) {
    const path = join(dir, entry);
    if (statSync(path).isDirectory()) out.push(...walk(path));
    else out.push(path);
  }
  return out;
}

const tsxFiles = walk(SRC)
  .filter((path) => path.endsWith(".tsx") && !path.includes(".test."))
  .map((path) => ({ path, rel: relative(join(SRC, "components"), path) }));

describe("no raw payload passthrough", () => {
  it("keeps no <pre> payload dump outside the Markdown renderer", () => {
    const offenders = tsxFiles
      .filter(({ rel }) => !ALLOWED_RAW.has(rel))
      .filter(({ path }) => /<pre[\s>]/.test(readFileSync(path, "utf8")))
      .map(({ rel }) => rel);
    assert.deepEqual(offenders, [], `raw <pre> found in: ${offenders.join(", ")}`);
  });

  it("routes payload screens through the shared dispatcher", () => {
    const payloadScreens = tsxFiles
      .filter(({ path }) => /evidence|payload|tool_input|reqText|respText/.test(readFileSync(path, "utf8")))
      .filter(({ rel }) => !DISPATCHER_FILES.test(rel));
    const bypassing = payloadScreens
      .filter(({ path }) => {
        const source = readFileSync(path, "utf8");
        const rendersDirectly = /<(StructuredContent|HttpMessageViewer|EvidenceViewer)\b/.test(source);
        return rendersDirectly && !/ContentValue/.test(source);
      })
      .map(({ rel }) => rel);
    assert.deepEqual(bypassing, [], `screens bypass ContentValue: ${bypassing.join(", ")}`);
  });
});
