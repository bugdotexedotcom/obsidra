export type JsonDocument = { ok: true; value: unknown; raw: string } | { ok: false; raw: string };

export function parseJsonDocument(raw: string): JsonDocument {
  try {
    return { ok: true, value: JSON.parse(raw) as unknown, raw };
  } catch {
    return { ok: false, raw };
  }
}

export interface HttpHeader {
  name: string;
  value: string;
}

export interface HttpMessage {
  isHttp: boolean;
  kind: "request" | "response" | "unknown";
  method?: string;
  target?: string;
  version?: string;
  status?: number;
  statusText?: string;
  headers: HttpHeader[];
  body: string;
  bodyFormat: "json" | "markup" | "plain";
}

export function parseHttpMessage(raw: string): HttpMessage {
  const normalized = raw.replaceAll("\r\n", "\n");
  const lines = normalized.split("\n");
  const start = lines[0] ?? "";
  const response = start.match(/^(HTTP\/\S+)\s+(\d{3})(?:\s+(.*))?$/i);
  const request = start.match(/^([A-Z]+)\s+(\S+)\s+(HTTP\/\S+)$/i);
  const headers: HttpHeader[] = [];
  let bodyStart = lines.length;

  for (let index = 1; index < lines.length; index += 1) {
    const line = lines[index];
    if (line === "") {
      bodyStart = index + 1;
      break;
    }
    const continuation = /^\s+(.*)$/.exec(line);
    if (continuation && headers.length > 0) {
      headers[headers.length - 1].value += ` ${continuation[1].trim()}`;
      continue;
    }
    const separator = line.indexOf(":");
    if (separator > 0) headers.push({ name: line.slice(0, separator), value: line.slice(separator + 1).trim() });
  }

  const body = bodyStart < lines.length ? lines.slice(bodyStart).join("\n") : "";
  const trimmed = body.trimStart();
  let bodyFormat: HttpMessage["bodyFormat"] = "plain";
  if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
    try {
      JSON.parse(trimmed);
      bodyFormat = "json";
    } catch {
      bodyFormat = "plain";
    }
  } else if (trimmed.startsWith("<")) {
    bodyFormat = "markup";
  }

  if (!response && !request) {
    return { isHttp: false, kind: "unknown", headers, body, bodyFormat };
  }

  return {
    isHttp: true,
    kind: response ? "response" : "request",
    method: request?.[1],
    target: request?.[2],
    version: response?.[1] ?? request?.[3],
    status: response ? Number(response[2]) : undefined,
    statusText: response?.[3],
    headers,
    body,
    bodyFormat,
  };
}

export type ContentKind = "queue" | "poc" | "narrative" | "transcript" | "http" | "json" | "prose";

/**
 * Single classification point for every payload the console displays. New agent or
 * tool output formats extend this function (and ContentValue's one dispatch) instead
 * of each screen growing its own renderer and falling back to raw text.
 */
export function detectContentKind(raw: string): ContentKind {
  const text = raw.trim();
  if (!text) return "prose";

  if (/queue_token/i.test(text) && /connect_stream_data/i.test(text) && /Raw artifacts:/i.test(text)) return "queue";

  // JSON first: a JSON array also looks like a "\n[label]" line to the narrative rule.
  if ((text.startsWith("{") || text.startsWith("[")) && parseJsonDocument(text).ok) return "json";

  // Bracket-labelled evidence outranks the request/response detector: such records also
  // contain POST/-> 200 lines, and the labelled cards are the richer rendering.
  if (/(?:^|\n)\s*\[[^\]\n]+\]\s*/m.test(text)) return "narrative";

  if (
    /\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+\S+/i.test(text) &&
    /(->\s*(?:HTTP\s+)?\d{3}|HTTP\s+\d{3}|Controls:)/i.test(text)
  ) {
    return "poc";
  }

  if (parseHttpMessage(text).isHttp) return "http";

  if (/^\s*\d+\)\s/m.test(text) || /(?:^|\n)\s*\$\s/m.test(text)) return "transcript";

  return "prose";
}

export type HttpTokenTone = "method" | "url" | "key" | "status-2" | "status-3" | "status-4" | "status-5";

export interface HighlightToken {
  text: string;
  tone?: HttpTokenTone;
}

// Evidence prose mixes endpoints, statuses and inline JSON fragments. Paths need
// at least one inner slash so plain prose like "0 / limit" stays uncolored.
const TOKEN_PATTERN =
  /\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b|\bHTTP(?:\/[\d.]+)?\s+(\d{3})\b|(?:->\s*|\[\s*)(\d{3})\b\]?|\b((?:https?|wss):\/\/[^\s"'`<>()[\]{}]+)|(?<![\w/])(\/(?:[\w.-]+\/)+[\w.%-]*)|("(?:\\.|[^"\\]{1,80})")\s*:/g;

export function highlightHttpTokens(line: string): HighlightToken[] {
  const tokens: HighlightToken[] = [];
  let cursor = 0;
  for (const match of line.matchAll(TOKEN_PATTERN)) {
    const index = match.index ?? 0;
    if (index > cursor) tokens.push({ text: line.slice(cursor, index) });
    if (match[1]) tokens.push({ text: match[1], tone: "method" });
    else if (match[2] ?? match[3]) {
      const status = Number(match[2] ?? match[3]);
      const tone: HttpTokenTone =
        status >= 500 ? "status-5" : status >= 400 ? "status-4" : status >= 300 ? "status-3" : "status-2";
      tokens.push({ text: match[0], tone });
    } else if (match[4]) tokens.push({ text: match[4], tone: "url" });
    else if (match[5]) tokens.push({ text: match[5], tone: "url" });
    else if (match[6]) tokens.push({ text: match[6], tone: "key" });
    cursor = index + match[0].length;
  }
  if (cursor < line.length) tokens.push({ text: line.slice(cursor) });
  return tokens;
}

export function payloadSummary(raw: string, fields: string[]): string {
  const parsed = parseJsonDocument(raw);
  if (parsed.ok && parsed.value && typeof parsed.value === "object" && !Array.isArray(parsed.value)) {
    const value = parsed.value as Record<string, unknown>;
    for (const field of fields) {
      const text = value[field];
      if (typeof text === "string" && text.trim()) return text;
    }
  }
  return raw;
}

function previewValue(value: unknown): string {
  if (typeof value === "string") return value;
  if (typeof value === "number" || typeof value === "boolean" || value == null) return String(value);
  return JSON.stringify(value);
}

export function toolInputPreview(input: unknown): string {
  if (typeof input === "string") return input;
  if (!input || typeof input !== "object" || Array.isArray(input)) return "No arguments";
  const record = input as Record<string, unknown>;
  if (typeof record.command === "string" && record.command.trim()) return record.command;
  const entries = Object.entries(record);
  if (entries.length === 0) return "No arguments";
  return entries
    .slice(0, 2)
    .map(([key, value]) => `${key}: ${previewValue(value)}`)
    .join(" · ");
}
